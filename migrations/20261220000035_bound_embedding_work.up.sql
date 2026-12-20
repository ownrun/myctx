-- Keep a profile's workers on one input configuration during rolling upgrades.
-- Track the chosen writer only while its job is leased.
ALTER TABLE context.embedding_queue_state ADD COLUMN last_seen timestamptz NOT NULL DEFAULT '-infinity';
ALTER TABLE context.embedding_work ADD COLUMN writer uuid;

-- A batch can touch many pages of one document, or many documents. Always
-- acquire queue rows in the same order as the initial profile backfill.
CREATE FUNCTION context.enqueue_parents(parents uuid[]) RETURNS void
LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $$
    INSERT INTO context.embedding_work(profile,document_id)
    SELECT profile,doc FROM (
        SELECT name AS profile FROM context.embedding_models WHERE state<>'retired'
        UNION ALL SELECT 'default' WHERE NOT EXISTS (SELECT FROM context.embedding_models)
    ) profiles CROSS JOIN (SELECT DISTINCT unnest(parents) AS doc) docs
    WHERE EXISTS (SELECT FROM context.embedding_users)
    ORDER BY profile,doc
    ON CONFLICT (profile,document_id) DO UPDATE
        SET ready_at=excluded.ready_at,lease=NULL,writer=NULL
$$;

CREATE OR REPLACE FUNCTION context.queue_embedding() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_TABLE_NAME='secrets' AND TG_OP='UPDATE' THEN
        IF OLD.data ?& ARRAY(SELECT jsonb_object_keys(NEW.data)) THEN RETURN NULL; END IF;
    END IF;
    IF TG_TABLE_NAME='documents' THEN
        PERFORM context.enqueue_parents(ARRAY[NEW.id]);
    ELSIF TG_TABLE_NAME='file_pages' THEN
        PERFORM context.enqueue_parents(ARRAY(
            SELECT DISTINCT f.document_id FROM changed_pages p JOIN vault.files f ON f.id=p.file_id
        ));
    ELSE
        PERFORM context.enqueue_parents(ARRAY[NEW.document_id]);
    END IF;
    RETURN NULL;
END;
$$;
DROP TRIGGER queue_page ON vault.file_pages;
CREATE TRIGGER queue_page AFTER INSERT ON vault.file_pages
    REFERENCING NEW TABLE AS changed_pages FOR EACH STATEMENT EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_page_update AFTER UPDATE ON vault.file_pages
    REFERENCING NEW TABLE AS changed_pages FOR EACH STATEMENT EXECUTE FUNCTION context.queue_embedding();

-- Enrollment and membership changes are local to spaces and grant links.
-- A writer can gain document access via a different circle from its space.
CREATE OR REPLACE FUNCTION context.reset_embedding_queue() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    member uuid;
    affected text;
BEGIN
    IF TG_TABLE_NAME='embedding_models' THEN
        DELETE FROM context.embedding_queue_state WHERE profile=NEW.name;
        DELETE FROM context.embedding_work w WHERE NOT EXISTS (
            SELECT FROM context.embedding_models m WHERE m.name=w.profile AND m.state<>'retired'
        );
        RETURN NULL;
    ELSIF TG_TABLE_NAME='users' THEN
        member := NEW.id;
    ELSIF TG_TABLE_NAME='embedding_users' THEN
        member := NEW.user_id;
    ELSIF TG_TABLE_NAME='circles' THEN
        affected := NEW.name;
    ELSE
        affected := NEW.circle;
        IF TG_TABLE_NAME='circle_members' THEN
            IF context.role_rank(NEW.role)<2 OR NOT EXISTS (
                SELECT FROM context.embedding_users WHERE user_id=NEW.user_id
            ) THEN RETURN NULL; END IF;
        END IF;
    END IF;
    IF member IS NOT NULL THEN
        PERFORM context.enqueue_parents(ARRAY(
            SELECT d.id FROM context.documents d
            WHERE NOT ('no-embed'=ANY(d.tags)) AND d.space IN (
                SELECT u.username FROM context.users u JOIN context.embedding_users e ON e.user_id=u.id
                  WHERE u.id=member AND u.enabled
                UNION ALL
                SELECT m.circle FROM context.circle_members m JOIN context.embedding_circles e USING(circle)
                  WHERE m.user_id=member AND context.role_rank(m.role)>=2
                    AND EXISTS (SELECT FROM context.embedding_users WHERE user_id=member)
            )
        ));
    ELSE
        PERFORM context.enqueue_parents(ARRAY(
            SELECT d.id FROM context.documents d
            WHERE d.space=affected AND NOT ('no-embed'=ANY(d.tags))
              AND EXISTS (SELECT FROM context.embedding_circles WHERE circle=affected)
            UNION ALL
            SELECT l.document_id FROM context.document_circles l JOIN context.documents d ON d.id=l.document_id
            WHERE TG_TABLE_NAME<>'embedding_circles' AND l.circle=affected AND context.role_rank(l.access)>=2
              AND d.space<>affected AND NOT ('no-embed'=ANY(d.tags))
              AND d.space IN (SELECT circle FROM context.embedding_circles)
        ));
    END IF;
    RETURN NULL;
END;
$$;

-- Both kinds of input are shared across writers. A file-enabled writer
-- covers the widest set. Charging a different writer cannot change the
-- document's billing account.
CREATE FUNCTION context.embedding_writer(doc uuid) RETURNS uuid
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT u.id FROM context.documents d
    JOIN LATERAL (
        SELECT id AS user_id,true AS files FROM context.users WHERE username=d.space
        UNION ALL
        SELECT cm.user_id,c.include_files FROM context.embedding_circles c
        JOIN context.circles g ON g.name=c.circle AND g.archived_at IS NULL
        JOIN context.circle_members cm ON cm.circle=c.circle AND context.role_rank(cm.role)>=2
        WHERE c.circle=d.space
    ) candidate ON true
    JOIN context.users u ON u.id=candidate.user_id AND u.enabled
    JOIN context.embedding_users e ON e.user_id=u.id
    WHERE d.id=doc AND NOT ('no-embed'=ANY(d.tags))
      AND context._account_document_access(d.id,u.id)>=2
    ORDER BY (candidate.files AND e.include_files) DESC,u.id LIMIT 1
$$;
REVOKE ALL ON FUNCTION context.enqueue_parents(uuid[]),context.embedding_writer(uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION mcp.claim_embedding_work(p_profile text,p_model text,p_local boolean,
    p_protected boolean,p_extractors integer[])
RETURNS TABLE(ticket uuid,writers uuid[]) LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    doc uuid;
    chosen uuid;
    cutoff timestamptz := clock_timestamp();
BEGIN
    IF to_regtype('public.vector') IS NULL
        OR NOT mcp.embedding_worker_enabled(p_profile,p_model,p_local) THEN RETURN; END IF;
    IF NOT EXISTS (SELECT FROM context.embedding_queue_state s WHERE s.profile=p_profile
        AND s.model=p_model AND s.protected=p_protected AND s.extractors=p_extractors) THEN
        -- A competing configuration must wait for the previous one to go
        -- idle. Repeated switches would cancel outstanding claims on every poll.
        INSERT INTO context.embedding_queue_state AS s VALUES (p_profile,p_model,p_protected,p_extractors,cutoff)
        ON CONFLICT (profile) DO UPDATE SET model=excluded.model,protected=excluded.protected,
            extractors=excluded.extractors,last_seen=cutoff
        WHERE s.last_seen<cutoff-interval '1 minute';
        IF NOT FOUND THEN RETURN; END IF;
        INSERT INTO context.embedding_work(profile,document_id)
        SELECT p_profile,d.id FROM context.documents d WHERE NOT ('no-embed'=ANY(d.tags))
          AND (d.space IN (SELECT u.username FROM context.users u JOIN context.embedding_users e ON e.user_id=u.id)
            OR d.space IN (SELECT circle FROM context.embedding_circles))
        ORDER BY d.id
        ON CONFLICT (profile,document_id) DO UPDATE SET ready_at=excluded.ready_at,lease=NULL,writer=NULL;
    ELSE
        UPDATE context.embedding_queue_state SET last_seen=cutoff WHERE profile=p_profile
          AND model=p_model AND protected=p_protected AND extractors=p_extractors
          AND last_seen<cutoff-interval '15 seconds';
    END IF;
    cutoff := clock_timestamp();
    SELECT w.document_id INTO doc FROM context.embedding_work w
    WHERE w.profile=p_profile AND w.ready_at<=cutoff
    ORDER BY w.ready_at,w.document_id LIMIT 1 FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN RETURN; END IF;
    ticket := gen_random_uuid();
    chosen := context.embedding_writer(doc);
    UPDATE context.embedding_work SET lease=ticket,writer=chosen,ready_at=clock_timestamp()+interval '5 minutes'
    WHERE profile=p_profile AND document_id=doc;
    -- Retain the existing result type for workers in a rolling upgrade.
    writers := CASE WHEN chosen IS NULL THEN '{}'::uuid[] ELSE ARRAY[chosen] END;
    RETURN NEXT;
END;
$$;

CREATE OR REPLACE FUNCTION mcp.finish_embedding_work(ticket uuid, retry_seconds integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF retry_seconds IS NULL THEN
        -- Losing enrollment between claim and source reads can look like
        -- completion. Let the next eligible writer take over in that case.
        DELETE FROM context.embedding_work WHERE lease=ticket
            AND writer IS NOT DISTINCT FROM context.embedding_writer(document_id);
        IF FOUND THEN RETURN; END IF;
    END IF;
    UPDATE context.embedding_work SET ready_at=clock_timestamp()+make_interval(secs=>coalesce(retry_seconds,0)),
        lease=NULL,writer=NULL WHERE lease=ticket;
END;
$$;

-- Extraction can replace a page without changing the file checksum. Wait
-- out a concurrent replacement before the worker's final lease check.
CREATE FUNCTION context.lock_embedding_page(ticket uuid, attachment uuid, ver integer, page integer)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NOT context.has_scope('console:full') OR nullif(current_setting('myctx.agent_id',true),'') IS NOT NULL
        THEN RETURN false; END IF;
    PERFORM 1 FROM vault.file_pages p
    JOIN vault.files f ON f.id=p.file_id AND f.checksum=p.checksum
    JOIN context.documents d ON d.id=f.document_id
    WHERE d.id=context.embedding_work_document(ticket) AND d.archived_at IS NULL AND f.archived_at IS NULL
      AND context.file_embedding_access(d.space)>=2 AND NOT ('no-embed'=ANY(d.tags))
      AND f.id=attachment AND p.extractor=ver AND p.page_no=page
    FOR SHARE OF p;
    RETURN FOUND;
END;
$$;
REVOKE ALL ON FUNCTION context.lock_embedding_page(uuid,uuid,integer,integer) FROM PUBLIC;
ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_bound_work;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_bound_work();
    IF to_regrole('myctx_vault') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.lock_embedding_page(uuid,uuid,integer,integer) TO myctx_vault;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();

COMMENT ON FUNCTION context.search_norm(text) IS
    'Changing normalization requires rebuilding context.documents.search_tsv, context.title_terms and vault.file_terms.';
