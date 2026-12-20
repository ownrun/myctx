DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_bound_work() RENAME TO grant_static_roles;
DROP FUNCTION context.lock_embedding_page(uuid,uuid,integer,integer);
DROP TRIGGER queue_page ON vault.file_pages;
DROP TRIGGER queue_page_update ON vault.file_pages;
CREATE TRIGGER queue_page AFTER INSERT OR UPDATE ON vault.file_pages
    FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();

CREATE OR REPLACE FUNCTION context.queue_embedding() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    doc uuid;
BEGIN
    IF TG_TABLE_NAME='secrets' AND TG_OP='UPDATE' THEN
        IF OLD.data ?& ARRAY(SELECT jsonb_object_keys(NEW.data)) THEN RETURN NULL; END IF;
    END IF;
    IF TG_TABLE_NAME='documents' THEN
        doc := NEW.id;
    ELSIF TG_TABLE_NAME='file_pages' THEN
        SELECT document_id INTO doc FROM vault.files WHERE id=NEW.file_id;
    ELSE
        doc := NEW.document_id;
    END IF;
    IF doc IS NULL OR NOT EXISTS (SELECT FROM context.embedding_users) THEN RETURN NULL; END IF;
    -- Cancel any outstanding acknowledgement. A completed HTTP request
    -- must never erase a newer edit, even when the document ID is unchanged.
    INSERT INTO context.embedding_work(profile,document_id)
    SELECT profile,doc FROM (
        SELECT name AS profile FROM context.embedding_models WHERE state<>'retired'
        UNION ALL SELECT 'default' WHERE NOT EXISTS (SELECT FROM context.embedding_models)
    ) profiles ORDER BY profile
    ON CONFLICT (profile,document_id) DO UPDATE SET ready_at=excluded.ready_at,lease=NULL;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION context.reset_embedding_queue() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_TABLE_NAME='embedding_models' THEN
        DELETE FROM context.embedding_queue_state WHERE profile=NEW.name;
        DELETE FROM context.embedding_work w WHERE NOT EXISTS (
            SELECT FROM context.embedding_models m WHERE m.name=w.profile AND m.state<>'retired'
        );
    ELSE
        DELETE FROM context.embedding_queue_state;
    END IF;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION mcp.claim_embedding_work(p_profile text,p_model text,p_local boolean,
    p_protected boolean,p_extractors integer[])
RETURNS TABLE(ticket uuid,writers uuid[]) LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    doc uuid;
    cutoff timestamptz;
BEGIN
    IF to_regtype('public.vector') IS NULL
        OR NOT mcp.embedding_worker_enabled(p_profile,p_model,p_local) THEN RETURN; END IF;
    IF NOT EXISTS (SELECT FROM context.embedding_queue_state s WHERE s.profile=p_profile
        AND s.model=p_model AND s.protected=p_protected AND s.extractors=p_extractors) THEN
        INSERT INTO context.embedding_queue_state AS s VALUES (p_profile,p_model,p_protected,p_extractors)
        ON CONFLICT (profile) DO UPDATE SET model=excluded.model,protected=excluded.protected,
            extractors=excluded.extractors
        WHERE (s.model,s.protected,s.extractors) IS DISTINCT FROM
              (excluded.model,excluded.protected,excluded.extractors);
        IF FOUND THEN
            INSERT INTO context.embedding_work(profile,document_id)
            SELECT p_profile,d.id FROM context.documents d WHERE NOT ('no-embed'=ANY(d.tags))
              AND (d.space IN (SELECT u.username FROM context.users u JOIN context.embedding_users e ON e.user_id=u.id)
                OR d.space IN (SELECT circle FROM context.embedding_circles))
            ORDER BY d.id
            ON CONFLICT (profile,document_id) DO UPDATE SET ready_at=excluded.ready_at,lease=NULL;
        END IF;
    END IF;
    cutoff := clock_timestamp();
    SELECT w.document_id INTO doc FROM context.embedding_work w
    WHERE w.profile=p_profile AND w.ready_at<=cutoff
    ORDER BY w.ready_at,w.document_id LIMIT 1 FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN RETURN; END IF;
    ticket := gen_random_uuid();
    UPDATE context.embedding_work SET lease=ticket,ready_at=clock_timestamp()+interval '5 minutes'
    WHERE profile=p_profile AND document_id=doc;
    writers := ARRAY(
        SELECT u.id FROM context.documents d JOIN context.users u ON u.enabled
        JOIN context.embedding_users e ON e.user_id=u.id
        LEFT JOIN context.embedding_circles c ON c.circle=d.space
        WHERE d.id=doc AND NOT ('no-embed'=ANY(d.tags))
          AND (d.space=u.username OR (c.circle IS NOT NULL AND context._circle_access_for_user(c.circle,u.id)>=2))
          AND context._account_document_access(d.id,u.id)>=2
        ORDER BY (e.include_files AND (d.space=u.username OR c.include_files)) DESC NULLS LAST,u.id
    );
    RETURN NEXT;
END;
$$;

CREATE OR REPLACE FUNCTION mcp.finish_embedding_work(ticket uuid, retry_seconds integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF retry_seconds IS NULL THEN
        DELETE FROM context.embedding_work WHERE lease=ticket;
    ELSE
        UPDATE context.embedding_work SET ready_at=clock_timestamp()+make_interval(secs=>retry_seconds),lease=NULL
        WHERE lease=ticket;
    END IF;
END;
$$;

DROP FUNCTION context.enqueue_parents(uuid[]),context.embedding_writer(uuid);
ALTER TABLE context.embedding_queue_state DROP COLUMN last_seen;
ALTER TABLE context.embedding_work DROP COLUMN writer;
COMMENT ON FUNCTION context.search_norm(text) IS
    'Search text normalisation shared by context.search_vector and context.search. Changing it requires recomputing context.documents.search_tsv.';
