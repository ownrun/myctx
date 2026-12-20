-- A job is one dirty parent per profile, regardless of how many pages were
-- uploaded. Only IDs and scheduling metadata are durable. Workers still
-- select the exact missing inputs in the enrolling user's transaction.
CREATE TABLE context.embedding_work (
    profile text NOT NULL,
    document_id uuid NOT NULL REFERENCES context.documents(id) ON DELETE CASCADE,
    ready_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease uuid UNIQUE,
    PRIMARY KEY (profile,document_id)
);
CREATE INDEX embedding_work_ready ON context.embedding_work(profile,ready_at,document_id);
CREATE INDEX embedding_work_parent ON context.embedding_work(document_id);
ALTER TABLE context.embedding_work ENABLE ROW LEVEL SECURITY;

-- Track the shape of each backfill, including the unregistered default.
CREATE TABLE context.embedding_queue_state (
    profile text PRIMARY KEY,
    model text NOT NULL,
    protected boolean NOT NULL,
    extractors integer[] NOT NULL
);
ALTER TABLE context.embedding_queue_state ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION context.queue_embedding() RETURNS trigger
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

CREATE TRIGGER queue_new_document AFTER INSERT ON context.documents
    FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_changed_document AFTER UPDATE ON context.documents
    FOR EACH ROW WHEN (OLD.title IS DISTINCT FROM NEW.title OR OLD.body IS DISTINCT FROM NEW.body
      OR OLD.space IS DISTINCT FROM NEW.space OR OLD.archived_at IS DISTINCT FROM NEW.archived_at
      OR ('no-embed'=ANY(OLD.tags)) IS DISTINCT FROM ('no-embed'=ANY(NEW.tags)))
    EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_file AFTER INSERT OR UPDATE OF filename,checksum,is_secret,document_id,archived_at ON vault.files
    FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_page AFTER INSERT OR UPDATE ON vault.file_pages
    FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_new_keys AFTER INSERT ON vault.secrets
    FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_changed_keys AFTER UPDATE ON vault.secrets
    FOR EACH ROW
    EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_document_writer AFTER INSERT OR UPDATE ON context.document_members
    FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_document_circle AFTER INSERT OR UPDATE ON context.document_circles
    FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();

-- Broad eligibility changes are rare. Request one fresh pass per profile,
-- without rebuilding vectors that are still present.
CREATE FUNCTION context.reset_embedding_queue() RETURNS trigger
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
CREATE TRIGGER queue_model AFTER INSERT ON context.embedding_models
    FOR EACH ROW EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_retirement AFTER UPDATE OF state ON context.embedding_models
    FOR EACH ROW WHEN (OLD.state='retired' OR NEW.state='retired')
    EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_user_enrollment AFTER INSERT OR UPDATE ON context.embedding_users
    FOR EACH ROW EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_circle_enrollment AFTER INSERT OR UPDATE ON context.embedding_circles
    FOR EACH ROW EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_circle_writer AFTER INSERT OR UPDATE ON context.circle_members
    FOR EACH ROW EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_enable_user AFTER UPDATE OF enabled ON context.users
    FOR EACH ROW WHEN (NEW.enabled AND NOT OLD.enabled) EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_restore_circle AFTER UPDATE OF archived_at ON context.circles
    FOR EACH ROW WHEN (NEW.archived_at IS NULL AND OLD.archived_at IS NOT NULL)
    EXECUTE FUNCTION context.reset_embedding_queue();

-- The login receives an opaque lease and eligible worker identities only.
-- Neither a document ID nor any content leaves the capability transaction.
CREATE FUNCTION mcp.claim_embedding_work(p_profile text,p_model text,p_local boolean,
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

CREATE FUNCTION context.embedding_work_document(ticket uuid) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT w.document_id FROM context.embedding_work w
    WHERE w.lease=ticket AND current_setting('myctx.actor',true)='embedding-worker'
      AND context.has_scope('context:read') AND context.my_document_access(w.document_id)>=2
$$;

CREATE OR REPLACE FUNCTION context.visible_embedding_targets()
RETURNS TABLE(doc uuid, attachment uuid, name text, passage boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH request AS MATERIALIZED (
    SELECT nullif(current_setting('myctx.embedding_search',true),'')::jsonb AS opts,
           context.has_scope('vault:read') AS can_read, context.has_scope('console:full') AS console
  ), job AS MATERIALIZED (
    SELECT nullif(current_setting('myctx.embedding_ticket',true),'')::uuid AS ticket
  ), sources AS MATERIALIZED (
    SELECT DISTINCT e.document_id,e.file_id,e.label,e.page_no>0 AS passage
    FROM context.target_embeddings e JOIN context.embedding_search_documents(true) d(id) ON d.id=e.document_id
    CROSS JOIN request r
    WHERE (SELECT ticket FROM job) IS NULL
      AND (r.opts IS NULL OR (e.model=r.opts->>'model' AND (r.opts->'extractors') @> to_jsonb(e.extractor)))
    UNION ALL
    -- The worker only needs existing targets on its leased parent. Check
    -- current writer access and enrollment before the usual source rules.
    SELECT DISTINCT e.document_id,e.file_id,e.label,e.page_no>0
    FROM context.target_embeddings e JOIN context.documents d ON d.id=e.document_id
    WHERE e.document_id=(SELECT context.embedding_work_document(ticket) FROM job WHERE ticket IS NOT NULL)
      AND d.archived_at IS NULL AND NOT ('no-embed'=ANY(d.tags))
      AND context.file_embedding_access(d.space)>=2 AND context.has_scope('console:full')
      AND nullif(current_setting('myctx.agent_id',true),'') IS NULL
  ), approved AS (
    SELECT a.document_id,a.file_id FROM vault.secret_approvals a JOIN vault.agents g USING (user_id,agent_id)
    WHERE a.user_id=(SELECT context._acting_enabled_user_id())
      AND a.agent_id=nullif(current_setting('myctx.agent_id',true),'')
      AND a.decision='always' AND g.client_id<>'external-as'
  )
  SELECT s.document_id,s.file_id,s.label,s.passage
  FROM sources s JOIN vault.files f ON f.id=s.file_id AND f.document_id=s.document_id AND f.filename=s.label
  CROSS JOIN request r
  WHERE f.archived_at IS NULL AND (
    (NOT f.is_secret AND r.can_read) OR
    (f.is_secret AND coalesce((r.opts->>'protected')::boolean,true) AND
      (NOT s.passage OR r.console OR (s.document_id,s.file_id) IN (SELECT document_id,file_id FROM approved)))
  )
  UNION ALL
  SELECT s.document_id,s.file_id,s.label,s.passage
  FROM sources s JOIN vault.secrets v ON v.document_id=s.document_id CROSS JOIN request r
  WHERE s.file_id IS NULL AND NOT s.passage AND v.data ? s.label AND coalesce((r.opts->>'protected')::boolean,true)
$$;

CREATE FUNCTION mcp.finish_embedding_work(ticket uuid, retry_seconds integer) RETURNS void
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

REVOKE ALL ON FUNCTION context.queue_embedding(),context.reset_embedding_queue(),
    context.embedding_work_document(uuid),mcp.claim_embedding_work(text,text,boolean,boolean,integer[]),
    mcp.finish_embedding_work(uuid,integer) FROM PUBLIC;
ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_embedding_queue;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_embedding_queue();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.embedding_work_document(uuid) TO myctx_user;
    END IF;
    IF to_regrole('myctx_mcp') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION mcp.claim_embedding_work(text,text,boolean,boolean,integer[]),
            mcp.finish_embedding_work(uuid,integer) TO myctx_mcp;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
