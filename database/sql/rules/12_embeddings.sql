-- What semantic search can index and find.

CREATE FUNCTION context.embedding_access(p_space text) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context, pg_temp AS $$
  SELECT CASE
    WHEN NOT EXISTS (SELECT FROM context.embedding_users
                     WHERE user_id = context._acting_enabled_user_id()) THEN 0::smallint
    WHEN p_space = context.acting_user() THEN 3::smallint
    WHEN EXISTS (SELECT FROM context.embedding_circles WHERE circle = p_space)
      THEN context.my_circle_access(p_space)
    ELSE 0::smallint
  END;
$$;
GRANT EXECUTE ON FUNCTION context.embedding_access(text) TO myctx_user;

-- The agent ID is bound by with_user_tx to the authenticated account and
-- registration. An unidentifiable client cannot hold a persistent approval.
-- This predicate grants search only. Download and reveal still use get_secret.
CREATE FUNCTION context.search_target_kind(doc uuid, attachment uuid, name text, page integer) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  protected boolean;
BEGIN
  IF uid IS NULL OR NOT context.has_scope('context:read')
     OR NOT coalesce(context._document_access_for_user(doc,uid) >= 1,false)
     OR NOT EXISTS (SELECT FROM context.documents WHERE id=doc AND archived_at IS NULL)
  THEN RETURN NULL; END IF;
  IF attachment IS NULL THEN
    IF page=0 AND EXISTS (
      SELECT FROM vault.entries e
      WHERE e.document_id=doc AND e.kind='field' AND e.name=search_target_kind.name AND e.archived_at IS NULL
    ) THEN RETURN 'secret_field'; END IF;
    RETURN NULL;
  END IF;
  SELECT e.is_secret INTO protected FROM vault.file_versions f JOIN vault.entries e ON e.id=f.entry_id
    WHERE f.id=attachment AND e.document_id=doc AND f.filename=search_target_kind.name AND f.replaced_at IS NULL AND e.archived_at IS NULL;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF NOT protected THEN
    IF context.has_scope('vault:read') THEN RETURN 'file'; END IF;
  ELSIF page=0 OR context.has_scope('console:full') OR EXISTS (
    SELECT FROM vault.secret_approvals a JOIN vault.agents g USING (user_id,agent_id)
    WHERE a.user_id=uid AND a.agent_id=nullif(current_setting('myctx.agent_id',true),'')
      AND a.document_id=doc AND a.file_id=attachment AND a.decision='always'
      AND g.client_id <> 'external-as'
  ) THEN RETURN 'secret_file';
  END IF;
  RETURN NULL;
END;
$$;
GRANT EXECUTE ON FUNCTION context.search_target_kind(uuid, uuid, text, integer) TO myctx_user;

CREATE FUNCTION context.file_embedding_access(target_space text) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN EXISTS (
    SELECT FROM context.embedding_users u WHERE u.user_id=context._acting_enabled_user_id()
      AND u.include_files
  ) AND (target_space=context.acting_user() OR EXISTS (
    SELECT FROM context.embedding_circles c WHERE c.circle=target_space AND c.include_files
  )) THEN context.embedding_access(target_space) ELSE 0::smallint END
$$;
GRANT EXECUTE ON FUNCTION context.file_embedding_access(text) TO myctx_user;

-- Check enrollment per space and access per source, once per statement.
-- Read only the source keys as owner to avoid recursing into the policy.
-- This function is also callable directly, so enforce enrollment, opt-out
-- and the complete document, agent and source checks here. Page zero is
-- a name. Approval to search a name never implies approval for its text.
-- Resolve the same sources as search_target_kind in a batch. A protected
-- name is not permission to score text. An approval must match this file,
-- document, enabled user and registered agent.
CREATE FUNCTION context.visible_embedding_targets() RETURNS TABLE (
  doc uuid, attachment uuid, name text, passage boolean
)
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
  FROM sources s JOIN vault.file_versions f ON f.id=s.file_id AND f.filename=s.label
  JOIN vault.entries e ON e.id=f.entry_id AND e.document_id=s.document_id
  CROSS JOIN request r
  WHERE f.replaced_at IS NULL AND e.archived_at IS NULL AND (
    (NOT e.is_secret AND r.can_read) OR
    (e.is_secret AND coalesce((r.opts->>'protected')::boolean,true) AND
      (NOT s.passage OR r.console OR (s.document_id,s.file_id) IN (SELECT document_id,file_id FROM approved)))
  )
  UNION ALL
  SELECT s.document_id,s.file_id,s.label,s.passage
  FROM sources s JOIN vault.entries e ON e.document_id=s.document_id AND e.kind='field' AND e.name=s.label
  CROSS JOIN request r
  WHERE s.file_id IS NULL AND NOT s.passage AND e.archived_at IS NULL AND coalesce((r.opts->>'protected')::boolean,true)
$$;
GRANT EXECUTE ON FUNCTION context.visible_embedding_targets() TO myctx_user;

-- The read threshold of _document_access_for_user, evaluated as sets.
-- Direct and live circle grants are additive. A selected agent can only
-- narrow their union. Search settings are untrusted filters, never grants.
CREATE FUNCTION context.embedding_search_documents(files boolean) RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH request AS MATERIALIZED (
    SELECT context._acting_enabled_user_id() AS uid,
           nullif(current_setting('myctx.agent_id',true),'') AS aid,
           nullif(current_setting('myctx.embedding_search',true),'')::jsonb AS opts
    WHERE context.has_scope('context:read')
  ), caller AS MATERIALIZED (
    SELECT r.uid,r.aid,coalesce(g.selected_only,false) AS limited,
           r.opts->>'space' AS space,
           ARRAY(SELECT jsonb_array_elements_text(r.opts->'tags')) AS tags,
           NOT files AND coalesce((r.opts->>'archived')::boolean,false) AS archived
    FROM request r LEFT JOIN vault.agents g ON g.user_id=r.uid AND g.agent_id=r.aid
    WHERE r.uid IS NOT NULL AND (r.aid IS NULL OR g.agent_id IS NOT NULL)
  ), docs AS MATERIALIZED (
    SELECT d.id,d.space FROM context.documents d CROSS JOIN caller u
    WHERE d.id IN (SELECT context.search_readable_documents())
      AND (u.archived OR d.archived_at IS NULL) AND NOT ('no-embed'=ANY(d.tags))
      AND d.tags @> u.tags
      AND (u.space IS NULL OR d.space=u.space OR d.id IN (
        SELECT l.document_id FROM context.document_circles l JOIN caller x ON l.circle=x.space
        WHERE NOT x.limited OR EXISTS (
          SELECT FROM vault.agent_circles a WHERE a.user_id=x.uid AND a.agent_id=x.aid AND a.circle=l.circle
        )
      ))
  ), spaces AS MATERIALIZED (
    SELECT DISTINCT space FROM docs
  ), enrolled AS MATERIALIZED (
    SELECT space FROM spaces WHERE CASE WHEN files THEN context.file_embedding_access(space)
                                       ELSE context.embedding_access(space) END >= 1
  )
  SELECT d.id FROM docs d JOIN enrolled USING (space)
$$;
GRANT EXECUTE ON FUNCTION context.embedding_search_documents(boolean) TO myctx_user;

-- pgvector is optional and can be installed later. Only the database owner runs this, on every migrate.
CREATE FUNCTION context.enable_native_embeddings() RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  rel regclass;
BEGIN
  IF NOT EXISTS (SELECT FROM pg_extension WHERE extname='vector' AND extnamespace='public'::regnamespace) THEN
    RETURN;
  END IF;
  FOREACH rel IN ARRAY ARRAY['context.document_embeddings'::regclass,'context.target_embeddings'::regclass] LOOP
    IF EXISTS (SELECT FROM pg_attribute WHERE attrelid=rel AND attname='embedding'
               AND atttypid='real[]'::regtype AND NOT attisdropped) THEN
      -- The native type enforces finite, non-null coordinates. Keep the
      -- model-specific dimension and nonzero checks for both tables.
      EXECUTE format($ddl$
        ALTER TABLE %s
          DROP CONSTRAINT document_embeddings_embedding_check,
          ALTER COLUMN embedding TYPE public.vector USING embedding::public.vector,
          ADD CONSTRAINT document_embeddings_embedding_check CHECK (
            public.vector_dims(embedding) BETWEEN 2 AND 4096
            AND CASE WHEN starts_with(model,'compatible/v1/')
                THEN split_part(model,'/',3)=public.vector_dims(embedding)::text
                ELSE public.vector_dims(embedding)=1024 END
            AND 0::real <> ANY(embedding::real[])
          )
      $ddl$,rel);
    END IF;
  END LOOP;
END;
$$;

-- Empty registry preserves the existing single-provider deployment. Once
-- managed, a missing active profile must never select a different encoder.
CREATE FUNCTION context.active_embedding_model() RETURNS TABLE (name text, model text, trusted_local boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.name,m.model,m.trusted_local FROM context.embedding_models m WHERE m.state='active'
    UNION ALL
    SELECT 'default',NULL,NULL WHERE NOT EXISTS (SELECT FROM context.embedding_models)
$$;
GRANT EXECUTE ON FUNCTION context.active_embedding_model() TO myctx_user;

CREATE FUNCTION mcp.embedding_worker_enabled(profile text, model_key text, local_only boolean) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM context.embedding_models
        WHERE name=profile AND model=model_key AND trusted_local=local_only AND state<>'retired')
        OR (profile='default' AND NOT EXISTS (SELECT FROM context.embedding_models))
$$;
GRANT EXECUTE ON FUNCTION mcp.embedding_worker_enabled(text, text, boolean) TO myctx_mcp;

CREATE FUNCTION mcp.embedding_worker_failed(model_key text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE context.embedding_models SET failed_passes=failed_passes+1,last_failure_at=now()
    WHERE model=model_key AND state<>'retired'
$$;
GRANT EXECUTE ON FUNCTION mcp.embedding_worker_failed(text) TO myctx_mcp;

-- A batch can touch many pages of one document, or many documents. Always
-- acquire queue rows in the same order as the initial profile backfill.
CREATE FUNCTION context.enqueue_parents(parents uuid[]) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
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

-- Both kinds of input are shared across writers. A file-enabled writer
-- covers the widest set. Charging a different writer cannot change the
-- document's billing account.
CREATE FUNCTION context.embedding_writer(doc uuid) RETURNS uuid
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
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

-- The login receives an opaque lease and eligible worker identities only.
-- Neither a document ID nor any content leaves the capability transaction.
CREATE FUNCTION mcp.claim_embedding_work(
  p_profile text, p_model text, p_local boolean, p_protected boolean, p_extractors integer[]
) RETURNS TABLE (ticket uuid, writers uuid[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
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
GRANT EXECUTE ON FUNCTION mcp.claim_embedding_work(text, text, boolean, boolean, integer[]) TO myctx_mcp;

CREATE FUNCTION mcp.finish_embedding_work(ticket uuid, retry_seconds integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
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
GRANT EXECUTE ON FUNCTION mcp.finish_embedding_work(uuid, integer) TO myctx_mcp;

CREATE FUNCTION context.embedding_work_document(ticket uuid) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT w.document_id FROM context.embedding_work w
    WHERE w.lease=ticket AND current_setting('myctx.actor',true)='embedding-worker'
      AND context.has_scope('context:read') AND context.my_document_access(w.document_id)>=2
$$;
GRANT EXECUTE ON FUNCTION context.embedding_work_document(uuid) TO myctx_user;

-- Extraction can replace a page without changing the file checksum. Wait
-- out a concurrent replacement before the worker's final lease check.
CREATE FUNCTION context.lock_embedding_page(
  ticket uuid, attachment uuid, ver integer, page integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT context.has_scope('console:full') OR nullif(current_setting('myctx.agent_id',true),'') IS NOT NULL
        THEN RETURN false; END IF;
    PERFORM 1 FROM vault.file_pages p
    JOIN vault.file_versions f ON f.id=p.file_id AND f.checksum=p.checksum
    JOIN vault.entries e ON e.id=f.entry_id JOIN context.documents d ON d.id=e.document_id
    WHERE d.id=context.embedding_work_document(ticket) AND d.archived_at IS NULL
      AND f.replaced_at IS NULL AND e.archived_at IS NULL
      AND context.file_embedding_access(d.space)>=2 AND NOT ('no-embed'=ANY(d.tags))
      AND f.id=attachment AND p.extractor=ver AND p.page_no=page
    FOR SHARE OF p;
    RETURN FOUND;
END;
$$;
GRANT EXECUTE ON FUNCTION context.lock_embedding_page(uuid, uuid, integer, integer) TO myctx_user;

-- Call after locking the source and before inserting the first vector.
-- Queue rows remain private. A worker can lock only its own current job.
CREATE FUNCTION context.lock_embedding_claim(ticket uuid, doc uuid, model_key text) RETURNS boolean
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    profile_name text;
    deadline timestamptz;
BEGIN
    IF NOT context.has_scope('context:write')
       OR nullif(current_setting('myctx.agent_id',true),'') IS NOT NULL
       OR context.embedding_work_document(ticket) IS DISTINCT FROM doc
    THEN RETURN false; END IF;

    -- Retirement locks the model before deleting its jobs. Take these
    -- locks in the same order, ahead of the model guard on vector inserts.
    SELECT m.name INTO profile_name FROM context.embedding_models m
    WHERE m.model=model_key AND m.state<>'retired' FOR SHARE;
    IF NOT FOUND THEN
        IF EXISTS (SELECT FROM context.embedding_models) THEN RETURN false; END IF;
        profile_name := 'default';
    END IF;

    -- A concurrent takeover changes the ticket. PostgreSQL rechecks the
    -- locked row after waiting. Check the deadline after any wait as well.
    SELECT w.ready_at INTO deadline FROM context.embedding_work w
    JOIN context.embedding_queue_state s ON s.profile=w.profile
    WHERE w.profile=profile_name AND s.model=model_key AND w.document_id=doc
      AND w.lease=ticket AND w.writer=context._acting_enabled_user_id()
    FOR UPDATE OF w;
    RETURN FOUND AND deadline>clock_timestamp();
END;
$$;
GRANT EXECUTE ON FUNCTION context.lock_embedding_claim(uuid, uuid, text) TO myctx_user;

CREATE FUNCTION context.embedding_cutoff(model_key text) RETURNS double precision
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce((SELECT m.max_distance FROM context.embedding_models m WHERE m.model=model_key),0.5)
$$;
GRANT EXECUTE ON FUNCTION context.embedding_cutoff(text) TO myctx_user;

-- context.embedding_models has row security and no policy, so only its owner can use it.
-- context.embedding_users has row security and no policy, so only its owner can use it.
-- context.embedding_circles has row security and no policy, so only its owner can use it.

-- context.document_embeddings
GRANT SELECT, INSERT ON context.document_embeddings TO myctx_user;
CREATE POLICY embeddings_insert ON context.document_embeddings FOR INSERT
WITH CHECK (context.has_scope('context:write') AND EXISTS (
  SELECT 1 FROM context.documents i
  WHERE
    i.id = document_embeddings.document_id
    AND context.embedding_access(i.space) >= 2
    AND context.my_document_access(i.id) >= 2
    AND NOT ('no-embed' = ANY(i.tags))
    AND document_embeddings.end_char <= LENGTH(i.body)
));
CREATE POLICY embeddings_read ON context.document_embeddings FOR SELECT
USING (
  (SELECT context.has_scope('context:read'))
  AND CASE
    WHEN (SELECT NULLIF(CURRENT_SETTING('myctx.embedding_search', true), '')) IS NOT null
      THEN document_id IN (SELECT context.embedding_search_documents(false))
    ELSE EXISTS (
      SELECT FROM context.documents i
      WHERE
        i.id = document_embeddings.document_id
        AND context.embedding_access(i.space) >= 1
        AND NOT ('no-embed' = ANY(i.tags))
    )
  END
);

-- context.target_embeddings
GRANT SELECT ON context.target_embeddings TO myctx_user;
GRANT INSERT ON context.target_embeddings TO myctx_user;
-- Keep the parent document's RLS in force as the caller. Use a non-null
-- key for field names since SQL IN never matches NULL against NULL.
CREATE POLICY target_read ON context.target_embeddings FOR SELECT
USING ((SELECT context.has_scope('context:read')));
CREATE POLICY target_insert ON context.target_embeddings FOR INSERT
WITH CHECK (
  context.has_scope('console:full')
  AND CURRENT_SETTING('myctx.actor', true) = 'embedding-worker'
  AND EXISTS (
    SELECT FROM context.documents i
    WHERE
      i.id = target_embeddings.document_id
      AND i.archived_at IS null
      AND context.embedding_access(i.space) >= 2
      AND context.my_document_access(i.id) >= 2
      AND NOT ('no-embed' = ANY(i.tags))
  )
  AND context.search_target_kind(document_id, file_id, label, page_no) IS NOT null
  AND (page_no = 0 OR EXISTS (
    SELECT FROM vault.file_pages p
    JOIN vault.file_versions f ON f.id = p.file_id AND f.checksum = p.checksum
    WHERE
      p.file_id = target_embeddings.file_id
      AND p.page_no = target_embeddings.page_no
      AND p.extractor = target_embeddings.extractor
      AND target_embeddings.end_char <= LENGTH(p.body)
  ))
);
CREATE POLICY file_enrollment ON context.target_embeddings AS RESTRICTIVE
USING ((document_id, COALESCE(file_id::text, ''), label, page_no > 0) IN (
  SELECT
    doc,
    COALESCE(attachment::text, ''),
    name,
    passage
  FROM context.visible_embedding_targets()
))
WITH CHECK (EXISTS (
  SELECT FROM context.documents i
  WHERE i.id = target_embeddings.document_id AND context.file_embedding_access(i.space) >= 2
));

-- context.embedding_queue_state has row security and no policy, so only its owner can use it.
-- context.embedding_work has row security and no policy, so only its owner can use it.

CREATE FUNCTION context.clear_document_embeddings() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, pg_temp AS $$
BEGIN
  DELETE FROM context.document_embeddings WHERE document_id = OLD.id;
  RETURN NULL;
END;
$$;
CREATE TRIGGER clear_document_embeddings AFTER UPDATE ON context.documents
FOR EACH ROW
WHEN (
  old.title IS DISTINCT FROM new.title
  OR old.body IS DISTINCT FROM new.body
  OR old.space IS DISTINCT FROM new.space
  OR old.archived_at IS DISTINCT FROM new.archived_at
  OR ('no-embed' = ANY(old.tags)) IS DISTINCT FROM ('no-embed' = ANY(new.tags))
)
EXECUTE FUNCTION context.clear_document_embeddings();

-- Membership, grants and protection are live predicates. Only changes to
-- indexed inputs or their lifecycle require invalidating cached vectors.
CREATE FUNCTION context.clear_target_embeddings() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP='TRUNCATE' THEN
    DELETE FROM context.target_embeddings WHERE page_no>0;
  ELSIF TG_TABLE_NAME='documents' THEN
    DELETE FROM context.target_embeddings WHERE document_id=OLD.id;
  ELSIF TG_TABLE_NAME='entries' THEN
    IF OLD.kind='file' THEN
      DELETE FROM context.target_embeddings t USING vault.file_versions f WHERE f.entry_id=OLD.id AND t.file_id=f.id;
    ELSE
      DELETE FROM context.target_embeddings WHERE document_id=OLD.document_id AND file_id IS NULL AND label=OLD.name;
    END IF;
  ELSIF TG_TABLE_NAME='file_versions' THEN
    DELETE FROM context.target_embeddings WHERE file_id=OLD.id;
  ELSE
    DELETE FROM context.target_embeddings WHERE file_id=OLD.file_id
      AND page_no=OLD.page_no AND extractor=OLD.extractor;
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER clear_document_targets AFTER UPDATE ON context.documents
FOR EACH ROW
WHEN (
  old.space IS DISTINCT FROM new.space
  OR old.archived_at IS DISTINCT FROM new.archived_at
  OR ('no-embed' = ANY(old.tags)) IS DISTINCT FROM ('no-embed' = ANY(new.tags))
)
EXECUTE FUNCTION context.clear_target_embeddings();
-- Only the name of a field is indexed, so a new value changes nothing.
CREATE TRIGGER clear_entry_targets AFTER UPDATE OF archived_at ON vault.entries
FOR EACH ROW EXECUTE FUNCTION context.clear_target_embeddings();
CREATE TRIGGER clear_replaced_targets AFTER UPDATE OF replaced_at ON vault.file_versions
FOR EACH ROW EXECUTE FUNCTION context.clear_target_embeddings();
CREATE TRIGGER purge_page_targets AFTER TRUNCATE ON vault.file_pages
FOR EACH STATEMENT EXECUTE FUNCTION context.clear_target_embeddings();
CREATE TRIGGER clear_page_targets AFTER DELETE OR UPDATE OF file_id,
checksum,
extractor,
page_no,
body ON vault.file_pages
FOR EACH ROW EXECUTE FUNCTION context.clear_target_embeddings();

-- A worker may have been encoding when retirement began. Lock until commit,
-- so a purge either sees the entire publication or fences it out.
CREATE FUNCTION context.guard_embedding_publication() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM FROM context.embedding_models WHERE model=NEW.model AND state<>'retired' FOR SHARE;
    IF FOUND OR NOT EXISTS (SELECT FROM context.embedding_models) THEN
        RETURN NEW;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER guard_embedding_publication BEFORE INSERT ON context.document_embeddings
FOR EACH ROW EXECUTE FUNCTION context.guard_embedding_publication();
CREATE TRIGGER guard_embedding_publication BEFORE INSERT ON context.target_embeddings
FOR EACH ROW EXECUTE FUNCTION context.guard_embedding_publication();

CREATE FUNCTION context.queue_embedding() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_TABLE_NAME='documents' THEN
        PERFORM context.enqueue_parents(ARRAY[NEW.id]);
    ELSIF TG_TABLE_NAME='file_pages' THEN
        PERFORM context.enqueue_parents(ARRAY(
            SELECT DISTINCT e.document_id FROM changed_pages p JOIN vault.file_versions f ON f.id=p.file_id
            JOIN vault.entries e ON e.id=f.entry_id
        ));
    ELSIF TG_TABLE_NAME='file_versions' THEN
        PERFORM context.enqueue_parents(ARRAY(SELECT document_id FROM vault.entries WHERE id=NEW.entry_id));
    ELSE
        PERFORM context.enqueue_parents(ARRAY[NEW.document_id]);
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER queue_new_document AFTER INSERT ON context.documents
FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_changed_document AFTER UPDATE ON context.documents
FOR EACH ROW
WHEN (
  old.title IS DISTINCT FROM new.title
  OR old.body IS DISTINCT FROM new.body
  OR old.space IS DISTINCT FROM new.space
  OR old.archived_at IS DISTINCT FROM new.archived_at
  OR ('no-embed' = ANY(old.tags)) IS DISTINCT FROM ('no-embed' = ANY(new.tags))
)
EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_new_file AFTER INSERT ON vault.file_versions
FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_new_field AFTER INSERT ON vault.entries
FOR EACH ROW
WHEN (new.kind = 'field')
EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_changed_entry AFTER UPDATE OF is_secret, archived_at ON vault.entries
FOR EACH ROW
WHEN (new.kind = 'file' OR new.archived_at IS null)
EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_page AFTER INSERT ON vault.file_pages
REFERENCING NEW TABLE AS changed_pages FOR EACH STATEMENT EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_page_update AFTER UPDATE ON vault.file_pages
REFERENCING NEW TABLE AS changed_pages FOR EACH STATEMENT EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_document_writer AFTER INSERT OR UPDATE ON context.document_members
FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_document_circle AFTER INSERT OR UPDATE ON context.document_circles
FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();

-- Enrollment and membership changes are local to spaces and grant links.
-- A writer can gain document access via a different circle from its space.
CREATE FUNCTION context.reset_embedding_queue() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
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
CREATE TRIGGER queue_model AFTER INSERT ON context.embedding_models
FOR EACH ROW EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_retirement AFTER UPDATE OF state ON context.embedding_models
FOR EACH ROW
WHEN (old.state = 'retired' OR new.state = 'retired')
EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_user_enrollment AFTER INSERT OR UPDATE ON context.embedding_users
FOR EACH ROW EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_circle_enrollment AFTER INSERT OR UPDATE ON context.embedding_circles
FOR EACH ROW EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_circle_writer AFTER INSERT OR UPDATE ON context.circle_members
FOR EACH ROW EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_enable_user AFTER UPDATE OF enabled ON context.users
FOR EACH ROW
WHEN (new.enabled AND NOT old.enabled)
EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_restore_circle AFTER UPDATE OF archived_at ON context.circles
FOR EACH ROW
WHEN (new.archived_at IS null AND old.archived_at IS NOT null)
EXECUTE FUNCTION context.reset_embedding_queue();
