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

-- Whether the caller may search the chunks of one record: it can read the record, and the space is indexed.
CREATE FUNCTION context.may_search_chunks(p_record_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.may_read(p_record_id) AND EXISTS (
    SELECT FROM context.records r WHERE r.id=p_record_id AND NOT ('no-embed'=ANY(r.tags))
      AND CASE r.kind WHEN 'file' THEN r.archived_at IS NULL AND context.file_embedding_access(r.space)>=1
          ELSE context.embedding_access(r.space)>=1 END)
$$;
GRANT EXECUTE ON FUNCTION context.may_search_chunks(uuid) TO myctx_user;

-- The same for all records at once, limited by the filters of a search: space, prefix, kind, tags and archived. The
-- caller sets these filters, so they can only take records away.
CREATE FUNCTION context.embedding_search_records() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH request AS MATERIALIZED (
    SELECT o->>'space' AS space,nullif(lower(btrim(o->>'prefix','/')),'') AS below,o->>'kind' AS kind,
      ARRAY(SELECT jsonb_array_elements_text(o->'tags')) AS tags,
      o IS NULL OR coalesce((o->>'archived')::boolean,false) AS archived,
      context.agent_allows_circle(o->>'space') AS in_circle
    FROM (SELECT nullif(current_setting('myctx.embedding_search',true),'')::jsonb) x (o)
  ), allowed AS MATERIALIZED (
    -- OFFSET 0 joins before the filters. Otherwise the plan expects them to leave one record, and compares each of
    -- thousands with all of my_records.
    SELECT r.id,r.kind,r.space FROM (
      SELECT d.id,d.kind,d.space,d.prefix,d.tags,d.archived_at
      FROM context.my_records() m JOIN context.records d ON d.id=m.record_id WHERE m.can_read OFFSET 0
    ) r CROSS JOIN request q
    WHERE NOT ('no-embed'=ANY(r.tags)) AND r.tags @> q.tags
      AND (r.archived_at IS NULL OR r.kind='document' AND q.archived)
      AND (q.kind IS NULL OR r.kind=q.kind)
      AND (q.below IS NULL OR lower(r.prefix)=q.below OR starts_with(lower(r.prefix),q.below || '/'))
      AND (q.space IS NULL OR r.space=q.space OR q.in_circle AND r.id IN (
        SELECT c.record_id FROM context.record_circles c WHERE c.circle=(SELECT space FROM request)))
  ), enrolled AS MATERIALIZED (
    -- OFFSET 0 keeps the check of the space after DISTINCT. Otherwise it runs for each record.
    SELECT kind,space FROM (SELECT DISTINCT kind,space FROM allowed OFFSET 0) s
    WHERE CASE kind WHEN 'file' THEN context.file_embedding_access(space) ELSE context.embedding_access(space) END >= 1
  )
  SELECT id FROM allowed JOIN enrolled USING (kind,space)
$$;
GRANT EXECUTE ON FUNCTION context.embedding_search_records() TO myctx_user;

-- pgvector is optional and can be installed later. Only the database owner runs this, on every migrate.
CREATE FUNCTION context.enable_native_embeddings() RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_extension WHERE extname='vector' AND extnamespace='public'::regnamespace) THEN
    RETURN;
  END IF;
  IF EXISTS (SELECT FROM pg_attribute WHERE attrelid='context.record_chunks'::regclass AND attname='embedding'
             AND atttypid='real[]'::regtype AND NOT attisdropped) THEN
    -- The native type enforces finite, non-null coordinates. Keep the
    -- model-specific dimension and nonzero checks.
    ALTER TABLE context.record_chunks
      DROP CONSTRAINT record_chunks_embedding,
      ALTER COLUMN embedding TYPE public.vector USING embedding::public.vector,
      ADD CONSTRAINT record_chunks_embedding CHECK (
        public.vector_dims(embedding) BETWEEN 2 AND 4096
        AND CASE WHEN starts_with(model,'compatible/v1/')
            THEN split_part(model,'/',3)=public.vector_dims(embedding)::text
            ELSE public.vector_dims(embedding)=1024 END
        AND 0::real <> ANY(embedding::real[])
      );
  END IF;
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

-- Whether a model runs on the same server, so it may have the text of sensitive records. Without a registry, the
-- worker says it for the one model of the configuration.
CREATE FUNCTION context.is_local_model(model_key text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE WHEN EXISTS (SELECT FROM context.embedding_models)
        THEN EXISTS (SELECT FROM context.embedding_models m WHERE m.model=model_key AND m.trusted_local)
        ELSE EXISTS (SELECT FROM context.embedding_queue_state s WHERE s.model=model_key AND s.protected) END
$$;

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

-- The spaces that are indexed, and whether their files are too.
CREATE FUNCTION context.embedding_spaces() RETURNS TABLE (space text, files boolean)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT u.username,e.include_files FROM context.users u JOIN context.embedding_users e ON e.user_id=u.id
    UNION ALL
    SELECT circle,include_files FROM context.embedding_circles
$$;

-- A batch can touch many pages of one file, or many records. Always
-- acquire queue rows in the same order as the initial profile backfill.
-- Files of a space that indexes only documents would fill the queue for nothing, and so would the trash,
-- where a purge can remove the record meanwhile.
CREATE FUNCTION context.enqueue_parents(parents uuid[]) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO context.embedding_work(profile,record_id)
    SELECT profile,doc FROM (
        SELECT name AS profile FROM context.embedding_models WHERE state<>'retired'
        UNION ALL SELECT 'default' WHERE NOT EXISTS (SELECT FROM context.embedding_models)
    ) profiles CROSS JOIN (
        SELECT d.id AS doc FROM context.records d WHERE d.id=ANY(parents) AND d.deleted_at IS NULL
          AND (d.kind='document' OR d.space IN (SELECT s.space FROM context.embedding_spaces() s WHERE s.files))
    ) docs
    WHERE EXISTS (SELECT FROM context.embedding_users)
    ORDER BY profile,doc
    ON CONFLICT (profile,record_id) DO UPDATE
        SET ready_at=excluded.ready_at,lease=NULL,writer=NULL
$$;

-- The vectors are shared across writers. Charging a different writer cannot
-- change the billing account of the record.
CREATE FUNCTION context.embedding_writer(doc uuid) RETURNS uuid
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT u.id FROM context.records d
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
    WHERE d.id=doc AND NOT ('no-embed'=ANY(d.tags)) AND d.deleted_at IS NULL
      AND (d.kind='document' OR d.archived_at IS NULL AND candidate.files AND e.include_files)
      AND context._account_record_access(d.id,u.id)>=2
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
        INSERT INTO context.embedding_work(profile,record_id)
        SELECT p_profile,d.id FROM context.records d JOIN context.embedding_spaces() s ON s.space=d.space
        WHERE d.deleted_at IS NULL AND NOT ('no-embed'=ANY(d.tags)) AND (d.kind='document' OR s.files)
        ORDER BY d.id
        ON CONFLICT (profile,record_id) DO UPDATE SET ready_at=excluded.ready_at,lease=NULL,writer=NULL;
    ELSE
        UPDATE context.embedding_queue_state SET last_seen=cutoff WHERE profile=p_profile
          AND model=p_model AND protected=p_protected AND extractors=p_extractors
          AND last_seen<cutoff-interval '15 seconds';
    END IF;
    cutoff := clock_timestamp();
    SELECT w.record_id INTO doc FROM context.embedding_work w
    WHERE w.profile=p_profile AND w.ready_at<=cutoff
    ORDER BY w.ready_at,w.record_id LIMIT 1 FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN RETURN; END IF;
    ticket := gen_random_uuid();
    chosen := context.embedding_writer(doc);
    UPDATE context.embedding_work SET lease=ticket,writer=chosen,ready_at=clock_timestamp()+interval '5 minutes'
    WHERE profile=p_profile AND record_id=doc;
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
            AND writer IS NOT DISTINCT FROM context.embedding_writer(record_id);
        IF FOUND THEN RETURN; END IF;
    END IF;
    UPDATE context.embedding_work SET ready_at=clock_timestamp()+make_interval(secs=>coalesce(retry_seconds,0)),
        lease=NULL,writer=NULL WHERE lease=ticket;
END;
$$;
GRANT EXECUTE ON FUNCTION mcp.finish_embedding_work(uuid, integer) TO myctx_mcp;

-- The record of a lease. The worker reads the text for a model only through this, so a sensitive one never goes to
-- an outside service.
CREATE FUNCTION context.embedding_work_record(ticket uuid) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT w.record_id FROM context.embedding_work w JOIN context.records r ON r.id=w.record_id
    WHERE w.lease=ticket AND current_setting('myctx.actor',true)='embedding-worker'
      AND context.has_scope('context:read') AND context.my_record_access(w.record_id)>=2
      AND (NOT r.sensitive OR EXISTS (SELECT FROM context.embedding_queue_state s
          WHERE s.profile=w.profile AND context.is_local_model(s.model)))
$$;
GRANT EXECUTE ON FUNCTION context.embedding_work_record(uuid) TO myctx_user;

-- Extraction can replace a page without changing the file checksum. Wait
-- out a concurrent replacement before the worker's final lease check.
CREATE FUNCTION context.lock_embedding_page(
  ticket uuid, attachment uuid, ver integer, page integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT context.has_scope('console:full') OR nullif(current_setting('myctx.agent_id',true),'') IS NOT NULL
        THEN RETURN false; END IF;
    -- A save locks the record before its pages and its jobs. In another order, the two could deadlock.
    PERFORM FROM context.records WHERE id=context.embedding_work_record(ticket) FOR SHARE;
    PERFORM 1 FROM context.record_pages p
    JOIN context.record_versions f ON f.id=p.version_id JOIN context.records d ON d.id=p.record_id
    WHERE d.id=context.embedding_work_record(ticket) AND d.archived_at IS NULL AND f.replaced_at IS NULL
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
       OR context.embedding_work_record(ticket) IS DISTINCT FROM doc
    THEN RETURN false; END IF;

    PERFORM FROM context.records WHERE id=doc FOR SHARE;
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
    WHERE w.profile=profile_name AND s.model=model_key AND w.record_id=doc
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

-- context.record_chunks
GRANT SELECT, INSERT ON context.record_chunks TO myctx_user;
CREATE POLICY read ON context.record_chunks FOR SELECT
USING (CASE
  WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on')
    THEN record_id IN (SELECT context.embedding_search_records())
  ELSE context.may_search_chunks(record_id)
END);
CREATE POLICY add ON context.record_chunks FOR INSERT
WITH CHECK (
  context.is_console()
  AND EXISTS (
    SELECT FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
    JOIN context.record_texts t ON t.record_id = r.id
    WHERE
      v.id = record_chunks.version_id AND r.id = record_chunks.record_id
      AND v.replaced_at IS null AND (r.kind = 'document' OR r.archived_at IS null) AND NOT ('no-embed' = any(r.tags))
      AND context.my_record_access(r.id) >= 2
      AND CASE r.kind
        WHEN 'file' THEN context.file_embedding_access(r.space) ELSE context.embedding_access(r.space)
      END >= 2
      AND (page_no > 0 OR end_char <= length(t.body))
  )
  AND (page_no = 0 OR EXISTS (
    SELECT FROM context.record_pages p
    WHERE
      p.version_id = record_chunks.version_id
      AND p.page_no = record_chunks.page_no
      AND p.extractor = record_chunks.extractor
      AND record_chunks.end_char <= length(p.body)
  ))
);

-- context.embedding_queue_state has row security and no policy, so only its owner can use it.
-- context.embedding_work has row security and no policy, so only its owner can use it.

-- Membership and grants are live predicates. Only changes to the text that was cut, or to whether it may be
-- searched, delete chunks. A name change leaves those of the pages.
CREATE FUNCTION context.clear_record_chunks() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP='TRUNCATE' THEN
    DELETE FROM context.record_chunks WHERE page_no>0;
  ELSIF TG_TABLE_NAME='record_pages' THEN
    DELETE FROM context.record_chunks WHERE version_id=OLD.version_id
      AND page_no=OLD.page_no AND extractor=OLD.extractor;
  ELSIF TG_TABLE_NAME='record_texts' THEN
    DELETE FROM context.record_chunks WHERE record_id=NEW.record_id AND page_no=0;
  ELSE
    DELETE FROM context.record_chunks c WHERE c.record_id=NEW.id AND (
      NEW.space<>OLD.space OR NEW.archived_at IS DISTINCT FROM OLD.archived_at OR 'no-embed'=ANY(NEW.tags)
      OR NEW.title<>OLD.title AND c.page_no=0
      -- Only a model on the same server may have a sensitive text.
      OR NEW.sensitive AND NOT context.is_local_model(c.model)
    );
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER clear_record_chunks AFTER UPDATE ON context.records
FOR EACH ROW
WHEN (
  old.title IS DISTINCT FROM new.title
  OR old.space IS DISTINCT FROM new.space
  OR old.archived_at IS DISTINCT FROM new.archived_at
  OR old.sensitive IS DISTINCT FROM new.sensitive
  OR ('no-embed' = any(old.tags)) IS DISTINCT FROM ('no-embed' = any(new.tags))
)
EXECUTE FUNCTION context.clear_record_chunks();
CREATE TRIGGER clear_text_chunks AFTER UPDATE OF body ON context.record_texts
FOR EACH ROW
WHEN (old.body IS DISTINCT FROM new.body)
EXECUTE FUNCTION context.clear_record_chunks();
CREATE TRIGGER purge_page_chunks AFTER TRUNCATE ON context.record_pages
FOR EACH STATEMENT EXECUTE FUNCTION context.clear_record_chunks();
CREATE TRIGGER clear_page_chunks AFTER DELETE OR UPDATE OF version_id,
extractor,
page_no,
body ON context.record_pages
FOR EACH ROW EXECUTE FUNCTION context.clear_record_chunks();

-- A worker may have been encoding when retirement began. Lock until commit,
-- so a purge either sees the entire publication or fences it out. Lock the record
-- too, because it can become sensitive while a model works on its text.
CREATE FUNCTION context.guard_embedding_publication() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    protected boolean;
BEGIN
    SELECT r.sensitive INTO protected FROM context.records r WHERE r.id=NEW.record_id FOR SHARE;
    PERFORM FROM context.embedding_models WHERE model=NEW.model AND state<>'retired' FOR SHARE;
    IF (FOUND OR NOT EXISTS (SELECT FROM context.embedding_models))
       AND (NOT protected OR context.is_local_model(NEW.model)) THEN
        RETURN NEW;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER guard_embedding_publication BEFORE INSERT ON context.record_chunks
FOR EACH ROW EXECUTE FUNCTION context.guard_embedding_publication();

CREATE FUNCTION context.queue_embedding() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_TABLE_NAME='records' THEN
        PERFORM context.enqueue_parents(ARRAY[NEW.id]);
    ELSIF TG_TABLE_NAME='record_pages' THEN
        PERFORM context.enqueue_parents(ARRAY(SELECT DISTINCT record_id FROM changed_pages));
    ELSE
        PERFORM context.enqueue_parents(ARRAY[NEW.record_id]);
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER queue_changed_record AFTER UPDATE ON context.records
FOR EACH ROW
WHEN (
  old.title IS DISTINCT FROM new.title
  OR old.space IS DISTINCT FROM new.space
  OR old.archived_at IS DISTINCT FROM new.archived_at
  OR old.sensitive IS DISTINCT FROM new.sensitive
  -- The trash drops the job, so work that was open must come back.
  OR old.deleted_at IS NOT null AND new.deleted_at IS null
  OR ('no-embed' = any(old.tags)) IS DISTINCT FROM ('no-embed' = any(new.tags))
)
EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_changed_text AFTER UPDATE OF body ON context.record_texts
FOR EACH ROW
WHEN (old.body IS DISTINCT FROM new.body)
EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_new_version AFTER INSERT ON context.record_versions
FOR EACH ROW
WHEN (new.kind = 'file' OR new.version = 1)
EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_page AFTER INSERT ON context.record_pages
REFERENCING NEW TABLE AS changed_pages FOR EACH STATEMENT EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_page_update AFTER UPDATE ON context.record_pages
REFERENCING NEW TABLE AS changed_pages FOR EACH STATEMENT EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_record_writer AFTER INSERT OR UPDATE ON context.record_members
FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_record_circle AFTER INSERT OR UPDATE ON context.record_circles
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
            SELECT d.id FROM context.records d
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
            SELECT d.id FROM context.records d
            WHERE d.space=affected AND NOT ('no-embed'=ANY(d.tags))
              AND EXISTS (SELECT FROM context.embedding_circles WHERE circle=affected)
            UNION ALL
            SELECT l.record_id FROM context.record_circles l JOIN context.records d ON d.id=l.record_id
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
