-- Only the person who connected a source can use it.

CREATE FUNCTION context.lock_sync_source(
  src uuid, revision timestamp with time zone, mailbox text, generation bigint, watermark bigint
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    current_generation bigint;
    current_uid bigint;
BEGIN
    PERFORM FROM ingest.sources s WHERE s.id=src AND s.enabled AND s.updated_at=revision
        AND s.owner_user_id=context._acting_enabled_user_id()
        AND current_setting('myctx.actor',true)='email-sync' AND context.has_scope('sources:write')
        FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT uidvalidity,last_uid INTO current_generation,current_uid
        FROM ingest.imap_cursors WHERE source_id=src AND folder=mailbox;
    RETURN current_generation IS NOT DISTINCT FROM generation
        AND current_uid IS NOT DISTINCT FROM watermark;
END;
$$;
GRANT EXECUTE ON FUNCTION context.lock_sync_source(uuid, timestamp with time zone, text, bigint, bigint)
TO myctx_user;

-- The scheduler has to find work before it knows the person. It gets no names, settings or
-- passwords. The revision shows it whether a source changed before it was loaded.
CREATE FUNCTION ingest.sources_to_sync() RETURNS TABLE (
  source_id uuid, owner_user_id uuid, revision timestamp with time zone, due boolean
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT s.id, s.owner_user_id, s.updated_at,
    s.kind = 'imap' AND coalesce(s.config->>'sync_mode', 'auto') <> 'manual'
      AND (s.next_sync_at IS NULL OR s.next_sync_at <= now())
  FROM ingest.sources s JOIN context.users u ON u.id = s.owner_user_id AND u.enabled
  WHERE s.enabled
  ORDER BY s.next_sync_at NULLS FIRST, s.created_at;
$$;
GRANT EXECUTE ON FUNCTION ingest.sources_to_sync() TO myctx_mcp;

-- Several servers can share this database. The one that gets a ticket syncs the source. If it
-- stops, another one can take over after a few minutes.
CREATE FUNCTION ingest.claim_sync(src uuid) RETURNS uuid
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO ingest.sync_claims AS c (source_id, ticket, expires_at)
  SELECT s.id, gen_random_uuid(), clock_timestamp() + interval '5 minutes'
  FROM ingest.sources s WHERE s.id = src
  ON CONFLICT (source_id) DO UPDATE SET ticket = excluded.ticket, expires_at = excluded.expires_at
    WHERE c.expires_at <= clock_timestamp()
  RETURNING c.ticket;
$$;
GRANT EXECUTE ON FUNCTION ingest.claim_sync(uuid) TO myctx_mcp;

-- Every transaction that saves a result calls this first. The time has to be longer than one
-- IMAP session. The lock on the source makes edits wait for the save.
CREATE FUNCTION ingest.renew_sync(held uuid, revision timestamp with time zone) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM FROM ingest.sources s JOIN ingest.sync_claims c ON c.source_id = s.id
  WHERE c.ticket = held AND s.enabled AND s.updated_at = revision
    AND s.owner_user_id = context._acting_enabled_user_id() AND context.has_scope('sources:write')
  FOR UPDATE OF s;
  IF NOT FOUND THEN RETURN false; END IF;
  UPDATE ingest.sync_claims SET expires_at = clock_timestamp() + interval '5 minutes'
  WHERE ticket = held AND expires_at > clock_timestamp();
  RETURN FOUND;
END;
$$;
GRANT EXECUTE ON FUNCTION ingest.renew_sync(uuid, timestamp with time zone) TO myctx_user;

CREATE FUNCTION ingest.release_sync(held uuid) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  DELETE FROM ingest.sync_claims WHERE ticket = held;
$$;
GRANT EXECUTE ON FUNCTION ingest.release_sync(uuid) TO myctx_mcp;

-- ingest.sources
GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.sources TO myctx_user;
CREATE POLICY own_read ON ingest.sources FOR SELECT
USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:read'));
CREATE POLICY own_insert ON ingest.sources FOR INSERT
WITH CHECK (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));
CREATE POLICY own_update ON ingest.sources FOR UPDATE
USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));
CREATE POLICY own_delete ON ingest.sources FOR DELETE
USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));

-- ingest.imap_cursors
GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.imap_cursors TO myctx_user;
-- The subquery follows the rules of ingest.sources.
CREATE POLICY own_source ON ingest.imap_cursors
USING (
  context.has_scope('sources:write')
  AND EXISTS (
    SELECT FROM ingest.sources s
    WHERE s.id = imap_cursors.source_id
  )
);

-- ingest.email_triage
GRANT SELECT, INSERT, DELETE ON ingest.email_triage TO myctx_user;
CREATE POLICY own_read ON ingest.email_triage FOR SELECT
USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:read'));
CREATE POLICY own_insert ON ingest.email_triage FOR INSERT
WITH CHECK (
  owner_user_id = context.acting_user_id()
  AND context.has_scope('sources:write')
  AND EXISTS (
    SELECT FROM ingest.sources s
    WHERE s.id = email_triage.source_id
  )
);
CREATE POLICY own_delete ON ingest.email_triage FOR DELETE
USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));

-- ingest.audit_log
GRANT INSERT ON ingest.audit_log TO myctx_user;
CREATE POLICY own_insert ON ingest.audit_log FOR INSERT
WITH CHECK (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));

-- updated_at is the revision observed by both sync and the header cache.
CREATE FUNCTION ingest.bump_source_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    NEW.updated_at := greatest(clock_timestamp(), OLD.updated_at + interval '1 microsecond');
    RETURN NEW;
END;
$$;
CREATE TRIGGER bump_source_revision BEFORE UPDATE ON ingest.sources
FOR EACH ROW EXECUTE FUNCTION ingest.bump_source_revision();
