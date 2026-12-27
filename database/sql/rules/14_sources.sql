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

-- Whether a mail was imported before. The background sync asks this, also about the trash, so that it does not
-- bring back what a person deleted. An import that a person asks for may do that.
CREATE FUNCTION context.mail_is_known(p_key text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT NOT context.is_assistant() AND context.has_scope('sources:write') AND EXISTS (
    SELECT FROM context.records r WHERE r.external_key = p_key
      AND context._account_record_access(r.id, context._acting_enabled_user_id()) >= 1)
$$;
GRANT EXECUTE ON FUNCTION context.mail_is_known(text) TO myctx_user;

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
