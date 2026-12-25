-- Row rules for mail and Paperless sources. The server works on them as the person who owns them,
-- like on records. Its own login loses direct access.
ALTER TABLE ingest.sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE ingest.imap_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE ingest.email_triage ENABLE ROW LEVEL SECURITY;
ALTER TABLE ingest.audit_log ENABLE ROW LEVEL SECURITY;

CREATE POLICY own_read ON ingest.sources FOR SELECT
  USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:read'));
CREATE POLICY own_insert ON ingest.sources FOR INSERT
  WITH CHECK (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));
CREATE POLICY own_update ON ingest.sources FOR UPDATE
  USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));
CREATE POLICY own_delete ON ingest.sources FOR DELETE
  USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));

-- The subquery follows the rules of ingest.sources.
CREATE POLICY own_source ON ingest.imap_cursors
  USING (context.has_scope('sources:write')
    AND EXISTS (SELECT FROM ingest.sources s WHERE s.id = source_id));

CREATE POLICY own_read ON ingest.email_triage FOR SELECT
  USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:read'));
CREATE POLICY own_insert ON ingest.email_triage FOR INSERT
  WITH CHECK (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write')
    AND EXISTS (SELECT FROM ingest.sources s WHERE s.id = source_id));
CREATE POLICY own_delete ON ingest.email_triage FOR DELETE
  USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));

CREATE POLICY own_insert ON ingest.audit_log FOR INSERT
  WITH CHECK (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));

COMMENT ON TABLE ingest.sources IS 'Per-user connected ingestion sources (IMAP, Paperless) with AES-256-GCM encrypted credentials. Keyed by owner_user_id -> context.users(id); aad_owner stores immutable AAD owner string (legacy slug or owner_user_id::text) so ciphertexts survive username renames with zero re-encryption. Row rules limit access to the owner.';
COMMENT ON TABLE ingest.email_triage IS 'Per-user hash-only triage state (dismissed/skipped feed items). Stores only source-bound email:<source32>:<hash24> or paperless:<source32>:<doc_id> keys (zero subject, sender, title, or body). Row rules limit access to the owner.';
COMMENT ON TABLE ingest.audit_log IS 'Append-only audit log for /sources authentication, source mutations, and sync runs with non-secret key/session attribution. The server can only add entries; never logs passwords, cookies, or ciphertext.';

-- The scheduler has to find work before it knows the person. It gets no names, settings or
-- passwords. The revision shows it whether a source changed before it was loaded.
CREATE FUNCTION ingest.sources_to_sync() RETURNS TABLE (source_id uuid, owner_user_id uuid, revision timestamptz, due boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT s.id, s.owner_user_id, s.updated_at,
    s.kind = 'imap' AND coalesce(s.config->>'sync_mode', 'auto') <> 'manual'
      AND (s.next_sync_at IS NULL OR s.next_sync_at <= now())
  FROM ingest.sources s JOIN context.users u ON u.id = s.owner_user_id AND u.enabled
  WHERE s.enabled
  ORDER BY s.next_sync_at NULLS FIRST, s.created_at;
$$;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_source_rules;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_source_rules();
  IF to_regrole('myctx_mcp') IS NOT NULL THEN
    REVOKE ALL ON ingest.sources, ingest.imap_cursors, ingest.email_triage, ingest.audit_log
      FROM myctx_mcp;
    GRANT EXECUTE ON FUNCTION ingest.sources_to_sync() TO myctx_mcp;
  END IF;
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT USAGE ON SCHEMA ingest TO myctx_user;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.sources, ingest.imap_cursors TO myctx_user;
    GRANT SELECT, INSERT, DELETE ON ingest.email_triage TO myctx_user;
    GRANT INSERT ON ingest.audit_log TO myctx_user;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles(), ingest.sources_to_sync() FROM PUBLIC;
SELECT context.grant_static_roles();
