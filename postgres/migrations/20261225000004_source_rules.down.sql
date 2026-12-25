DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_source_rules() RENAME TO grant_static_roles;
DROP FUNCTION ingest.sources_to_sync();

COMMENT ON TABLE ingest.sources IS 'Per-user connected ingestion sources (IMAP, Paperless) with AES-256-GCM encrypted credentials. Keyed by owner_user_id -> context.users(id); aad_owner stores immutable AAD owner string (legacy slug or owner_user_id::text) so ciphertexts survive username renames with zero re-encryption. Accessed solely by myctx_mcp.';
COMMENT ON TABLE ingest.email_triage IS 'Per-user hash-only triage state (dismissed/skipped feed items). Stores only source-bound email:<source32>:<hash24> or paperless:<source32>:<doc_id> keys (zero subject, sender, title, or body). Granted SELECT, INSERT, DELETE only to myctx_mcp.';
COMMENT ON TABLE ingest.audit_log IS 'Append-only audit log for /sources authentication, source mutations, and sync runs with non-secret key/session attribution. Granted SELECT, INSERT only to myctx_mcp; never logs passwords, cookies, or ciphertext.';

DROP POLICY own_insert ON ingest.audit_log;
DROP POLICY own_delete ON ingest.email_triage;
DROP POLICY own_insert ON ingest.email_triage;
DROP POLICY own_read ON ingest.email_triage;
DROP POLICY own_source ON ingest.imap_cursors;
DROP POLICY own_delete ON ingest.sources;
DROP POLICY own_update ON ingest.sources;
DROP POLICY own_insert ON ingest.sources;
DROP POLICY own_read ON ingest.sources;
ALTER TABLE ingest.audit_log DISABLE ROW LEVEL SECURITY;
ALTER TABLE ingest.email_triage DISABLE ROW LEVEL SECURITY;
ALTER TABLE ingest.imap_cursors DISABLE ROW LEVEL SECURITY;
ALTER TABLE ingest.sources DISABLE ROW LEVEL SECURITY;

DO $$
BEGIN
  IF to_regrole('myctx_user') IS NOT NULL THEN
    REVOKE ALL ON ingest.sources, ingest.imap_cursors, ingest.email_triage, ingest.audit_log
      FROM myctx_user;
  END IF;
END;
$$;
-- Gives the server's login its direct access back.
SELECT context.grant_static_roles();
