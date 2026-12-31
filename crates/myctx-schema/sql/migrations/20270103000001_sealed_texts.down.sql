-- PostgreSQL has no key, so it cannot make encrypted texts and logins readable again.
DO $$
BEGIN
  IF EXISTS (SELECT FROM context.record_versions WHERE sealed IS NOT NULL) OR EXISTS (SELECT FROM ingest.sources)
     OR EXISTS (SELECT FROM mcp.blob_uploads WHERE sealed_description IS NOT NULL) THEN
    RAISE EXCEPTION 'The database has encrypted texts or logins. Restore the backup from before the upgrade'
      USING ERRCODE = '55000';
  END IF;
END $$;

CREATE DOMAIN context.credential_key_version AS smallint CHECK (value IN (1, 2));
ALTER TABLE ingest.sources
ADD COLUMN aad_owner text NOT NULL,
ADD COLUMN credentials_enc bytea NOT NULL CHECK (octet_length(credentials_enc) > 0),
ADD COLUMN credentials_nonce bytea NOT NULL CHECK (octet_length(credentials_nonce) = 12),
ADD COLUMN key_version context.credential_key_version DEFAULT 1 NOT NULL,
ADD CONSTRAINT chk_ingest_sources_aad_owner_non_empty CHECK (btrim(aad_owner) <> ''),
DROP COLUMN login;
COMMENT ON TABLE ingest.sources IS
'Per-user connected ingestion sources (IMAP, Paperless) with AES-256-GCM encrypted credentials. Keyed by owner_user_id -> context.users(id); aad_owner stores immutable AAD owner string (legacy slug or owner_user_id::text) so ciphertexts survive username renames with zero re-encryption. Row rules limit access to the owner.';

ALTER TABLE mcp.blob_uploads DROP COLUMN sealed_description;
ALTER TABLE context.record_versions DROP COLUMN sealed;
ALTER TABLE context.record_texts DROP COLUMN sealed;
DROP TABLE mcp.database_key;
DROP DOMAIN context.sealed_value;
