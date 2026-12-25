DO $$
BEGIN
  IF EXISTS (SELECT FROM mcp.secret_key_ids() id WHERE id IS NOT NULL) THEN
    RAISE EXCEPTION 'secret values are encrypted and older versions cannot read them'
      USING ERRCODE = '55000', HINT = 'Restore the backup from before the upgrade.';
  END IF;
END;
$$;
DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_encrypted_secrets() RENAME TO grant_static_roles;
DROP FUNCTION mcp.secret_key_ids();
ALTER TABLE vault.secret_versions DROP CONSTRAINT secret_versions_encrypted;
ALTER TABLE vault.secrets DROP CONSTRAINT secrets_encrypted, DROP CONSTRAINT secrets_data_max_bytes,
  ADD CONSTRAINT secrets_data_max_bytes CHECK (octet_length(data::text) <= 65536);
