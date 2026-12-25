-- The server encrypts each secret value before it saves it. PostgreSQL keeps the field names, sees
-- whether a value changed, and refuses one that is not encrypted: v1:<key ID>:<nonce and ciphertext>.
-- It cannot encrypt existing values itself. NOT VALID leaves them for `myctx db encrypt-secrets`.
ALTER TABLE vault.secrets ADD CONSTRAINT secrets_encrypted CHECK (NOT data @?
  'strict $.* ? (!(@.type() == "string") || !(@ like_regex "^v1:[0-9a-f]{16}:[A-Za-z0-9_-]+$"))') NOT VALID;
ALTER TABLE vault.secret_versions ADD CONSTRAINT secret_versions_encrypted CHECK (NOT data @?
  'strict $.* ? (!(@.type() == "string") || !(@ like_regex "^v1:[0-9a-f]{16}:[A-Za-z0-9_-]+$"))') NOT VALID;

-- Room for the encrypted form of the 64 KiB that the server accepts.
ALTER TABLE vault.secrets DROP CONSTRAINT secrets_data_max_bytes,
  ADD CONSTRAINT secrets_data_max_bytes CHECK (octet_length(data::text) <= 100000);

-- The server checks its key before it knows any person. NULL stands for a value that is not encrypted.
CREATE FUNCTION mcp.secret_key_ids() RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT DISTINCT substring(f.value #>> '{}' FROM '^v1:([0-9a-f]{16}):[A-Za-z0-9_-]+$')
  FROM (SELECT data FROM vault.secrets UNION ALL SELECT data FROM vault.secret_versions) s
  CROSS JOIN LATERAL jsonb_each(s.data) f;
$$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM mcp.secret_key_ids() id WHERE id IS NULL) THEN
    ALTER TABLE vault.secrets VALIDATE CONSTRAINT secrets_encrypted;
    ALTER TABLE vault.secret_versions VALIDATE CONSTRAINT secret_versions_encrypted;
  END IF;
END;
$$;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_encrypted_secrets;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_encrypted_secrets();
  IF to_regrole('myctx_mcp') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION mcp.secret_key_ids() TO myctx_mcp;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles(), mcp.secret_key_ids() FROM PUBLIC;
SELECT context.grant_static_roles();
