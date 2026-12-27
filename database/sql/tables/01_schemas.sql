-- The schemas, the types of columns, and the functions that columns call.
-- Changing one of these needs a migration.

-- request_reported_name() names a table that comes later.
SET LOCAL check_function_bodies = off;

CREATE SCHEMA context;
CREATE SCHEMA vault;
CREATE SCHEMA mcp;
CREATE SCHEMA ingest;

-- Types for columns. The Rust type with the same name in `myctx-types` accepts the same values:
-- `space_name` is `SpaceName`. Change both together.

-- One line of text: no control characters, no space of any kind at the start or end.
CREATE DOMAIN context.line AS text
CHECK (value !~ '[\u0001-\u001f\u007f-\u009f]')
CHECK (value !~ '^[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]')
CHECK (value !~ '[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]$');
CREATE DOMAIN context.document_title AS context.line CHECK (char_length(value) BETWEEN 1 AND 300);
CREATE DOMAIN context.display_name AS context.line CHECK (char_length(value) <= 120);
CREATE DOMAIN context.short_description AS context.line CHECK (char_length(value) <= 500);
CREATE DOMAIN context.audit_reason AS context.line CHECK (char_length(value) BETWEEN 1 AND 500);
CREATE DOMAIN context.agent_name AS context.line CHECK (char_length(value) BETWEEN 1 AND 80);
CREATE DOMAIN context.source_name AS context.line CHECK (char_length(value) BETWEEN 1 AND 120);
CREATE DOMAIN context.upload_filename AS context.line CHECK (char_length(value) BETWEEN 1 AND 1024);
CREATE DOMAIN context.external_key AS context.line CHECK (char_length(value) BETWEEN 1 AND 200);
CREATE DOMAIN context.stored_oidc_issuer AS context.line CHECK (char_length(value) BETWEEN 1 AND 1024);
CREATE DOMAIN context.oidc_subject AS context.line CHECK (char_length(value) BETWEEN 1 AND 512);
CREATE DOMAIN context.embedding_model_key AS context.line CHECK (char_length(value) BETWEEN 1 AND 128);
CREATE DOMAIN context.imap_folder AS context.line
CHECK (char_length(value) BETWEEN 1 AND 200)
CHECK (value = 'INBOX' OR value !~ '^[Ii][Nn][Bb][Oo][Xx]$');

-- Any text. Search keeps one entry per document, and PostgreSQL limits it to 1 MB.
CREATE DOMAIN context.document_body AS text CHECK (char_length(value) <= 250000);

-- Names that start with a letter.
CREATE DOMAIN context.username AS text CHECK (value ~ '^[a-z][a-z0-9_]{0,62}$');
CREATE DOMAIN context.space_name AS text CHECK (value ~ '^[a-z][a-z0-9_-]{0,62}$');
CREATE DOMAIN context.circle_name AS context.space_name;
CREATE DOMAIN context.link_relation AS text CHECK (value ~ '^[a-z][a-z0-9_]{0,31}$');
CREATE DOMAIN context.store_name AS text CHECK (value ~ '^[a-z][a-z0-9_]{0,31}$' AND value NOT IN ('sha256', 'inline'));
CREATE DOMAIN context.oidc_provider_id AS text CHECK (value ~ '^[a-z0-9][a-z0-9_-]{0,31}$');
CREATE DOMAIN context.embedding_profile AS text CHECK (value ~ '^[a-z][a-z0-9_]{0,62}$');
-- What a log records. The logs keep names that the server no longer writes.
CREATE DOMAIN context.audit_action AS text CHECK (value ~ '^[a-z][a-z_.]{0,63}$');

CREATE DOMAIN context.sha256_hex AS text CHECK (value ~ '^[0-9a-f]{64}$');
CREATE DOMAIN context.agent_id AS context.sha256_hex;
CREATE DOMAIN context.generation_commitment AS context.sha256_hex;

-- Any character but control characters. Spaces alone are not a key.
CREATE DOMAIN context.secret_field_key AS text
CHECK (char_length(value) <= 128)
CHECK (value !~ '[\u0001-\u001f\u007f-\u009f]')
CHECK (value ~ '[^ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]');

-- One @ between a name and a domain. Capital letters stay as they came. The server also checks that
-- the domain can be a real one.
CREATE DOMAIN context.oidc_email AS text
CHECK (char_length(value) <= 320)
CHECK (value !~ '[\u0001-\u0020\u007f-\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]')
CHECK (value ~ '^[^@]+@[^@]+$');
CREATE DOMAIN context.mime_type AS text
CHECK (char_length(value) <= 128)
CHECK (value ~ '^[a-z0-9][a-z0-9.+_-]*/[a-z0-9][a-z0-9.+_-]*$');

-- The server encrypts each field before it saves it: v1:<key ID>:<nonce and ciphertext>. The rule
-- only keeps plain text out. The size of all fields of a document is limited when they are saved.
CREATE DOMAIN context.encrypted_value AS text
CHECK (value LIKE 'v1:%')
CHECK (value !~ '[^A-Za-z0-9_:-]')
CHECK (char_length(value) >= 21);

-- vault.entries says which kinds there are, together with the rule for the name of each.
CREATE DOMAIN context.entry_kind AS text;

-- Closed lists.
CREATE DOMAIN context.acl_role AS text CHECK (value IN ('read', 'write', 'owner'));
CREATE DOMAIN context.circle_access AS text CHECK (value IN ('read', 'write'));
CREATE DOMAIN context.approval_decision AS text CHECK (value IN ('pending', 'once', 'always'));
CREATE DOMAIN context.source_kind AS text CHECK (value IN ('imap', 'paperless'));
CREATE DOMAIN context.multipart_upload_status AS text CHECK (
  value IN ('initializing', 'open', 'completing', 'object_committed', 'published', 'abort_requested', 'aborted')
);
CREATE DOMAIN context.auth_transaction_purpose AS text CHECK (value IN ('login', 'invite', 'link', 'reauth'));
CREATE DOMAIN context.embedding_model_state AS text CHECK (value IN ('indexing', 'active', 'standby', 'retired'));
CREATE DOMAIN context.quota_resource AS text CHECK (
  value IN ('documents', 'content_bytes', 'file_bytes', 'embedding_bytes')
);
CREATE DOMAIN context.file_link_kind AS text CHECK (value IN ('download', 'secret', 'upload'));
CREATE DOMAIN context.upload_outcome AS text CHECK (value IN ('published', 'multipart', 'exhausted'));

-- SHA-256 of a random token. The database never holds the token.
CREATE DOMAIN context.token_hash AS bytea CHECK (octet_length(value) = 32);

-- Numbers.
CREATE DOMAIN context.imap_uid AS bigint CHECK (value BETWEEN 1 AND 4294967295);
CREATE DOMAIN context.imap_uid_validity AS bigint CHECK (value BETWEEN 1 AND 4294967295);
CREATE DOMAIN context.credential_key_version AS smallint CHECK (value IN (1, 2));
CREATE DOMAIN context.page_number AS integer CHECK (value BETWEEN 1 AND 100);

-- Only the same bearer may supply a request's reported-name snapshot.
-- A refreshed token may reuse the account's display label, never its nonce.
CREATE FUNCTION vault.request_reported_name() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(nullif(current_setting('myctx.reported_name',true),''),
    (SELECT h.reported_name FROM vault.agent_hints h,
      (SELECT nullif(current_setting('myctx.secret_client',true),'')::jsonb AS client) c
     WHERE h.user_id = context.acting_user_id() AND h.agent_id = vault.secret_agent_id(h.user_id,c.client)
       AND h.binding = c.client->>'binding' AND h.seen_at > now() - interval '1 day'))
$$;
REVOKE ALL ON FUNCTION vault.request_reported_name() FROM public;

CREATE FUNCTION context.valid_tags(p_tags text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog AS $$
  SELECT p_tags IS NOT NULL
    AND coalesce(array_ndims(p_tags), 1) = 1
    AND cardinality(p_tags) <= 50
    AND NOT EXISTS (
      SELECT 1
      FROM unnest(p_tags) AS t
      WHERE t IS NULL
        OR t = ''
        OR t <> btrim(t)
        OR t <> lower(t)
        OR char_length(t) > 64
        OR t ~ '[[:cntrl:]]'
    );
$$;
REVOKE ALL ON FUNCTION context.valid_tags(text[]) FROM public;
