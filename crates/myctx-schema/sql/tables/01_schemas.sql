-- The schemas, the types of columns, and the functions that columns call.
-- Changing one of these needs a migration.

CREATE SCHEMA context;
CREATE SCHEMA mcp;
CREATE SCHEMA ingest;

-- Types for columns. The Rust type with the same name accepts the same values: `space_name` is `SpaceName`.
-- Most are in `myctx-types`, and the step for `dbtype-lint` in `database.yml` names the others. Change both together.

-- One line of text: no control characters, no space of any kind at the start or end.
CREATE DOMAIN context.line AS text
CHECK (value !~ '[\u0001-\u001f\u007f-\u009f]')
CHECK (value !~ '^[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]')
CHECK (value !~ '[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]$');
CREATE DOMAIN context.record_title AS context.line CHECK (char_length(value) BETWEEN 1 AND 1024);
CREATE DOMAIN context.display_name AS context.line CHECK (char_length(value) <= 120);
CREATE DOMAIN context.short_description AS context.line CHECK (char_length(value) <= 500);
CREATE DOMAIN context.audit_reason AS context.line CHECK (char_length(value) BETWEEN 1 AND 500);
CREATE DOMAIN context.agent_name AS context.line CHECK (char_length(value) BETWEEN 1 AND 80);
CREATE DOMAIN context.connected_account_name AS context.line CHECK (char_length(value) BETWEEN 1 AND 120);
CREATE DOMAIN context.upload_filename AS context.line CHECK (char_length(value) BETWEEN 1 AND 1024);
CREATE DOMAIN context.external_key AS context.line CHECK (char_length(value) BETWEEN 1 AND 200);
CREATE DOMAIN context.stored_oidc_issuer AS context.line CHECK (char_length(value) BETWEEN 1 AND 1024);
CREATE DOMAIN context.oidc_subject AS context.line CHECK (char_length(value) BETWEEN 1 AND 512);
CREATE DOMAIN context.embedding_model_key AS context.line CHECK (char_length(value) BETWEEN 1 AND 128);
CREATE DOMAIN context.sync_part AS context.line CHECK (char_length(value) BETWEEN 1 AND 200);

-- The place of a record in its space, such as Travel/2026. Empty if it has none. No part is empty, and
-- no space touches a slash.
CREATE DOMAIN context.record_prefix AS context.line
CHECK (char_length(value) <= 500)
CHECK (value !~ '^/|/$|//|/ | /');

-- Any text of any length.
CREATE DOMAIN context.document_body AS text;

-- The eight bytes that identify the database key in a sealed value.
CREATE DOMAIN context.key_id AS bytea CHECK (octet_length(value) = 8);

-- An encrypted text or login. It is 49 bytes longer than the readable one. The first byte names the format, so
-- readable text does not fit.
CREATE DOMAIN context.sealed_value AS bytea
CHECK (octet_length(value) >= 49)
CHECK (substring(value FROM 1 FOR 1) = '\x02');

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

-- One @ between a name and a domain. Capital letters stay as they came. The server also checks that
-- the domain can be a real one.
CREATE DOMAIN context.oidc_email AS text
CHECK (char_length(value) <= 320)
CHECK (value !~ '[\u0001-\u0020\u007f-\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]')
CHECK (value ~ '^[^@]+@[^@]+$');
CREATE DOMAIN context.mime_type AS text
CHECK (char_length(value) <= 128)
CHECK (value ~ '^[a-z0-9][a-z0-9.+_-]*/[a-z0-9][a-z0-9.+_-]*$');

-- Closed lists.
CREATE DOMAIN context.acl_role AS text CHECK (value IN ('read', 'write', 'owner'));
CREATE DOMAIN context.circle_access AS text CHECK (value IN ('read', 'write'));
CREATE DOMAIN context.record_kind AS text CHECK (value IN ('document', 'file'));
-- What an assistant may do with a record. Each level includes the one before it.
CREATE DOMAIN context.record_level AS text CHECK (value IN ('find', 'read', 'edit'));
-- What an assistant did in one call, under the name that the action has in MCP.
CREATE DOMAIN context.call_action AS text CHECK (
  value IN (
    'create', 'update', 'restore_version', 'move', 'share', 'unshare', 'set_role', 'leave', 'add_member',
    'remove_member', 'mark_sensitive', 'mark_ordinary', 'archive', 'restore', 'delete', 'link', 'unlink',
    'archive_mail', 'unarchive_mail', 'draft_mail', 'delete_mail', 'save_connected_file', 'delete_connected_file',
    'send_mail', 'dismiss', 'undismiss'
  )
);
CREATE DOMAIN context.connector_kind AS text CHECK (value IN ('imap', 'paperless', 'bitwarden'));
-- What assistants may do with a connected account: use it, ask the person first, or only know that it is there.
CREATE DOMAIN context.account_access AS text CHECK (value IN ('allow', 'ask', 'deny'));
-- What myctx did with a mail in a mailbox.
CREATE DOMAIN context.mail_action AS text CHECK (value IN ('archive', 'unarchive', 'draft', 'delete', 'send'));
CREATE DOMAIN context.file_change_state AS text CHECK (value IN ('done', 'failed', 'unknown'));
-- Unknown until the mail server has answered, and for good if it never does.
CREATE DOMAIN context.mail_change_state AS text CHECK (value IN ('done', 'failed', 'unknown'));
CREATE DOMAIN context.multipart_upload_status AS text CHECK (
  value IN ('initializing', 'open', 'completing', 'object_committed', 'published', 'abort_requested', 'aborted')
);
CREATE DOMAIN context.auth_transaction_purpose AS text CHECK (value IN ('login', 'invite', 'link', 'reauth'));
CREATE DOMAIN context.embedding_model_state AS text CHECK (value IN ('indexing', 'active', 'standby', 'retired'));
CREATE DOMAIN context.quota_resource AS text CHECK (
  value IN ('documents', 'content_bytes', 'file_bytes', 'embedding_bytes')
);
CREATE DOMAIN context.file_link_kind AS text CHECK (value IN ('download', 'upload'));
CREATE DOMAIN context.upload_outcome AS text CHECK (value IN ('published', 'multipart', 'exhausted'));

-- SHA-256 of a random token. The database never holds the token.
CREATE DOMAIN context.token_hash AS bytea CHECK (octet_length(value) = 32);

-- Numbers.
CREATE DOMAIN context.page_number AS integer CHECK (value BETWEEN 1 AND 100);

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
