-- Rebuild the old tables. Each moment at which a field began or ended becomes one version.
CREATE TABLE vault.secrets (
  document_id uuid PRIMARY KEY REFERENCES context.documents (id),
  data jsonb NOT NULL CHECK (jsonb_typeof(data) = 'object'),
  updated_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  updated_at timestamptz DEFAULT now() NOT NULL,
  version integer DEFAULT 1 NOT NULL CHECK (version >= 1),
  key_versions jsonb,
  CONSTRAINT secrets_encrypted CHECK (
    NOT data @? 'strict $.*?(!(@.type() == "string") || !(@ like_regex "^v1:[0-9a-f]{16}:[A-Za-z0-9_-]+$"))'::jsonpath
  ),
  CONSTRAINT secrets_data_max_bytes CHECK (octet_length(data::text) <= 100000)
);
ALTER TABLE vault.secrets ENABLE ROW LEVEL SECURITY;
CREATE TABLE vault.secret_versions (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  document_id uuid NOT NULL REFERENCES context.documents (id),
  version integer NOT NULL CHECK (version >= 1),
  space context.space_name NOT NULL,
  data jsonb NOT NULL CHECK (jsonb_typeof(data) = 'object'),
  changed_fields text[] DEFAULT '{}' NOT NULL,
  changed_at timestamptz DEFAULT now() NOT NULL,
  changed_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  actor_app text,
  change_reason context.audit_reason,
  CONSTRAINT secret_versions_document_id_version_key UNIQUE (document_id, version),
  CONSTRAINT secret_versions_encrypted CHECK (
    NOT data @? 'strict $.*?(!(@.type() == "string") || !(@ like_regex "^v1:[0-9a-f]{16}:[A-Za-z0-9_-]+$"))'::jsonpath
  )
);
CREATE INDEX idx_vault_secret_versions_document_ver ON vault.secret_versions (document_id, version DESC);
ALTER TABLE vault.secret_versions ENABLE ROW LEVEL SECURITY;

-- A new version begins when the one before it ends, also if one save removed a field and added
-- another with its name. The audit log knows who removed a field.
CREATE TEMP TABLE fields ON COMMIT DROP AS
SELECT
  v.id,
  v.entry_id,
  e.document_id,
  e.name,
  v.value::text AS value,
  v.created_by,
  coalesce(v.replaced_at, e.archived_at) AS ended,
  coalesce(
    lag(v.replaced_at) OVER (PARTITION BY v.entry_id ORDER BY v.revision),
    greatest(
      v.created_at,
      lag(e.archived_at) OVER (PARTITION BY e.document_id, e.name ORDER BY v.created_at, v.revision)
    )
  ) AS began,
  (
    SELECT a.changed_by FROM context.audit_log a
    WHERE
      a.document_id = e.document_id AND a.table_name = 'vault.entries' AND a.action = 'UPDATE'
      AND a.new_data ->> 'entry_id' = e.id::text AND a.new_data ->> 'archived_at' IS NOT NULL
    ORDER BY a.id DESC LIMIT 1
  ) AS ended_by
FROM vault.field_versions v JOIN vault.entries e ON e.id = v.entry_id;

INSERT INTO vault.secret_versions (document_id, version, space, data, changed_fields, changed_at, changed_by)
SELECT
  m.document_id,
  row_number() OVER (PARTITION BY m.document_id ORDER BY m.at),
  d.space,
  coalesce((
    SELECT jsonb_object_agg(f.name, f.value) FROM fields f
    WHERE f.document_id = m.document_id AND f.began <= m.at AND (f.ended IS NULL OR f.ended > m.at)
  ), '{}'),
  array(
    SELECT DISTINCT f.name FROM fields f
    WHERE f.document_id = m.document_id AND m.at IN (f.began, f.ended)
    ORDER BY f.name
  ),
  m.at,
  coalesce(
    (
      SELECT f.created_by FROM fields f
      WHERE f.document_id = m.document_id AND f.began = m.at
      ORDER BY f.id LIMIT 1
    ),
    (
      SELECT f.ended_by FROM fields f
      WHERE f.document_id = m.document_id AND f.ended = m.at
      ORDER BY f.id LIMIT 1
    )
  )
FROM (
  SELECT
    document_id,
    began AS at
  FROM fields
  UNION
  SELECT
    document_id,
    ended
  FROM fields
  WHERE ended IS NOT NULL
) m JOIN context.documents d ON d.id = m.document_id;

INSERT INTO vault.secrets (document_id, data, updated_by, updated_at, version, key_versions)
SELECT DISTINCT ON (v.document_id)
  v.document_id,
  v.data,
  v.changed_by,
  v.changed_at,
  v.version,
  (
    SELECT jsonb_object_agg(f.name, b.version)
    FROM fields f JOIN vault.secret_versions b ON b.document_id = f.document_id AND b.changed_at = f.began
    WHERE f.document_id = v.document_id AND f.ended IS NULL
  )
FROM vault.secret_versions v
ORDER BY v.document_id, v.version DESC;

ALTER TABLE vault.secret_approvals DROP CONSTRAINT approval_target;
DELETE FROM vault.secret_approvals
WHERE decision <> 'always';
ALTER TABLE vault.secret_approvals ADD COLUMN secret_version integer;
UPDATE vault.secret_approvals a SET secret_version = (s.key_versions ->> a.key_name)::integer
FROM vault.secrets s
WHERE s.document_id = a.document_id AND a.key_name IS NOT NULL;
ALTER TABLE vault.secret_approvals DROP COLUMN field_id, ADD CONSTRAINT approval_target CHECK (
  file_id IS NULL AND key_name IS NOT NULL AND (decision = 'pending' OR secret_version IS NOT NULL)
  OR file_id IS NOT NULL AND key_name IS NULL AND secret_version IS NULL
);

ALTER TABLE vault.field_terms ADD COLUMN document_id uuid REFERENCES vault.secrets (document_id) ON DELETE CASCADE,
ADD COLUMN name text;
UPDATE vault.field_terms t SET document_id = f.document_id, name = f.name
FROM fields f
WHERE f.entry_id = t.entry_id AND f.ended IS NULL;
DELETE FROM vault.field_terms
WHERE name IS NULL;
ALTER TABLE vault.field_terms DROP COLUMN entry_id,
ALTER COLUMN document_id SET NOT NULL,
ALTER COLUMN name SET NOT NULL;
CREATE INDEX field_terms_document ON vault.field_terms (document_id);

-- Readers saw values from the next version after they got access.
ALTER TABLE context.document_members ADD COLUMN from_secret_version integer DEFAULT 1 NOT NULL
CHECK (from_secret_version >= 1);
ALTER TABLE context.document_circles ADD COLUMN from_secret_version integer DEFAULT 1 NOT NULL
CHECK (from_secret_version >= 1);
UPDATE context.document_members m SET from_secret_version = 1 + v.last
FROM (
  SELECT
    g.document_id,
    g.user_id,
    max(s.version) AS last
  FROM context.document_members g JOIN vault.secret_versions s
    ON s.document_id = g.document_id AND s.changed_at < g.added_at
  GROUP BY g.document_id, g.user_id
) v
WHERE (v.document_id, v.user_id) = (m.document_id, m.user_id);
UPDATE context.document_circles c SET from_secret_version = 1 + v.last
FROM (
  SELECT
    g.document_id,
    g.circle,
    max(s.version) AS last
  FROM context.document_circles g JOIN vault.secret_versions s
    ON s.document_id = g.document_id AND s.changed_at < g.added_at
  GROUP BY g.document_id, g.circle
) v
WHERE (v.document_id, v.circle) = (c.document_id, c.circle);

-- The old rules read the audit log by the names of the old tables.
UPDATE context.audit_log a SET
  table_name = 'vault.secrets',
  old_data = CASE WHEN a.old_data IS NOT NULL THEN jsonb_build_object('keys', jsonb_build_array(e.name)) END,
  new_data = CASE WHEN a.new_data IS NOT NULL THEN jsonb_build_object('keys', jsonb_build_array(e.name)) END,
  changed_fields = ARRAY[e.name]
FROM vault.entries e
WHERE
  a.table_name = 'vault.entries' AND a.action <> 'READ' AND a.document_id = e.document_id AND e.kind = 'field'
  AND coalesce(a.new_data ->> 'entry_id', a.old_data ->> 'entry_id') = e.id::text;
UPDATE context.audit_log SET
  table_name = 'vault.secrets', new_data = jsonb_build_object('keys', to_jsonb(changed_fields))
WHERE table_name = 'vault.entries' AND action = 'READ' AND changed_fields <> '{}';
UPDATE context.audit_log SET
  table_name = 'vault.files', new_data = jsonb_build_object('file_id', new_data -> 'versions' -> 0)
WHERE table_name = 'vault.entries' AND action = 'READ';
-- A record about a removed file has no version. Then it was the newest one.
UPDATE context.audit_log a SET
  table_name = 'vault.files',
  old_data = (a.old_data - ARRAY['entry_id', 'version_id', 'kind']) || jsonb_build_object('file_id', v.id),
  new_data = (a.new_data - ARRAY['entry_id', 'version_id', 'kind']) || jsonb_build_object('file_id', v.id)
FROM vault.file_versions v
WHERE
  a.table_name = 'vault.entries' AND v.entry_id = coalesce(a.new_data ->> 'entry_id', a.old_data ->> 'entry_id')::uuid
  AND CASE
    WHEN coalesce(a.new_data, a.old_data) ? 'version_id'
      THEN v.id = (coalesce(a.new_data, a.old_data) ->> 'version_id')::uuid
    ELSE v.replaced_at IS NULL
  END;
-- What is left is about files that an administrator deleted.
UPDATE context.audit_log SET table_name = 'vault.files'
WHERE table_name = 'vault.entries';
ALTER TABLE context.audit_log DROP CONSTRAINT audit_log_table_name_check,
ADD CONSTRAINT audit_log_table_name_check CHECK (
  table_name IN (
    'context.documents',
    'vault.secrets',
    'vault.files',
    'context.circles',
    'context.circle_members',
    'context.document_members',
    'context.document_circles',
    'context.document_links',
    'context.users',
    'mcp.user_invites',
    'mcp.user_identities'
  )
);

DROP TABLE vault.field_versions;
ALTER TABLE vault.file_versions DROP CONSTRAINT file_versions_entry;
ALTER TABLE vault.file_versions RENAME TO files;
ALTER TABLE vault.files RENAME COLUMN replaced_at TO archived_at;
ALTER TABLE vault.files RENAME CONSTRAINT file_versions_pkey TO files_pkey;
ALTER TABLE vault.files RENAME CONSTRAINT file_versions_created_by_fkey TO files_created_by_fkey;
ALTER TABLE vault.files RENAME CONSTRAINT file_versions_external_uri_check TO files_external_uri_check;
ALTER TABLE vault.files RENAME CONSTRAINT file_versions_size_bytes_check TO files_size_bytes_check;
DROP INDEX vault.file_versions_current, vault.file_versions_checksum;
ALTER TABLE vault.files
DROP CONSTRAINT file_versions_checksum_fkey,
DROP CONSTRAINT file_versions_contents,
DROP COLUMN kind,
ALTER COLUMN checksum TYPE text,
ALTER COLUMN revision SET DEFAULT 1,
ADD COLUMN document_id uuid CONSTRAINT files_document_id_fkey REFERENCES context.documents (id),
ADD COLUMN is_secret boolean DEFAULT FALSE NOT NULL,
ADD COLUMN attachment_id uuid,
ADD COLUMN superseded boolean DEFAULT FALSE NOT NULL;
UPDATE vault.files f SET
  document_id = e.document_id,
  is_secret = e.is_secret,
  attachment_id = (
    SELECT o.id FROM vault.files o
    WHERE o.entry_id = f.entry_id AND o.revision = 1 AND f.revision > 1
  ),
  superseded = f.archived_at IS NOT NULL,
  archived_at = coalesce(f.archived_at, e.archived_at),
  checksum = coalesce(f.checksum, '')
FROM vault.entries e
WHERE e.id = f.entry_id;
ALTER TABLE vault.files
DROP COLUMN entry_id,
ALTER COLUMN document_id SET NOT NULL,
ALTER COLUMN checksum SET DEFAULT '',
ALTER COLUMN checksum SET NOT NULL,
ADD COLUMN blob_sha256 text GENERATED ALWAYS AS (nullif(checksum, '')) STORED
CONSTRAINT files_blob_sha256_fkey REFERENCES vault.blobs (sha256),
ADD CONSTRAINT files_check CHECK (checksum <> '' OR external_uri IS NOT NULL),
ADD CONSTRAINT attachment_revision CHECK (
  (attachment_id IS NULL AND revision = 1 OR attachment_id IS NOT NULL AND revision > 1 AND attachment_id <> id)
  AND (NOT superseded OR archived_at IS NOT NULL)
);
DROP TABLE vault.entries;
CREATE INDEX idx_vault_files_document ON vault.files (document_id) WHERE archived_at IS NULL;
CREATE INDEX files_blob ON vault.files (blob_sha256);
CREATE UNIQUE INDEX uq_vault_files_document_uri ON vault.files (document_id, external_uri)
WHERE external_uri IS NOT NULL AND archived_at IS NULL;
CREATE INDEX secret_files_document ON vault.files (document_id) WHERE is_secret;
CREATE UNIQUE INDEX attachment_revisions ON vault.files (coalesce(attachment_id, id), revision);
CREATE UNIQUE INDEX attachment_head ON vault.files (coalesce(attachment_id, id)) WHERE NOT superseded;
DROP DOMAIN context.entry_kind, context.encrypted_value;

COMMENT ON TABLE context.audit_log IS
'Append-only, RLS-protected change & version history. For context.documents: old_data holds diff-only prior values and new_data holds the full snapshot at document_version (exposed via context.document_versions). vault.secrets logs key names only; vault.files logs metadata only. App roles have SELECT only.';
COMMENT ON TABLE context.documents IS
'Single searchable table for family & personal context (1 doc = 1 row, Markdown body, tags for people & topics). Active filter is archived_at IS NULL. Keep raw passport numbers / SSNs in vault.secrets.';

ANALYZE vault.files, vault.secrets, vault.secret_versions, vault.secret_approvals, vault.field_terms;
