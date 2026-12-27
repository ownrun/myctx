-- Give each file and each secret field one row, and keep their versions in tables of their own.
-- See docs/decisions/0016-vault-entries-and-versions.md.
DO $$
BEGIN
  IF EXISTS (
    SELECT FROM (SELECT data FROM vault.secrets UNION ALL SELECT data FROM vault.secret_versions) s
    CROSS JOIN LATERAL jsonb_each(s.data) f
    WHERE jsonb_typeof(f.value) <> 'string' OR f.value #>> '{}' !~ '^v1:[0-9a-f]{16}:[A-Za-z0-9_-]+$'
  ) THEN
    RAISE EXCEPTION 'The database has secret values that are not encrypted. Run "myctx db encrypt-secrets" of version 0.1.10 first. Nothing was changed.';
  END IF;
END;
$$;

CREATE DOMAIN context.encrypted_value AS text
CHECK (value LIKE 'v1:%')
CHECK (value !~ '[^A-Za-z0-9_:-]')
CHECK (char_length(value) >= 21);
CREATE DOMAIN context.entry_kind AS text;

CREATE TABLE vault.entries (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  document_id uuid NOT NULL REFERENCES context.documents (id),
  kind context.entry_kind NOT NULL,
  name text,
  is_secret boolean DEFAULT FALSE NOT NULL,
  archived_at timestamptz,
  CONSTRAINT entries_kind CHECK (
    CASE kind WHEN 'file' THEN name IS NULL WHEN 'field' THEN name IS NOT NULL AND is_secret ELSE FALSE END
  ),
  CONSTRAINT entries_id_kind UNIQUE (id, kind)
);
CREATE INDEX entries_document ON vault.entries (document_id);
CREATE UNIQUE INDEX entries_field_name ON vault.entries (document_id, name) WHERE archived_at IS NULL;
ALTER TABLE vault.entries ENABLE ROW LEVEL SECURITY;

-- A row of vault.files is already one version. Rename the table, so that links, approvals, page text
-- and search data keep pointing at it.
INSERT INTO vault.entries (id, document_id, kind, is_secret, archived_at)
SELECT DISTINCT ON (coalesce(attachment_id, id))
  coalesce(attachment_id, id),
  document_id,
  'file',
  is_secret,
  archived_at
FROM vault.files
ORDER BY coalesce(attachment_id, id), revision DESC;
ALTER TABLE vault.files RENAME TO file_versions;
ALTER TABLE vault.file_versions RENAME COLUMN archived_at TO replaced_at;
ALTER TABLE vault.file_versions RENAME CONSTRAINT files_pkey TO file_versions_pkey;
ALTER TABLE vault.file_versions RENAME CONSTRAINT files_created_by_fkey TO file_versions_created_by_fkey;
ALTER TABLE vault.file_versions RENAME CONSTRAINT files_external_uri_check TO file_versions_external_uri_check;
ALTER TABLE vault.file_versions RENAME CONSTRAINT files_size_bytes_check TO file_versions_size_bytes_check;
ALTER TABLE vault.file_versions
DROP CONSTRAINT files_check,
DROP CONSTRAINT attachment_revision,
DROP COLUMN blob_sha256,
ALTER COLUMN checksum DROP DEFAULT,
ALTER COLUMN checksum DROP NOT NULL,
ALTER COLUMN revision DROP DEFAULT,
ADD COLUMN entry_id uuid;
UPDATE vault.file_versions SET
  entry_id = coalesce(attachment_id, id),
  replaced_at = CASE WHEN superseded THEN replaced_at END,
  checksum = nullif(checksum, '');
ALTER TABLE vault.file_versions
DROP COLUMN document_id,
DROP COLUMN is_secret,
DROP COLUMN attachment_id,
DROP COLUMN superseded,
ALTER COLUMN entry_id SET NOT NULL,
ALTER COLUMN checksum TYPE context.sha256_hex,
ADD COLUMN kind context.entry_kind GENERATED ALWAYS AS ('file') STORED,
ADD CONSTRAINT file_versions_checksum_fkey FOREIGN KEY (checksum) REFERENCES vault.blobs (sha256),
ADD CONSTRAINT file_versions_contents CHECK (num_nonnulls(checksum, external_uri) > 0),
ADD CONSTRAINT file_versions_revision UNIQUE (entry_id, revision),
ADD CONSTRAINT file_versions_entry FOREIGN KEY (entry_id, kind) REFERENCES vault.entries (id, kind);
CREATE UNIQUE INDEX file_versions_current ON vault.file_versions (entry_id) WHERE replaced_at IS NULL;
CREATE INDEX file_versions_checksum ON vault.file_versions (checksum);

CREATE TABLE vault.field_versions (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  entry_id uuid NOT NULL,
  kind context.entry_kind GENERATED ALWAYS AS ('field') STORED,
  revision integer NOT NULL,
  value context.encrypted_value NOT NULL,
  replaced_at timestamptz,
  created_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  created_at timestamptz DEFAULT now() NOT NULL,
  CONSTRAINT field_versions_entry FOREIGN KEY (entry_id, kind) REFERENCES vault.entries (id, kind),
  CONSTRAINT field_versions_revision UNIQUE (entry_id, revision)
);
CREATE UNIQUE INDEX field_versions_current ON vault.field_versions (entry_id) WHERE replaced_at IS NULL;
ALTER TABLE vault.field_versions ENABLE ROW LEVEL SECURITY;

-- changed_fields names the fields of each save. Do not compare the encrypted text: it can differ
-- between versions of the same value. A field that was removed and added again is a new entry.
CREATE TEMP TABLE field_map ON COMMIT DROP AS
WITH events AS (
  SELECT
    v.document_id,
    v.version,
    v.changed_at,
    v.changed_by,
    f.name,
    v.data ->> f.name AS value,
    lead(v.changed_at) OVER w AS ended,
    lead(v.data ? f.name) OVER w AS continues,
    lag(v.data ? f.name) OVER w AS continued
  FROM vault.secret_versions v CROSS JOIN LATERAL unnest(v.changed_fields) f (name)
  WINDOW w AS (PARTITION BY v.document_id, f.name ORDER BY v.version)
),

numbered AS (
  SELECT
    *,
    -- An administrator may have deleted all fields of a document. Their history is still there. People
    -- who got access later must not see it, so take the time from the log, or else the earliest one.
    CASE WHEN document_id NOT IN (SELECT s.document_id FROM vault.secrets s) THEN greatest(
      changed_at + interval '1 microsecond',
      (
        SELECT max(a.changed_at) FROM context.audit_log a
        WHERE a.document_id = events.document_id AND a.table_name = 'vault.secrets' AND a.action = 'DELETE'
      )
    ) END AS deleted_at,
    uuidv7() AS id,
    count(*) FILTER (WHERE value IS NOT NULL AND continued IS NOT TRUE)
      OVER (PARTITION BY document_id, name ORDER BY version) AS series
  FROM events
)

SELECT
  id,
  document_id,
  name,
  version,
  changed_at,
  changed_by,
  coalesce(ended, deleted_at) AS ended,
  value,
  coalesce(continues, FALSE) AS replaced,
  first_value(id) OVER s AS entry_id,
  row_number() OVER s AS revision
FROM numbered
WHERE value IS NOT NULL
WINDOW s AS (PARTITION BY document_id, name, series ORDER BY version);

INSERT INTO vault.entries (id, document_id, kind, name, is_secret, archived_at)
SELECT
  entry_id,
  document_id,
  'field',
  name,
  TRUE,
  ended
FROM field_map
WHERE NOT replaced;
INSERT INTO vault.field_versions (id, entry_id, revision, value, replaced_at, created_by, created_at)
SELECT
  m.id,
  m.entry_id,
  m.revision,
  CASE WHEN m.ended IS NULL THEN s.data ->> m.name ELSE m.value END,
  CASE WHEN m.replaced THEN m.ended END,
  m.changed_by,
  m.changed_at
FROM field_map m LEFT JOIN vault.secrets s USING (document_id);

-- Requests and one-time approvals last only minutes, and the server is stopped.
ALTER TABLE vault.secret_approvals DROP CONSTRAINT approval_target,
ADD COLUMN field_id uuid REFERENCES vault.field_versions (id);
DELETE FROM vault.secret_approvals
WHERE decision <> 'always';
-- key_versions says since which version each current value is approved.
UPDATE vault.secret_approvals a SET field_id = m.id
FROM field_map m JOIN vault.secrets s USING (document_id)
WHERE
  a.document_id = m.document_id AND a.key_name = m.name AND m.ended IS NULL
  AND a.secret_version = coalesce((s.key_versions ->> m.name)::integer, s.version);

DO $$
BEGIN
  IF EXISTS (
    SELECT FROM vault.secret_approvals a JOIN vault.secrets s USING (document_id)
    WHERE a.field_id IS NULL AND s.data ? a.key_name
      AND a.secret_version = coalesce((s.key_versions ->> a.key_name)::integer, s.version)
  ) THEN
    RAISE EXCEPTION 'An approval has no field. Nothing was changed.';
  END IF;
  IF EXISTS (
    SELECT FROM (
      SELECT s.document_id, f.key, f.value
      FROM vault.secrets s CROSS JOIN LATERAL jsonb_each_text(s.data) f
    ) old
    FULL JOIN (
      SELECT e.document_id, e.name, v.value FROM vault.entries e JOIN vault.field_versions v ON v.entry_id = e.id
      WHERE e.archived_at IS NULL AND v.replaced_at IS NULL
    ) new ON (new.document_id, new.name, new.value) = (old.document_id, old.key, old.value)
    WHERE new.name IS NULL OR old.key IS NULL
  ) THEN
    RAISE EXCEPTION 'The current secret fields would differ. Nothing was changed.';
  END IF;
  IF EXISTS (
    SELECT FROM vault.secret_versions v
    WHERE ARRAY(SELECT k FROM jsonb_object_keys(v.data) k ORDER BY k) <> ARRAY(
      SELECT name FROM (
        SELECT DISTINCT ON (f.name) f.name, h.data ? f.name AS present
        FROM vault.secret_versions h CROSS JOIN LATERAL unnest(h.changed_fields) f (name)
        WHERE h.document_id = v.document_id AND h.version <= v.version
        ORDER BY f.name, h.version DESC
      ) last_change WHERE present ORDER BY name
    )
  ) THEN
    RAISE EXCEPTION 'An earlier version of the secret fields would be lost. Nothing was changed.';
  END IF;
END;
$$;
-- What is left was for an earlier value, so it opened nothing.
DELETE FROM vault.secret_approvals
WHERE num_nonnulls(file_id, field_id) = 0;
ALTER TABLE vault.secret_approvals DROP COLUMN secret_version,
ADD CONSTRAINT approval_target CHECK (
  file_id IS NOT NULL AND key_name IS NULL AND field_id IS NULL
  OR file_id IS NULL AND key_name IS NOT NULL AND (decision = 'pending' OR field_id IS NOT NULL)
);
CREATE INDEX secret_approvals_field ON vault.secret_approvals (field_id) WHERE field_id IS NOT NULL;

ALTER TABLE vault.field_terms ADD COLUMN entry_id uuid REFERENCES vault.entries (id) ON DELETE CASCADE;
UPDATE vault.field_terms t SET entry_id = m.entry_id FROM field_map m
WHERE m.document_id = t.document_id AND m.name = t.name AND m.ended IS NULL;
ALTER TABLE vault.field_terms DROP COLUMN document_id, DROP COLUMN name, ADD PRIMARY KEY (entry_id);
DROP TABLE vault.secret_versions, vault.secrets;

-- Readers see what was current when they got access, and everything after that.
ALTER TABLE context.document_members DROP COLUMN from_secret_version;
ALTER TABLE context.document_circles DROP COLUMN from_secret_version;

-- Old records keep the names of the old tables.
ALTER TABLE context.audit_log DROP CONSTRAINT audit_log_table_name_check,
ADD CONSTRAINT audit_log_table_name_check CHECK (
  table_name IN (
    'context.documents',
    'vault.secrets',
    'vault.files',
    'vault.entries',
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
COMMENT ON TABLE context.audit_log IS
'Append-only, RLS-protected change & version history. For context.documents: old_data holds diff-only prior values and new_data holds the full snapshot at document_version (exposed via context.document_versions). vault.entries never logs values, and older records use vault.secrets and vault.files. App roles have SELECT only.';
COMMENT ON TABLE context.documents IS
'Single searchable table for family & personal context (1 doc = 1 row, Markdown body, tags for people & topics). Active filter is archived_at IS NULL. Keep raw passport numbers / SSNs in secret fields (vault.field_versions).';

ANALYZE vault.entries, vault.file_versions, vault.field_versions, vault.secret_approvals, vault.field_terms;
