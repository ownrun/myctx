-- Documents and files become records, and the schema `vault` goes away. See
-- docs/decisions/0019-standalone-files.md.
-- The new tables are made next to the old ones, then the rows move, and the old tables go last. What only
-- gets another name or schema stays where it is.

-- 1. Types and new tables. Their other indexes come last, after the rows.
CREATE DOMAIN context.record_kind AS text CHECK (value IN ('document', 'file'));
CREATE DOMAIN context.record_level AS text CHECK (value IN ('find', 'read', 'edit'));
CREATE DOMAIN context.record_title AS context.line CHECK (char_length(value) BETWEEN 1 AND 1024);
CREATE DOMAIN context.record_prefix AS context.line
CHECK (char_length(value) <= 500)
CHECK (value !~ '^/|/$|//|/ | /');

ALTER TABLE vault.blobs SET SCHEMA context;
ALTER TABLE vault.agents SET SCHEMA context;
ALTER TABLE vault.agent_hints SET SCHEMA context;
ALTER TABLE vault.agent_scopes SET SCHEMA context;
ALTER TABLE vault.agent_circles SET SCHEMA context;

CREATE TABLE context.records (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  kind context.record_kind NOT NULL,
  space context.space_name NOT NULL,
  prefix context.record_prefix DEFAULT '' NOT NULL,
  title context.record_title NOT NULL,
  tags text[] DEFAULT '{}' NOT NULL CHECK (context.valid_tags(tags)),
  starts_on timestamptz,
  ends_on timestamptz,
  external_key context.external_key,
  sensitive boolean DEFAULT false NOT NULL,
  revision integer DEFAULT 1 NOT NULL CHECK (revision >= 1),
  archived_at timestamptz,
  deleted_at timestamptz,
  purge_at timestamptz,
  created_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  updated_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  created_at timestamptz DEFAULT now() NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL,
  CONSTRAINT records_id_kind UNIQUE (id, kind),
  CONSTRAINT records_title CHECK (kind <> 'document' OR char_length(title) <= 300),
  CONSTRAINT records_trash CHECK (num_nonnulls(deleted_at, purge_at) <> 1),
  CONSTRAINT records_starts_on CHECK (
    starts_on > '-infinity'::timestamptz AND starts_on < '9999-12-30 22:00:01+00'::timestamptz
  ),
  CONSTRAINT records_ends_on CHECK (
    ends_on > '-infinity'::timestamptz AND ends_on < '9999-12-30 22:00:01+00'::timestamptz
  ),
  CONSTRAINT records_import_key CHECK (external_key ~ '^(email|thread|paperless):[0-9a-f]{32}:')
);
ALTER TABLE context.records ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE context.records IS
'All documents and files, one row each, without their text. Everybody who can see a record sees this row, and also an assistant that may not read it. Active means that archived_at and deleted_at are empty.';
COMMENT ON COLUMN context.records.external_key IS
'Import key: which source record this document came from. Keys chosen by people are in context.record_keys.';
COMMENT ON COLUMN context.records.revision IS
'Counts each change, also one that makes no version. A save names the revision it is based on.';
COMMENT ON COLUMN context.records.purge_at IS
'The day in the trash is over. From then on nobody can open or restore the record.';

CREATE TABLE context.record_texts (
  record_id uuid PRIMARY KEY REFERENCES context.records (id) ON DELETE CASCADE,
  body context.document_body DEFAULT '' NOT NULL,
  search_aliases text[] DEFAULT '{}' NOT NULL,
  search_tsv tsvector DEFAULT '' NOT NULL,
  CONSTRAINT record_texts_search_aliases CHECK (
    cardinality(search_aliases) <= 32
    AND coalesce(array_ndims(search_aliases), 1) = 1
    AND array_position(search_aliases, null::text) IS null
    AND length(array_to_string(search_aliases, ' ')) <= 2048
  )
);
ALTER TABLE context.record_texts ENABLE ROW LEVEL SECURITY;
COMMENT ON COLUMN context.record_texts.search_aliases IS
'Derived synonyms, translations and alternate spellings. Searchable by everybody who can read this text.';

CREATE TABLE context.record_keys (
  record_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE CASCADE,
  space context.space_name NOT NULL,
  key context.external_key NOT NULL,
  current boolean DEFAULT true NOT NULL,
  PRIMARY KEY (record_id, user_id),
  CONSTRAINT record_keys_own CHECK (key !~ '^(email|thread|paperless):[0-9a-f]{32}:')
);
ALTER TABLE context.record_keys ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.record_members (
  record_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  role context.acl_role NOT NULL,
  added_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  added_at timestamptz DEFAULT now() NOT NULL,
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE RESTRICT,
  PRIMARY KEY (record_id, user_id)
);
ALTER TABLE context.record_members ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.record_circles (
  record_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  circle context.circle_name NOT NULL REFERENCES context.circles (name),
  access context.circle_access DEFAULT 'write' NOT NULL,
  added_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  added_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (record_id, circle)
);
ALTER TABLE context.record_circles ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.record_links (
  from_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  to_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  relation context.link_relation NOT NULL,
  note context.short_description DEFAULT '' NOT NULL,
  created_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  created_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (from_id, to_id, relation),
  CONSTRAINT record_links_other CHECK (from_id <> to_id)
);
ALTER TABLE context.record_links ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.record_versions (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  record_id uuid NOT NULL,
  kind context.record_kind NOT NULL,
  version integer NOT NULL CHECK (version >= 1),
  title text NOT NULL,
  body text NOT NULL,
  tags text[],
  starts_on timestamptz,
  ends_on timestamptz,
  checksum context.sha256_hex REFERENCES context.blobs (sha256),
  external_uri text CHECK (btrim(external_uri) <> '' AND external_uri !~ '^(store|blob):'),
  mime_type context.mime_type,
  size_bytes bigint CHECK (size_bytes >= 0),
  created_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  actor_app text,
  change_reason context.audit_reason,
  created_at timestamptz DEFAULT now() NOT NULL,
  replaced_at timestamptz,
  purge_at timestamptz,
  CONSTRAINT record_versions_record FOREIGN KEY (record_id, kind) REFERENCES context.records (id, kind)
  ON DELETE CASCADE,
  CONSTRAINT record_versions_number UNIQUE (record_id, version),
  CONSTRAINT record_versions_id_record UNIQUE (id, record_id),
  CONSTRAINT record_versions_contents CHECK (
    CASE kind
      WHEN 'document' THEN tags IS NOT null AND num_nonnulls(checksum, external_uri, mime_type, size_bytes) = 0
      ELSE
        mime_type IS NOT null AND num_nonnulls(checksum, external_uri) > 0
        AND num_nonnulls(tags, starts_on, ends_on) = 0
    END
  ),
  CONSTRAINT record_versions_trash CHECK (purge_at IS null OR replaced_at IS NOT null)
);
ALTER TABLE context.record_versions ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.record_pages (
  version_id uuid NOT NULL,
  record_id uuid NOT NULL,
  extractor integer NOT NULL CHECK (extractor > 0),
  page_no context.page_number NOT NULL,
  body text NOT NULL CHECK (octet_length(body) <= 2097152),
  terms tsvector DEFAULT '' NOT NULL,
  sections tsvector[],
  PRIMARY KEY (version_id, extractor, page_no),
  CONSTRAINT record_pages_version FOREIGN KEY (version_id, record_id)
  REFERENCES context.record_versions (id, record_id) ON DELETE CASCADE
);
ALTER TABLE context.record_pages ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.agent_records (
  user_id uuid NOT NULL,
  agent_id context.agent_id NOT NULL,
  record_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, agent_id, record_id),
  CONSTRAINT agent_records_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
  REFERENCES context.agents (user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE
);
ALTER TABLE context.agent_records ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.record_grants (
  id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
  question_id uuid DEFAULT gen_random_uuid() NOT NULL,
  user_id uuid NOT NULL,
  agent_id context.agent_id NOT NULL,
  record_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  asked context.record_level NOT NULL,
  level context.record_level,
  denied_at timestamptz,
  why context.audit_reason,
  reported_name context.agent_name,
  asked_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  answer_until timestamptz DEFAULT clock_timestamp() + '1 day'::interval NOT NULL,
  granted_at timestamptz,
  ends_at timestamptz,
  last_read_at timestamptz,
  binding text CHECK (binding <> ''),
  CONSTRAINT record_grants_agent FOREIGN KEY (user_id, agent_id)
  REFERENCES context.agents (user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE,
  CONSTRAINT record_grants_level CHECK (asked <> 'find' AND level <> 'find'),
  CONSTRAINT record_grants_answer CHECK (
    num_nonnulls(level, granted_at) <> 1 AND num_nonnulls(level, denied_at) < 2
    AND (level IS NOT null OR ends_at IS null)
  )
);
ALTER TABLE context.record_grants ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.record_titles (
  record_id uuid PRIMARY KEY REFERENCES context.records (id) ON DELETE CASCADE,
  normalized text NOT NULL,
  words tsvector GENERATED ALWAYS AS (to_tsvector('simple'::regconfig, normalized)) STORED,
  terms tsvector DEFAULT '' NOT NULL
);
ALTER TABLE context.record_titles ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.record_chunks (
  version_id uuid NOT NULL,
  record_id uuid NOT NULL,
  model context.embedding_model_key NOT NULL,
  extractor integer NOT NULL,
  page_no integer NOT NULL CHECK (page_no >= 0 AND page_no <= 100),
  chunk_no integer NOT NULL CHECK (chunk_no >= 0),
  start_char integer NOT NULL CHECK (start_char >= 0),
  end_char integer NOT NULL,
  embedding real[] NOT NULL,
  PRIMARY KEY (version_id, model, extractor, page_no, chunk_no),
  CONSTRAINT record_chunks_version FOREIGN KEY (version_id, record_id)
  REFERENCES context.record_versions (id, record_id) ON DELETE CASCADE,
  CONSTRAINT record_chunks_page CHECK (page_no = 0 AND extractor = 0 OR page_no > 0 AND extractor > 0),
  CONSTRAINT record_chunks_end CHECK (end_char >= start_char),
  CONSTRAINT record_chunks_embedding CHECK (
    array_ndims(embedding) = 1
    AND array_lower(embedding, 1) = 1
    AND cardinality(embedding) >= 2
    AND cardinality(embedding) <= 4096
    AND CASE
      WHEN model ~~ 'compatible/v1/%' THEN split_part(model, '/', 3) = cardinality(embedding)::text
      ELSE cardinality(embedding) = 1024
    END
    AND array_position(embedding, null::real) IS null
    AND ('-Infinity'::real < all(embedding))
    AND ('Infinity'::real > all(embedding))
    AND (0::real <> any(embedding))
  )
);
ALTER TABLE context.record_chunks ENABLE ROW LEVEL SECURITY;

-- 2. Tables that stay.
-- The sign-in decides at first, so the levels are the most that it can allow.
ALTER TABLE context.agents
ADD COLUMN documents_level context.record_level DEFAULT 'edit' NOT NULL,
ADD COLUMN files_level context.record_level DEFAULT 'edit' NOT NULL;
UPDATE context.agents SET files_level = 'find'
WHERE NOT files_enabled;
ALTER TABLE context.agents DROP COLUMN files_enabled;

ALTER TABLE context.audit_log RENAME COLUMN document_id TO record_id;
ALTER TABLE context.audit_log RENAME COLUMN document_version TO revision;
DROP INDEX context.idx_audit_log_document_version;
ALTER INDEX context.idx_audit_log_document_time RENAME TO audit_log_record_time;
ALTER TABLE context.audit_log
ADD COLUMN version_id uuid,
DROP CONSTRAINT audit_log_document_id_table_check,
ADD CONSTRAINT audit_log_record CHECK (
  (record_id IS null) = (
    table_name IN (
      'context.circles', 'context.circle_members', 'context.users', 'mcp.user_invites', 'mcp.user_identities'
    )
  )
),
DROP CONSTRAINT audit_log_table_name_check,
ADD CONSTRAINT audit_log_table_name_check CHECK (
  table_name IN (
    'context.records',
    'context.record_members',
    'context.record_circles',
    'context.record_links',
    'context.circles',
    'context.circle_members',
    'context.users',
    'mcp.user_invites',
    'mcp.user_identities',
    'context.documents',
    'context.document_members',
    'context.document_circles',
    'context.document_links',
    'vault.secrets',
    'vault.files',
    'vault.entries'
  )
);
COMMENT ON TABLE context.audit_log IS
'Append-only, RLS-protected change history. It never holds texts or reasons of a save: version_id names the version that has them. App roles have SELECT only.';

ALTER TABLE context.preview_passages RENAME COLUMN document_id TO record_id;
ALTER TABLE context.preview_passages DROP CONSTRAINT preview_passages_document_id_fkey;
ALTER TABLE context.embedding_work RENAME COLUMN document_id TO record_id;
ALTER TABLE context.embedding_work DROP CONSTRAINT embedding_work_document_id_fkey;
ALTER INDEX context.embedding_work_parent RENAME TO embedding_work_record;
COMMENT ON TABLE context.search_vocab IS
'Every search lexeme of every text that is not sensitive. Global across users: only context._expand_readable reads it, for words of texts that the caller can read. A save adds words, and context.rebuild_vocabulary removes those that no text has.';

-- An upload can be for no document, so it says where the file goes. Without a space it is the person's own.
ALTER TABLE mcp.blob_uploads RENAME COLUMN is_secret TO sensitive;
ALTER TABLE mcp.blob_uploads
ALTER COLUMN document_id DROP NOT NULL,
ADD COLUMN space context.space_name,
ADD COLUMN prefix context.record_prefix DEFAULT '' NOT NULL;
UPDATE mcp.blob_uploads u SET space = d.space FROM context.documents d
WHERE d.id = u.document_id;
-- The new program cannot read the open links of the old one, and an approval is now for the record. They last
-- minutes, so people make new ones.
DELETE FROM mcp.file_links;
ALTER DOMAIN context.file_link_kind DROP CONSTRAINT file_link_kind_check;
ALTER DOMAIN context.file_link_kind ADD CONSTRAINT file_link_kind_check CHECK (value IN ('download', 'upload'));
ALTER TABLE mcp.file_links
DROP COLUMN activation,
ALTER COLUMN target_id DROP NOT NULL,
ADD CONSTRAINT file_links_target CHECK (target_id IS NOT null OR kind = 'upload');

-- 3. Rows. The old tables still have their names.
-- The program puts the values of all fields in this table before it runs this migration, because only it has
-- the key. An older program does not know that, so stop.
CREATE TEMP TABLE IF NOT EXISTS field_values (version_id uuid PRIMARY KEY, value text NOT NULL) ON COMMIT DROP;
DO $$
BEGIN
  IF EXISTS (
    SELECT FROM vault.field_versions v WHERE NOT EXISTS (SELECT FROM pg_temp.field_values f WHERE f.version_id = v.id)
  ) THEN
    RAISE EXCEPTION 'The database has secret fields, and their values were not read. Nothing was changed.' USING ERRCODE = '55000';
  END IF;
END;
$$;

-- 3.1 Documents, and each file as a record of its own. A file of an archived document is archived from now on,
-- so the same people can still open it.
INSERT INTO
  context.records (
    id,
    kind,
    space,
    title,
    tags,
    starts_on,
    ends_on,
    external_key,
    revision,
    archived_at,
    created_by,
    updated_by,
    created_at,
    updated_at
  )
SELECT
  id,
  'document',
  space,
  title,
  tags,
  starts_on,
  ends_on,
  external_key,
  version,
  archived_at,
  created_by,
  updated_by,
  created_at,
  updated_at
FROM context.documents;
INSERT INTO context.record_texts (record_id, body, search_aliases)
SELECT
  id,
  body,
  search_aliases
FROM context.documents;
INSERT INTO context.record_keys (record_id, user_id, space, key, current)
SELECT
  document_id,
  user_id,
  space,
  key,
  current
FROM context.document_keys;

INSERT INTO
  context.records (
    id, kind, space, title, tags, sensitive, revision, archived_at, created_by, updated_by, created_at, updated_at
  )
SELECT
  e.id,
  'file',
  d.space,
  v.filename,
  CASE WHEN 'no-embed' = any(d.tags) THEN '{no-embed}' ELSE '{}' END::text[],
  e.is_secret,
  v.revision,
  coalesce(e.archived_at, CASE WHEN d.archived_at IS NOT null THEN clock_timestamp() END),
  first.created_by AS added_by,
  v.created_by,
  first.created_at AS added_at,
  v.created_at
FROM vault.entries e
JOIN context.documents d ON d.id = e.document_id
JOIN vault.file_versions v ON v.entry_id = e.id AND v.replaced_at IS null
JOIN vault.file_versions first
  ON
    first.entry_id = e.id
    AND first.revision = (
      SELECT min(f.revision) FROM vault.file_versions f
      WHERE f.entry_id = e.id
    );
INSERT INTO context.record_texts (record_id, body)
SELECT
  entry_id,
  description
FROM vault.file_versions
WHERE replaced_at IS null;

-- 3.2 Which entry of the log made which version. The version then has the app and the reason.
CREATE TEMP TABLE made (log_id bigint PRIMARY KEY, version_id uuid NOT NULL) ON COMMIT DROP;
-- An entry that changed no text belongs to the text before it. The log leaves out the text when a save also
-- moved the document out of a circle. Then a later entry can still have it.
CREATE TEMP TABLE texts ON COMMIT DROP AS
WITH log AS (
  SELECT
    id,
    record_id,
    revision,
    changed_at,
    coalesce((new_data ->> 'redacted')::boolean, false) AS hidden,
    count(*) FILTER (WHERE action = 'INSERT' OR changed_fields && '{title,body,tags,starts_on,ends_on}')
      OVER (PARTITION BY record_id ORDER BY revision, id) AS text_no
  FROM context.audit_log
  WHERE table_name = 'context.documents' AND action IN ('INSERT', 'UPDATE') AND new_data IS NOT null
)

SELECT
  uuidv7() AS version_id,
  record_id,
  (array_agg(id ORDER BY revision, id))[1] AS log_id,
  min(id) FILTER (WHERE NOT hidden) AS shown_by,
  min(revision) AS version,
  min(changed_at) AS since,
  lead(min(changed_at)) OVER (PARTITION BY record_id ORDER BY text_no) AS until,
  null::uuid AS created_by,
  '' AS fields
FROM log
GROUP BY record_id, text_no;
CREATE INDEX ON texts (record_id);
ANALYZE texts;

INSERT INTO made (log_id, version_id)
SELECT
  min(a.id),
  v.id
FROM context.audit_log a
JOIN vault.file_versions v ON v.id = coalesce(a.new_data ->> 'version_id', a.new_data ->> 'file_id')::uuid
WHERE a.table_name IN ('vault.entries', 'vault.files') AND a.action = 'INSERT'
GROUP BY v.id;

-- 3.3 The fields of a document go to the end of its text, and the document becomes sensitive. Each save and
-- removal of a field is a version, between those of the text.
-- From when until when each value was in use. Fields that were saved together change together, although the
-- old table has times that are some microseconds apart. created_at is the start of a transaction, which can be
-- before somebody got access, so a value begins when the one before it ended.
CREATE TEMP TABLE spans ON COMMIT DROP AS
WITH ended AS (
  SELECT
    e.document_id,
    v.entry_id,
    v.id,
    v.revision,
    e.name,
    e.archived_at,
    v.created_by,
    v.created_at,
    lag(v.replaced_at) OVER (PARTITION BY v.entry_id ORDER BY v.revision) AS before
  FROM vault.field_versions v JOIN vault.entries e ON e.id = v.entry_id
),

began AS (
  SELECT
    *,
    coalesce(min(before) OVER (PARTITION BY document_id, created_at), created_at) AS since
  FROM ended
)

SELECT
  document_id,
  entry_id,
  id,
  name,
  created_by,
  since,
  least(lead(since) OVER (PARTITION BY entry_id ORDER BY revision), archived_at) AS until
FROM began;
CREATE INDEX ON spans (document_id);
ANALYZE spans;

CREATE TEMP TABLE field_moments ON COMMIT DROP AS
SELECT
  document_id,
  since AS at
FROM spans
UNION
SELECT
  document_id,
  archived_at
FROM vault.entries
WHERE kind = 'field' AND archived_at IS NOT null;

-- A heading and a fence for each field. The fence is longer than any row of ~ in the value, so the value cannot
-- end it, and characters like * and _ stay as they are.
CREATE OR REPLACE FUNCTION pg_temp.field_text(p_name text, p_value text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT format(E'\n### %s\n\n%s\n%s\n%s\n', p_name, fence, p_value, fence) FROM (
    SELECT repeat('~', greatest(3, 1 + max(length(m[1])))) AS fence FROM regexp_matches(p_value, '(~+)', 'g') m
  ) x
$$;
CREATE OR REPLACE FUNCTION pg_temp.with_fields(p_body text, p_fields text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN p_fields = '' THEN p_body
    ELSE concat_ws(E'\n\n', nullif(rtrim(p_body, E' \t\r\n'), ''), E'## Secret fields\n' || p_fields) END
$$;

-- The versions of these documents, counted again: one for each moment at which the text or a field changed.
CREATE TEMP TABLE merged ON COMMIT DROP AS
SELECT
  CASE WHEN x.since = m.at THEN x.version_id ELSE uuidv7() END AS version_id,
  m.document_id AS record_id,
  CASE WHEN x.since = m.at THEN x.log_id END AS log_id,
  x.shown_by,
  row_number() OVER w AS version,
  m.at AS since,
  lead(m.at) OVER w AS until,
  (
    SELECT s.created_by FROM spans s
    WHERE s.document_id = m.document_id AND s.since = m.at
    ORDER BY s.id LIMIT 1
  ) AS created_by,
  coalesce((
    SELECT string_agg(pg_temp.field_text(s.name, f.value), '' ORDER BY s.name)
    FROM spans s JOIN pg_temp.field_values f ON f.version_id = s.id
    WHERE s.document_id = m.document_id AND s.since <= m.at AND (s.until IS null OR s.until > m.at)
  ), '') AS fields
FROM (
  TABLE field_moments
  UNION
  SELECT
    record_id,
    since
  FROM texts
  WHERE record_id IN (SELECT document_id FROM spans)
) m
LEFT JOIN LATERAL (
  SELECT t.* FROM texts t
  WHERE t.record_id = m.document_id AND (t.until IS null OR t.until > m.at)
  ORDER BY t.since LIMIT 1
) x ON true
WINDOW w AS (PARTITION BY m.document_id ORDER BY m.at);
DELETE FROM texts
WHERE record_id IN (SELECT document_id FROM spans);
INSERT INTO texts (version_id, record_id, log_id, shown_by, version, since, until, created_by, fields)
SELECT
  version_id,
  record_id,
  log_id,
  shown_by,
  version,
  since,
  until,
  created_by,
  fields
FROM merged;
INSERT INTO made (log_id, version_id)
SELECT
  log_id,
  version_id
FROM texts
WHERE log_id IS NOT null AND (until IS null OR shown_by IS NOT null OR fields <> '');

-- What the log says about them. Up to v0.1.10 an entry was about all fields of a document.
CREATE TEMP TABLE field_log ON COMMIT DROP AS
SELECT
  a.id,
  s.document_id,
  s.since AS at
FROM context.audit_log a JOIN spans s ON s.id = (a.new_data ->> 'version_id')::uuid
WHERE a.table_name = 'vault.entries' AND a.action = 'INSERT'
UNION ALL
SELECT
  a.id,
  e.document_id,
  e.archived_at
FROM context.audit_log a
JOIN vault.entries e
  ON e.id = (a.new_data ->> 'entry_id')::uuid AND e.archived_at = (a.new_data ->> 'archived_at')::timestamptz
WHERE
  a.table_name = 'vault.entries' AND a.action = 'UPDATE' AND e.kind = 'field' AND 'archived_at' = any(a.changed_fields)
UNION ALL
-- The save is a moment older than its entry.
SELECT
  a.id,
  m.document_id,
  m.at
FROM field_moments m
JOIN texts t ON t.record_id = m.document_id AND t.since = m.at
CROSS JOIN LATERAL (
  SELECT l.id FROM context.audit_log l
  WHERE
    l.record_id = m.document_id AND l.table_name = 'vault.secrets' AND l.action <> 'READ'
    AND l.changed_at >= m.at AND (t.until IS null OR l.changed_at < t.until)
  ORDER BY l.id LIMIT 1
) a;

INSERT INTO made (log_id, version_id)
SELECT DISTINCT
  l.id,
  t.version_id
FROM field_log l JOIN texts t ON t.record_id = l.document_id AND t.since = l.at
ON CONFLICT DO NOTHING;

-- The first entry of a version says who made it and why.
CREATE TEMP TABLE makers ON COMMIT DROP AS
SELECT DISTINCT ON (m.version_id)
  m.version_id,
  a.changed_by,
  a.actor_app,
  a.change_reason
FROM made m JOIN context.audit_log a ON a.id = m.log_id
ORDER BY m.version_id, m.log_id;
ALTER TABLE makers ADD PRIMARY KEY (version_id);

DO $$
DECLARE doc uuid;
BEGIN
  SELECT d.id INTO doc FROM context.documents d JOIN texts t ON t.record_id = d.id AND t.until IS NULL
  WHERE t.fields <> '' AND char_length(pg_temp.with_fields(d.body, t.fields)) > 250000 LIMIT 1;
  IF doc IS NOT NULL THEN
    RAISE EXCEPTION 'The text of document % has no room for its secret fields. Shorten it with the old version first. Nothing was changed.', doc USING ERRCODE = '55000';
  END IF;
END;
$$;
-- The revision grows, so nobody can save over the fields with a text from before the upgrade. The other spellings
-- come from the text, and those of a sensitive text are not kept.
UPDATE context.records r SET sensitive = true, revision = r.revision + m.changes
FROM (
  SELECT
    document_id,
    count(*) AS changes
  FROM field_moments
  GROUP BY document_id
) m
WHERE r.id = m.document_id;
UPDATE context.record_texts x SET body = pg_temp.with_fields(x.body, t.fields), search_aliases = '{}'
FROM texts t
WHERE t.record_id = x.record_id AND t.until IS null AND t.record_id IN (SELECT document_id FROM spans);

-- 3.4 Versions of documents and files. Old texts can break rules that came later, and the server cannot read an
-- infinite date.
INSERT INTO
  context.record_versions (
    id,
    record_id,
    kind,
    version,
    title,
    body,
    tags,
    starts_on,
    ends_on,
    created_by,
    actor_app,
    change_reason,
    created_at,
    replaced_at
  )
SELECT
  t.version_id,
  t.record_id,
  'document',
  t.version,
  coalesce(a.new_data ->> 'title', d.title),
  pg_temp.with_fields(coalesce(a.new_data ->> 'body', ''), t.fields),
  array(SELECT jsonb_array_elements_text(coalesce(a.new_data -> 'tags', '[]'))),
  CASE WHEN x.starts_on > '-infinity' AND x.starts_on < '9999-12-30 22:00:01+00' THEN x.starts_on END,
  CASE WHEN x.ends_on > '-infinity' AND x.ends_on < '9999-12-30 22:00:01+00' THEN x.ends_on END,
  coalesce(k.changed_by, t.created_by),
  k.actor_app,
  k.change_reason,
  t.since,
  t.until
FROM texts t
JOIN context.documents d ON d.id = t.record_id
LEFT JOIN context.audit_log a ON a.id = t.shown_by
LEFT JOIN makers k ON k.version_id = t.version_id
CROSS JOIN LATERAL jsonb_to_record(coalesce(a.new_data, '{}')) x (starts_on timestamptz, ends_on timestamptz)
WHERE t.until IS NOT null AND (t.shown_by IS NOT null OR t.fields <> '');
-- The current version is what the document says now.
INSERT INTO
  context.record_versions (
    id,
    record_id,
    kind,
    version,
    title,
    body,
    tags,
    starts_on,
    ends_on,
    created_by,
    actor_app,
    change_reason,
    created_at
  )
SELECT
  coalesce(t.version_id, uuidv7()),
  d.id,
  'document',
  coalesce(t.version, d.version),
  d.title,
  pg_temp.with_fields(d.body, coalesce(t.fields, '')),
  d.tags,
  d.starts_on,
  d.ends_on,
  CASE WHEN t.version_id IS null THEN d.updated_by ELSE coalesce(k.changed_by, t.created_by) END,
  k.actor_app,
  k.change_reason,
  coalesce(t.since, d.updated_at)
FROM context.documents d
LEFT JOIN texts t ON t.record_id = d.id AND t.until IS null
LEFT JOIN makers k ON k.version_id = t.version_id;
INSERT INTO
  context.record_versions (
    id,
    record_id,
    kind,
    version,
    title,
    body,
    checksum,
    external_uri,
    mime_type,
    size_bytes,
    created_by,
    actor_app,
    change_reason,
    created_at,
    replaced_at
  )
SELECT
  v.id,
  v.entry_id,
  'file',
  v.revision,
  v.filename,
  v.description,
  v.checksum,
  v.external_uri,
  v.mime_type,
  v.size_bytes,
  v.created_by,
  k.actor_app,
  k.change_reason,
  v.created_at,
  v.replaced_at
FROM vault.file_versions v LEFT JOIN makers k ON k.version_id = v.id;

DO $$
DECLARE n integer;
BEGIN
  -- Compare with the old tables once more, not with what was computed above.
  IF EXISTS (
    SELECT FROM context.documents d LEFT JOIN context.record_texts t ON t.record_id = d.id
    WHERE t.body IS DISTINCT FROM pg_temp.with_fields(d.body, coalesce((
      SELECT string_agg(pg_temp.field_text(e.name, f.value), '' ORDER BY e.name)
      FROM vault.entries e JOIN vault.field_versions v ON v.entry_id = e.id AND v.replaced_at IS NULL
      JOIN pg_temp.field_values f ON f.version_id = v.id
      WHERE e.document_id = d.id AND e.archived_at IS NULL
    ), ''))
  ) THEN
    RAISE EXCEPTION 'The secret fields would differ. Nothing was changed.' USING ERRCODE = '55000';
  END IF;
  SELECT count(*) INTO n FROM texts WHERE log_id IS NOT NULL AND shown_by IS NULL AND until IS NOT NULL;
  IF n > 0 THEN
    RAISE WARNING 'The change log did not have % earlier texts of documents, because their documents moved to another space in the same save.', n;
  END IF;
  SELECT count(*) INTO n FROM spans WHERE until <= since;
  IF n > 0 THEN
    RAISE WARNING '% earlier values of secret fields were replaced in the same save, so no version has them.', n;
  END IF;
END;
$$;

-- 3.5 Files get the people, circles, dates and limits of their document.
CREATE TEMP TABLE follows ON COMMIT DROP AS
SELECT
  id AS record_id,
  document_id
FROM vault.entries
WHERE kind = 'file'
UNION ALL
SELECT
  id,
  id AS document_id
FROM context.documents;
INSERT INTO context.record_members (record_id, role, added_by, added_at, user_id)
SELECT
  f.record_id,
  m.role,
  m.added_by,
  m.added_at,
  m.user_id
FROM follows f JOIN context.document_members m USING (document_id);
INSERT INTO context.record_circles (record_id, circle, access, added_by, added_at)
SELECT
  f.record_id,
  c.circle,
  c.access,
  c.added_by,
  c.added_at
FROM follows f JOIN context.document_circles c USING (document_id);
INSERT INTO context.agent_records (user_id, agent_id, record_id)
SELECT
  a.user_id,
  a.agent_id,
  f.record_id
FROM follows f JOIN vault.agent_documents a USING (document_id);

-- Until now people could use the word "attachment" between documents. If two have the new word as well, both
-- links stay, and this one gets a number.
INSERT INTO context.record_links (from_id, to_id, relation, note, created_by, created_at)
SELECT
  l.from_id,
  l.to_id,
  CASE l.relation WHEN 'attachment' THEN (
    SELECT w.word FROM (
      SELECT
        n,
        'attached_document' || coalesce('_' || nullif(n, 1), '') AS word
      FROM generate_series(1, 1000) n
    ) w
    WHERE
      NOT EXISTS (
        SELECT FROM context.document_links o
        WHERE (o.from_id, o.to_id, o.relation) = (l.from_id, l.to_id, w.word)
      )
    ORDER BY w.n LIMIT 1
  ) ELSE l.relation END,
  l.note,
  l.created_by,
  l.created_at
FROM context.document_links l;
INSERT INTO context.record_links (from_id, to_id, relation, created_by, created_at)
SELECT
  f.document_id,
  f.record_id,
  'attachment',
  r.created_by,
  r.created_at
FROM follows f JOIN context.records r ON r.id = f.record_id
WHERE f.record_id <> f.document_id;

-- 3.6 "Always allow" stays for files that are in use, as reading until the person ends it. Everything else ends,
-- and the sign-in log says so.
INSERT INTO
  context.record_grants (
    id, user_id, agent_id, record_id, asked, level, reported_name, asked_at, answer_until, granted_at
  )
SELECT DISTINCT ON (a.user_id, a.agent_id, r.id)
  a.id,
  a.user_id,
  a.agent_id,
  r.id AS record_id,
  'read',
  'read',
  a.reported_name,
  a.requested_at,
  a.request_until,
  coalesce(a.granted_at, a.requested_at) AS granted_at
FROM vault.secret_approvals a
JOIN vault.file_versions v ON v.id = a.file_id AND v.replaced_at IS null
JOIN context.records r ON r.id = v.entry_id AND r.sensitive AND r.archived_at IS null
JOIN
  context.agents g
  ON g.user_id = a.user_id AND g.agent_id = a.agent_id AND g.client_id IS DISTINCT FROM 'external-as'
WHERE a.decision = 'always'
ORDER BY a.user_id, a.agent_id, r.id, a.granted_at DESC;
INSERT INTO mcp.auth_audit_log (occurred_at, user_id, action, actor, details)
SELECT
  clock_timestamp(),
  a.user_id,
  'secret.invalidate',
  'system',
  jsonb_build_object(
    'document_id', a.document_id, 'key', a.key_name, 'field_id', a.field_id, 'file_id', a.file_id,
    'issuer', g.issuer, 'client_id', g.client_id, 'audit_id', a.audit_id,
    'agent_id', CASE WHEN g.client_id IS DISTINCT FROM 'external-as' THEN a.agent_id END
  )
FROM vault.secret_approvals a JOIN context.agents g USING (user_id, agent_id)
WHERE a.id NOT IN (SELECT id FROM context.record_grants);
DELETE FROM vault.secret_approvals;
-- Each of these belonged to one token and one approval, as in the rules until now.
DELETE FROM context.agents
WHERE client_id = 'external-as' AND last_seen IS null;

-- 3.7 The logs. Entries of a file follow the file. Those of fields stay with the document.
WITH named AS (
  SELECT
    a.id,
    a.changed_at,
    coalesce((a.new_data ->> 'entry_id')::uuid, (a.old_data ->> 'entry_id')::uuid, f.entry_id, s.entry_id) AS entry_id,
    f.id AS file_version
  FROM context.audit_log a
  LEFT JOIN vault.file_versions f
    ON
      a.table_name IN ('vault.entries', 'vault.files')
      AND f.id = coalesce(a.new_data ->> 'file_id', a.old_data ->> 'file_id', a.new_data -> 'versions' ->> 0)::uuid
  LEFT JOIN spans s ON a.table_name = 'vault.entries' AND s.id = (a.new_data -> 'versions' ->> 0)::uuid
  WHERE a.table_name IN ('vault.entries', 'vault.files')
),

target AS (
  SELECT
    n.id,
    n.changed_at,
    n.file_version,
    CASE e.kind WHEN 'file' THEN e.id ELSE e.document_id END AS record_id
  FROM named n JOIN vault.entries e ON e.id = n.entry_id
  UNION ALL
  SELECT
    a.id,
    a.changed_at,
    null,
    a.record_id
  FROM context.audit_log a
  WHERE a.table_name = 'vault.secrets'
)

UPDATE context.audit_log a SET
  record_id = t.record_id,
  -- For an entry about opening fields, the version of the document at that time.
  version_id = CASE WHEN a.action = 'READ' THEN coalesce(t.file_version, (
    SELECT v.id FROM context.record_versions v
    WHERE v.record_id = t.record_id AND v.created_at <= a.changed_at -- noqa: RF01
    ORDER BY v.version DESC LIMIT 1
  )) END
FROM target t
WHERE a.id = t.id;
UPDATE context.audit_log a SET version_id = m.version_id, change_reason = null
FROM made m
WHERE a.id = m.log_id AND EXISTS (
  SELECT FROM context.record_versions v
  WHERE v.id = m.version_id -- noqa: RF01
);

-- What an assistant opened was only in the sign-in log of its person. Name the record there, and copy it to the
-- log of the record, where its owners look.
UPDATE mcp.auth_audit_log l SET
  details = l.details || jsonb_build_object('record_id', coalesce(f.entry_id, d.id))
FROM mcp.auth_audit_log x
LEFT JOIN vault.file_versions f ON f.id = (x.details ->> 'file_id')::uuid
LEFT JOIN context.documents d
  ON d.id = coalesce(x.details ->> 'document_id', x.details ->> 'item_id')::uuid AND x.details ->> 'key' IS NOT null
WHERE l.id = x.id AND starts_with(x.action, 'secret.') AND coalesce(f.entry_id, d.id) IS NOT null;
CREATE TEMP TABLE opened ON COMMIT DROP AS
SELECT
  l.id,
  l.occurred_at,
  l.user_id,
  r.id AS record_id,
  r.space,
  jsonb_build_object('agent_id', l.details ->> 'agent_id') AS who,
  (
    SELECT v.id FROM context.record_versions v
    WHERE
      v.record_id = r.id
      AND CASE r.kind WHEN 'file' THEN v.id = (l.details ->> 'file_id')::uuid ELSE v.created_at <= l.occurred_at END
    ORDER BY v.version DESC LIMIT 1
  ) AS version_id,
  -- Opening a field also wrote an entry to the other log, without the assistant.
  (
    SELECT a.id FROM context.audit_log a
    WHERE
      a.record_id = r.id AND a.action = 'READ' AND a.changed_by = l.user_id
      AND a.actor_app IS DISTINCT FROM 'sources-ui'
      AND a.changed_at <= l.occurred_at AND a.changed_at > l.occurred_at - interval '1 second'
    ORDER BY a.id DESC LIMIT 1
  ) AS log_id
FROM mcp.auth_audit_log l JOIN context.records r ON r.id = (l.details ->> 'record_id')::uuid
WHERE l.action = 'secret.read' AND l.id NOT IN (SELECT event_id FROM mcp.approval_audit_corrections);
UPDATE context.audit_log a SET new_data = coalesce(a.new_data, '{}') || o.who FROM opened o
WHERE a.id = o.log_id;
INSERT INTO context.audit_log (changed_at, table_name, action, record_id, version_id, space, changed_by, new_data)
SELECT
  occurred_at,
  'vault.entries',
  'READ',
  record_id,
  version_id,
  space,
  user_id,
  who
FROM opened
WHERE log_id IS null
ORDER BY id;
DROP INDEX mcp.idx_mcp_auth_audit_log_secret_reads;

-- The log keeps no titles, texts, descriptions, checksums and names of fields. A new type writes the table
-- again. After an UPDATE the old texts would stay in its files for a while.
CREATE OR REPLACE FUNCTION pg_temp.without_texts(p_table text, p_data jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN p_table IN ('context.documents', 'vault.entries', 'vault.files', 'vault.secrets') THEN (
      SELECT jsonb_object_agg(key, value) FROM jsonb_each(p_data) WHERE key IN (
        'space', 'archived_at', 'redacted', 'entry_id', 'version_id', 'file_id', 'kind', 'is_secret', 'revision',
        'size_bytes', 'mime_type', 'versions', 'agent_id'))
    WHEN p_table = 'context.document_links' THEN p_data - 'note'
    ELSE p_data END
$$;
ALTER TABLE context.audit_log
ALTER COLUMN old_data TYPE jsonb USING pg_temp.without_texts(table_name, old_data),
ALTER COLUMN new_data TYPE jsonb USING pg_temp.without_texts(table_name, new_data),
ALTER COLUMN changed_fields TYPE text[] USING CASE
  WHEN table_name = 'vault.secrets' OR action = 'READ' THEN '{}'::text[] ELSE changed_fields
END;

-- 3.8 Pages and vectors. A version never changes, so its ID says which contents a page is from. Archiving a
-- file removes the pages that the server can read again.
INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
SELECT
  v.id,
  v.entry_id,
  p.extractor,
  p.page_no,
  p.body
FROM vault.file_pages p
JOIN vault.file_versions v ON v.id = p.file_id AND v.checksum = p.checksum AND v.replaced_at IS null
JOIN context.records r ON r.id = v.entry_id
WHERE r.archived_at IS null OR p.extractor = 2;
-- The vector of a name did not include the description, so those are made again. So are those of a text that got
-- fields. A sensitive text goes only to
-- a model on the same server.
INSERT INTO
  context.record_chunks (version_id, record_id, model, extractor, page_no, chunk_no, start_char, end_char, embedding)
SELECT
  v.id,
  r.id AS record_id,
  c.model,
  c.extractor,
  c.page_no,
  c.chunk_no,
  c.start_char,
  c.end_char,
  c.embedding
FROM (
  SELECT
    document_id AS record_id,
    null::uuid AS file_id,
    model,
    0 AS extractor,
    0 AS page_no,
    chunk_no,
    start_char,
    end_char,
    embedding::real[] AS embedding
  FROM context.document_embeddings
  UNION ALL
  SELECT
    f.entry_id,
    f.id,
    t.model,
    t.extractor,
    t.page_no,
    t.chunk_no,
    t.start_char,
    t.end_char,
    t.embedding::real[]
  FROM context.target_embeddings t JOIN vault.file_versions f ON f.id = t.file_id
  WHERE t.page_no > 0 OR f.description = ''
) c
JOIN context.records r ON r.id = c.record_id AND r.archived_at IS null AND 'no-embed' <> all(r.tags)
JOIN context.record_versions v ON v.record_id = r.id AND v.replaced_at IS null AND v.id = coalesce(c.file_id, v.id)
WHERE r.id NOT IN (SELECT document_id FROM spans) AND (NOT r.sensitive OR CASE
  WHEN EXISTS (SELECT FROM context.embedding_models)
    THEN EXISTS (
      SELECT FROM context.embedding_models m
      WHERE m.model = c.model AND m.trusted_local
    )
  ELSE EXISTS (
    SELECT FROM context.embedding_queue_state s
    WHERE s.model = c.model AND s.protected
  )
END);

-- 3.9 The fields count for the person who pays for the document. A file counts no more than before.
INSERT INTO context.quota_usage AS u (user_id, resource, used)
SELECT
  CASE WHEN NOT a.everybody THEN q.user_id END AS user_id,
  'content_bytes',
  sum(octet_length(t.body) - octet_length(d.body))
FROM context.documents d
JOIN context.quota_objects q ON q.object_id = d.id AND q.kind = 'content_bytes'
JOIN context.record_texts t ON t.record_id = d.id
JOIN (VALUES (true), (false)) a (everybody) ON a.everybody OR q.user_id IS NOT null
WHERE d.id IN (SELECT document_id FROM spans)
GROUP BY CASE WHEN NOT a.everybody THEN q.user_id END
ON CONFLICT (user_id, resource) DO UPDATE SET used = u.used + excluded.used;

-- 4. Every old row must have arrived. Then the old tables go.
DO $$
DECLARE missing text;
BEGIN
  SELECT string_agg(what, ', ') INTO missing FROM (VALUES
    ('files', (SELECT count(*) FROM vault.entries WHERE kind = 'file'), (SELECT count(*) FROM context.records WHERE kind = 'file')),
    ('texts', (SELECT count(*) FROM context.records), (SELECT count(*) FROM context.record_texts)),
    ('current versions', (SELECT count(*) FROM context.records), (SELECT count(*) FROM context.record_versions WHERE replaced_at IS NULL)),
    ('versions of files', (SELECT count(*) FROM vault.file_versions), (SELECT count(*) FROM context.record_versions WHERE kind = 'file')),
    ('attachments', (SELECT count(*) FROM vault.entries WHERE kind = 'file'),
      (SELECT count(*) FROM context.record_links WHERE relation = 'attachment'))
  ) x (what, old, new) WHERE old <> new;
  IF missing IS NOT NULL THEN
    RAISE EXCEPTION 'Rows would be lost: %. Nothing was changed.', missing USING ERRCODE = '55000';
  END IF;
END;
$$;
DROP TABLE context.document_embeddings,
context.target_embeddings,
context.title_terms,
vault.file_terms,
vault.field_terms,
vault.secret_approvals,
vault.agent_documents,
vault.file_pages,
vault.field_versions,
vault.file_versions,
vault.entries,
context.document_links, context.document_circles, context.document_members, context.document_keys, context.documents;
DROP FUNCTION vault.request_reported_name();
DROP SCHEMA vault;
DROP DOMAIN context.document_title,
context.secret_field_key,
context.encrypted_value,
context.entry_kind,
context.approval_decision;

-- 5. Keys and indexes, after the rows.
ALTER TABLE context.preview_passages
ADD FOREIGN KEY (record_id) REFERENCES context.records (id) ON DELETE CASCADE;
ALTER TABLE context.embedding_work
ADD FOREIGN KEY (record_id) REFERENCES context.records (id) ON DELETE CASCADE;
CREATE INDEX records_in_space ON context.records (space, updated_at DESC)
WHERE archived_at IS null AND deleted_at IS null;
CREATE INDEX records_updated ON context.records (kind, updated_at DESC, id DESC)
WHERE archived_at IS null AND deleted_at IS null;
CREATE INDEX records_created ON context.records (kind, created_at DESC, id DESC)
WHERE archived_at IS null AND deleted_at IS null;
CREATE INDEX records_ending ON context.records (ends_on)
WHERE ends_on IS NOT null AND archived_at IS null AND deleted_at IS null;
CREATE INDEX records_in_prefix ON context.records (space, lower(prefix) text_pattern_ops) WHERE prefix <> '';
CREATE INDEX records_tags ON context.records USING gin (tags);
CREATE INDEX records_due ON context.records (purge_at) WHERE purge_at IS NOT null;
CREATE UNIQUE INDEX records_external_key ON context.records (space, external_key)
WHERE external_key IS NOT null AND archived_at IS null AND deleted_at IS null;
CREATE INDEX record_texts_search ON context.record_texts USING gin (search_tsv);
CREATE UNIQUE INDEX record_keys_current ON context.record_keys (user_id, space, key) WHERE current;
CREATE INDEX record_keys_key ON context.record_keys (key);
CREATE INDEX record_members_user ON context.record_members (user_id, record_id);
CREATE INDEX record_circles_circle ON context.record_circles (circle, record_id);
CREATE INDEX record_links_to ON context.record_links (to_id, relation, from_id);
CREATE INDEX record_links_attached ON context.record_links (from_id, created_at DESC, to_id DESC)
WHERE relation = 'attachment';
CREATE UNIQUE INDEX record_versions_current ON context.record_versions (record_id) WHERE replaced_at IS null;
CREATE INDEX record_versions_checksum ON context.record_versions (checksum) WHERE checksum IS NOT null;
CREATE INDEX record_versions_due ON context.record_versions (purge_at) WHERE purge_at IS NOT null;
CREATE INDEX record_pages_record ON context.record_pages (record_id);
CREATE INDEX record_pages_terms ON context.record_pages USING gin (terms);
CREATE UNIQUE INDEX record_grants_one ON context.record_grants (
  user_id, agent_id, record_id, coalesce(binding, ''), (level IS null)
);
CREATE INDEX record_grants_record ON context.record_grants (record_id, user_id);
CREATE INDEX record_grants_question ON context.record_grants (question_id);
CREATE INDEX record_chunks_record ON context.record_chunks (record_id);
CREATE INDEX audit_log_version ON context.audit_log (version_id) WHERE version_id IS NOT null;
