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
CHECK (value !~ '^/|/$')
CHECK (value !~ '/[/ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]')
CHECK (value !~ '[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/');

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
'Every search lexeme of every text that is not sensitive. Global across users: read only through context.my_search_expansions. Insert-only; a stale word matches no visible record and is ignored.';

-- An upload can be for no document, so it says where the file goes.
ALTER TABLE mcp.blob_uploads RENAME COLUMN is_secret TO sensitive;
ALTER TABLE mcp.blob_uploads
ALTER COLUMN document_id DROP NOT NULL,
ADD COLUMN space context.space_name,
ADD COLUMN prefix context.record_prefix DEFAULT '' NOT NULL;
UPDATE mcp.blob_uploads u SET space = d.space FROM context.documents d
WHERE d.id = u.document_id;
ALTER TABLE mcp.blob_uploads ALTER COLUMN space SET NOT NULL;
-- Open links to upload name the document, also to replace a file. People make a new one.
DELETE FROM mcp.file_links
WHERE kind = 'upload';
ALTER TABLE mcp.file_links
ALTER COLUMN target_id DROP NOT NULL,
ADD CONSTRAINT file_links_target CHECK (target_id IS NOT null OR kind = 'upload');

-- 3. Rows. The old tables still have their names.

-- 4. Every old row must have arrived. Then the old tables go.
DO $$
DECLARE missing text;
BEGIN
  SELECT string_agg(what, ', ') INTO missing FROM (VALUES
    ('documents and files', (SELECT count(*) FROM context.documents) + (SELECT count(*) FROM vault.entries WHERE kind = 'file'),
      (SELECT count(*) FROM context.records)),
    ('texts', (SELECT count(*) FROM context.records), (SELECT count(*) FROM context.record_texts)),
    ('current versions', (SELECT count(*) FROM context.records), (SELECT count(*) FROM context.record_versions WHERE replaced_at IS NULL)),
    ('versions of files', (SELECT count(*) FROM vault.file_versions), (SELECT count(*) FROM context.record_versions WHERE kind = 'file')),
    ('secret fields', (SELECT count(*) FROM vault.field_versions), 0)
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
