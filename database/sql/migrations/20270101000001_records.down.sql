-- Makes the old tables again. It refuses if they cannot hold what is there now.
-- vault.request_reported_name() names a function of the rules, which are gone now.
SET LOCAL check_function_bodies = off;

-- 1. Types and old tables. Their other indexes come last, after the rows.
CREATE SCHEMA vault;
CREATE DOMAIN context.document_title AS context.line CHECK (char_length(value) BETWEEN 1 AND 300);
CREATE DOMAIN context.secret_field_key AS text
CHECK (char_length(value) <= 128)
CHECK (value !~ '[\u0001-\u001f\u007f-\u009f]')
CHECK (value ~ '[^ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]');
CREATE DOMAIN context.encrypted_value AS text
CHECK (value LIKE 'v1:%')
CHECK (value !~ '[^A-Za-z0-9_:-]')
CHECK (char_length(value) >= 21);
CREATE DOMAIN context.entry_kind AS text;
CREATE DOMAIN context.approval_decision AS text CHECK (value IN ('pending', 'once', 'always'));

ALTER TABLE context.blobs SET SCHEMA vault;
ALTER TABLE context.agents SET SCHEMA vault;
ALTER TABLE context.agent_hints SET SCHEMA vault;
ALTER TABLE context.agent_scopes SET SCHEMA vault;
ALTER TABLE context.agent_circles SET SCHEMA vault;

SET LOCAL check_function_bodies = off;
CREATE FUNCTION vault.request_reported_name() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(nullif(current_setting('myctx.reported_name',true),''),
    (SELECT h.reported_name FROM vault.agent_hints h,
      (SELECT nullif(current_setting('myctx.secret_client',true),'')::jsonb AS client) c
     WHERE h.user_id = context.acting_user_id() AND h.agent_id = vault.secret_agent_id(h.user_id,c.client)
       AND h.binding = c.client->>'binding' AND h.seen_at > now() - interval '1 day'))
$$;
REVOKE ALL ON FUNCTION vault.request_reported_name() FROM public;

CREATE TABLE context.documents (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  space context.space_name NOT NULL,
  title context.document_title NOT NULL,
  body context.document_body DEFAULT '' NOT NULL,
  tags text[] DEFAULT '{}' NOT NULL CHECK (context.valid_tags(tags)),
  starts_on timestamptz,
  ends_on timestamptz,
  external_key context.external_key,
  version integer DEFAULT 1 NOT NULL CHECK (version >= 1),
  archived_at timestamptz,
  search_tsv tsvector DEFAULT '' NOT NULL,
  search_text text DEFAULT '' NOT NULL,
  created_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  updated_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  created_at timestamptz DEFAULT now() NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL,
  acl_ready boolean DEFAULT true NOT NULL,
  search_aliases text[] DEFAULT '{}' NOT NULL,
  CONSTRAINT documents_search_aliases_check CHECK (
    cardinality(search_aliases) <= 32
    AND coalesce(array_ndims(search_aliases), 1) = 1
    AND array_position(search_aliases, null::text) IS null
    AND length(array_to_string(search_aliases, ' ')) <= 2048
  ),
  CONSTRAINT documents_starts_on_check CHECK (
    starts_on > '-infinity'::timestamptz AND starts_on < '9999-12-30 22:00:01+00'::timestamptz
  ),
  CONSTRAINT documents_ends_on_check CHECK (
    ends_on > '-infinity'::timestamptz AND ends_on < '9999-12-30 22:00:01+00'::timestamptz
  ),
  CONSTRAINT documents_external_key_check CHECK (external_key ~ '^(email|thread|paperless):[0-9a-f]{32}:')
);
ALTER TABLE context.documents ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE context.documents IS
'Single searchable table for family & personal context (1 doc = 1 row, Markdown body, tags for people & topics). Active filter is archived_at IS NULL. Keep raw passport numbers / SSNs in secret fields (vault.field_versions).';
COMMENT ON COLUMN context.documents.external_key IS
'Import key: which source record this document came from. Keys chosen by people are in context.document_keys.';
COMMENT ON COLUMN context.documents.search_aliases IS
'Derived synonyms, translations and alternate spellings. Searchable by every reader of this document.';

CREATE TABLE context.document_keys (
  document_id uuid NOT NULL REFERENCES context.documents (id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE CASCADE,
  space context.space_name NOT NULL,
  key context.external_key NOT NULL,
  current boolean DEFAULT true NOT NULL,
  PRIMARY KEY (document_id, user_id),
  CONSTRAINT document_keys_key_check CHECK (key !~ '^(email|thread|paperless):[0-9a-f]{32}:')
);
ALTER TABLE context.document_keys ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.document_members (
  document_id uuid NOT NULL REFERENCES context.documents (id),
  role context.acl_role NOT NULL,
  from_version integer DEFAULT 1 NOT NULL CHECK (from_version >= 1),
  added_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  added_at timestamptz DEFAULT now() NOT NULL,
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE RESTRICT,
  PRIMARY KEY (document_id, user_id)
);
ALTER TABLE context.document_members ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.document_circles (
  document_id uuid NOT NULL REFERENCES context.documents (id),
  circle context.circle_name NOT NULL REFERENCES context.circles (name),
  access context.circle_access DEFAULT 'write' NOT NULL,
  from_version integer DEFAULT 1 NOT NULL CHECK (from_version >= 1),
  added_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  added_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (document_id, circle)
);
ALTER TABLE context.document_circles ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.document_links (
  from_id uuid NOT NULL REFERENCES context.documents (id),
  to_id uuid NOT NULL REFERENCES context.documents (id),
  relation context.link_relation NOT NULL,
  note context.short_description DEFAULT '' NOT NULL,
  created_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  created_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (from_id, to_id, relation),
  CONSTRAINT document_links_check CHECK (from_id <> to_id)
);
ALTER TABLE context.document_links ENABLE ROW LEVEL SECURITY;

CREATE TABLE vault.entries (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  document_id uuid NOT NULL REFERENCES context.documents (id),
  kind context.entry_kind NOT NULL,
  name text,
  is_secret boolean DEFAULT false NOT NULL,
  archived_at timestamptz,
  CONSTRAINT entries_kind CHECK (
    CASE kind WHEN 'file' THEN name IS null WHEN 'field' THEN name IS NOT null AND is_secret ELSE false END
  ),
  CONSTRAINT entries_id_kind UNIQUE (id, kind)
);
ALTER TABLE vault.entries ENABLE ROW LEVEL SECURITY;

CREATE TABLE vault.file_versions (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  entry_id uuid NOT NULL,
  kind context.entry_kind GENERATED ALWAYS AS ('file') STORED,
  revision integer NOT NULL,
  filename context.upload_filename NOT NULL,
  description text DEFAULT '' NOT NULL,
  mime_type context.mime_type NOT NULL,
  external_uri text CHECK (btrim(external_uri) <> '' AND external_uri !~ '^(store|blob):'),
  size_bytes bigint CHECK (size_bytes IS null OR size_bytes >= 0),
  checksum context.sha256_hex REFERENCES vault.blobs (sha256),
  replaced_at timestamptz,
  created_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  created_at timestamptz DEFAULT now() NOT NULL,
  CONSTRAINT file_versions_contents CHECK (num_nonnulls(checksum, external_uri) > 0),
  CONSTRAINT file_versions_entry FOREIGN KEY (entry_id, kind) REFERENCES vault.entries (id, kind),
  CONSTRAINT file_versions_revision UNIQUE (entry_id, revision)
);
ALTER TABLE vault.file_versions ENABLE ROW LEVEL SECURITY;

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
ALTER TABLE vault.field_versions ENABLE ROW LEVEL SECURITY;

CREATE TABLE vault.file_pages (
  file_id uuid NOT NULL REFERENCES vault.file_versions (id) ON DELETE CASCADE,
  checksum context.sha256_hex NOT NULL,
  extractor integer NOT NULL CHECK (extractor > 0),
  page_no context.page_number NOT NULL,
  body text NOT NULL CHECK (octet_length(body) <= 2097152),
  terms tsvector DEFAULT '' NOT NULL,
  sections tsvector[],
  PRIMARY KEY (file_id, checksum, extractor, page_no)
);
ALTER TABLE vault.file_pages ENABLE ROW LEVEL SECURITY;

CREATE TABLE vault.agent_documents (
  user_id uuid NOT NULL,
  agent_id context.agent_id NOT NULL,
  document_id uuid NOT NULL REFERENCES context.documents (id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, agent_id, document_id),
  CONSTRAINT agent_documents_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
  REFERENCES vault.agents (user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE
);
ALTER TABLE vault.agent_documents ENABLE ROW LEVEL SECURITY;

CREATE TABLE vault.secret_approvals (
  id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
  request_id uuid DEFAULT gen_random_uuid() NOT NULL UNIQUE,
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE CASCADE,
  document_id uuid NOT NULL REFERENCES context.documents (id) ON DELETE CASCADE,
  key_name context.secret_field_key,
  requested_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  request_until timestamptz DEFAULT clock_timestamp() + '00:10:00'::interval NOT NULL,
  decision context.approval_decision DEFAULT 'pending' NOT NULL,
  reported_name context.agent_name DEFAULT vault.request_reported_name(),
  agent_id context.agent_id NOT NULL,
  binding text NOT NULL CHECK (binding <> ''),
  connection_until bigint,
  granted_at timestamptz,
  audit_id uuid DEFAULT gen_random_uuid() NOT NULL,
  file_id uuid REFERENCES vault.file_versions (id),
  field_id uuid REFERENCES vault.field_versions (id),
  CONSTRAINT secret_approvals_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
  REFERENCES vault.agents (user_id, agent_id),
  CONSTRAINT secret_approvals_check1 CHECK (decision <> 'pending' OR granted_at IS null),
  CONSTRAINT approval_target CHECK (
    file_id IS NOT null AND key_name IS null AND field_id IS null
    OR file_id IS null AND key_name IS NOT null AND (decision = 'pending' OR field_id IS NOT null)
  )
);
ALTER TABLE vault.secret_approvals ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.title_terms (
  document_id uuid PRIMARY KEY REFERENCES context.documents (id) ON DELETE CASCADE,
  normalized text NOT NULL,
  words tsvector GENERATED ALWAYS AS (to_tsvector('simple'::regconfig, normalized)) STORED,
  terms tsvector DEFAULT '' NOT NULL
);
ALTER TABLE context.title_terms ENABLE ROW LEVEL SECURITY;

CREATE TABLE vault.file_terms (
  file_id uuid PRIMARY KEY REFERENCES vault.file_versions (id) ON DELETE CASCADE,
  filename text NOT NULL,
  description text NOT NULL
);
ALTER TABLE vault.file_terms ENABLE ROW LEVEL SECURITY;

CREATE TABLE vault.field_terms (
  entry_id uuid PRIMARY KEY REFERENCES vault.entries (id) ON DELETE CASCADE,
  normalized text NOT NULL,
  terms tsvector NOT NULL
);
ALTER TABLE vault.field_terms ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.document_embeddings (
  document_id uuid NOT NULL REFERENCES context.documents (id) ON DELETE CASCADE,
  model context.embedding_model_key NOT NULL,
  chunk_no integer NOT NULL CHECK (chunk_no >= 0),
  start_char integer NOT NULL CHECK (start_char >= 0),
  end_char integer NOT NULL,
  embedding real[] NOT NULL,
  PRIMARY KEY (document_id, model, chunk_no),
  CONSTRAINT document_embeddings_check CHECK (end_char >= start_char),
  CONSTRAINT document_embeddings_embedding_check CHECK (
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
ALTER TABLE context.document_embeddings ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.target_embeddings (
  document_id uuid NOT NULL REFERENCES context.documents (id) ON DELETE CASCADE,
  model context.embedding_model_key NOT NULL,
  chunk_no integer NOT NULL,
  start_char integer NOT NULL,
  end_char integer NOT NULL,
  embedding real[] NOT NULL,
  file_id uuid REFERENCES vault.file_versions (id) ON DELETE CASCADE,
  label text NOT NULL,
  page_no integer NOT NULL CHECK (page_no >= 0 AND page_no <= 100),
  extractor integer NOT NULL,
  CONSTRAINT target_embeddings_check CHECK (page_no = 0 AND extractor = 0 OR file_id IS NOT null AND extractor > 0),
  CONSTRAINT document_embeddings_check CHECK (end_char >= start_char),
  CONSTRAINT document_embeddings_chunk_no_check CHECK (chunk_no >= 0),
  CONSTRAINT document_embeddings_embedding_check CHECK (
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
  ),
  CONSTRAINT document_embeddings_start_char_check CHECK (start_char >= 0)
);
ALTER TABLE context.target_embeddings ENABLE ROW LEVEL SECURITY;

-- 2. Tables that stay.
ALTER TABLE vault.agents ADD COLUMN files_enabled boolean DEFAULT true NOT NULL;
UPDATE vault.agents SET files_enabled = false
WHERE files_level = 'find';

ALTER TABLE context.audit_log RENAME COLUMN record_id TO document_id;
ALTER TABLE context.audit_log RENAME COLUMN revision TO document_version;
ALTER INDEX context.audit_log_record_time RENAME TO idx_audit_log_document_time;

ALTER TABLE context.preview_passages RENAME COLUMN record_id TO document_id;
ALTER TABLE context.preview_passages DROP CONSTRAINT preview_passages_record_id_fkey;
ALTER TABLE context.embedding_work RENAME COLUMN record_id TO document_id;
ALTER TABLE context.embedding_work DROP CONSTRAINT embedding_work_record_id_fkey;
ALTER INDEX context.embedding_work_record RENAME TO embedding_work_parent;
COMMENT ON TABLE context.search_vocab IS
'Every search lexeme of every document. Global across users: read only through context.my_search_expansions. Insert-only; a stale word matches no visible document and is ignored.';

-- 3. Rows. The new tables still have their names.

-- 4. Refuse if something has no place in the old tables. Then the new tables go.
DO $$
BEGIN
  IF (SELECT count(*) FROM context.documents) + (SELECT count(*) FROM vault.entries WHERE kind = 'file')
      <> (SELECT count(*) FROM context.records)
    OR EXISTS (SELECT FROM vault.agents WHERE documents_level <> 'edit' OR files_level = 'read')
    OR EXISTS (SELECT FROM context.record_grants)
    OR EXISTS (SELECT FROM mcp.blob_uploads WHERE document_id IS NULL)
    OR EXISTS (SELECT FROM context.audit_log WHERE starts_with(table_name, 'context.record')) THEN
    RAISE EXCEPTION 'The old tables cannot hold what was saved since the upgrade. Use the backup from before it.'
      USING ERRCODE = '55000';
  END IF;
END;
$$;
ALTER TABLE vault.agents DROP COLUMN documents_level, DROP COLUMN files_level;
ALTER TABLE mcp.blob_uploads RENAME COLUMN sensitive TO is_secret;
ALTER TABLE mcp.blob_uploads ALTER COLUMN document_id SET NOT NULL, DROP COLUMN space, DROP COLUMN prefix;
DELETE FROM mcp.file_links
WHERE kind = 'upload';
ALTER TABLE mcp.file_links DROP CONSTRAINT file_links_target, ALTER COLUMN target_id SET NOT NULL;
ALTER TABLE context.audit_log
DROP COLUMN version_id,
DROP CONSTRAINT audit_log_record,
ADD CONSTRAINT audit_log_document_id_table_check CHECK (
  (
    table_name IN (
      'context.circles', 'context.circle_members', 'context.users', 'mcp.user_invites', 'mcp.user_identities'
    )
  )
  AND document_id IS null
  OR (
    table_name NOT IN (
      'context.circles', 'context.circle_members', 'context.users', 'mcp.user_invites', 'mcp.user_identities'
    )
  )
  AND document_id IS NOT null
),
DROP CONSTRAINT audit_log_table_name_check,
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
DROP TABLE context.record_chunks,
context.record_titles,
context.record_grants,
context.agent_records,
context.record_pages,
context.record_versions,
context.record_links,
context.record_circles,
context.record_members,
context.record_keys,
context.record_texts,
context.records;
DROP DOMAIN context.record_kind, context.record_level, context.record_title, context.record_prefix;

-- 5. Keys and indexes, after the rows.
ALTER TABLE context.preview_passages
ADD FOREIGN KEY (document_id) REFERENCES context.documents (id) ON DELETE CASCADE;
ALTER TABLE context.embedding_work
ADD FOREIGN KEY (document_id) REFERENCES context.documents (id) ON DELETE CASCADE;
CREATE INDEX idx_documents_active ON context.documents (space, updated_at DESC) WHERE archived_at IS null;
CREATE INDEX idx_documents_ends_on ON context.documents (ends_on)
WHERE ends_on IS NOT null AND archived_at IS null;
CREATE UNIQUE INDEX idx_documents_external_key ON context.documents (space, external_key)
WHERE external_key IS NOT null AND archived_at IS null;
CREATE INDEX idx_documents_search_trgm ON context.documents USING gin (search_text public.gin_trgm_ops);
CREATE INDEX idx_documents_search_tsv ON context.documents USING gin (search_tsv);
CREATE INDEX idx_documents_tags ON context.documents USING gin (tags);
CREATE UNIQUE INDEX idx_document_keys_current ON context.document_keys (user_id, space, key) WHERE current;
CREATE INDEX idx_document_keys_key ON context.document_keys (key);
CREATE INDEX idx_document_members_user_id ON context.document_members (user_id, document_id);
CREATE INDEX idx_document_circles_circle ON context.document_circles (circle, document_id);
CREATE INDEX idx_document_links_to_id ON context.document_links (to_id, relation, from_id);
CREATE INDEX entries_document ON vault.entries (document_id);
CREATE UNIQUE INDEX entries_field_name ON vault.entries (document_id, name) WHERE archived_at IS null;
CREATE UNIQUE INDEX file_versions_current ON vault.file_versions (entry_id) WHERE replaced_at IS null;
CREATE INDEX file_versions_checksum ON vault.file_versions (checksum);
CREATE UNIQUE INDEX field_versions_current ON vault.field_versions (entry_id) WHERE replaced_at IS null;
CREATE INDEX file_pages_terms ON vault.file_pages USING gin (terms);
CREATE INDEX secret_approvals_user ON vault.secret_approvals (user_id, requested_at DESC);
CREATE INDEX secret_approvals_document ON vault.secret_approvals (document_id, user_id);
CREATE INDEX secret_approvals_agent ON vault.secret_approvals (user_id, agent_id);
CREATE INDEX secret_approvals_file ON vault.secret_approvals (file_id) WHERE file_id IS NOT null;
CREATE INDEX secret_approvals_field ON vault.secret_approvals (field_id) WHERE field_id IS NOT null;
CREATE UNIQUE INDEX target_embeddings_source ON context.target_embeddings (
  document_id, model, file_id, md5(label), extractor, page_no, chunk_no
) NULLS NOT DISTINCT;
CREATE INDEX target_embeddings_file ON context.target_embeddings (file_id);
CREATE INDEX idx_audit_log_document_version ON context.audit_log (document_id, document_version DESC)
WHERE table_name = 'context.documents' AND document_version IS NOT null;
