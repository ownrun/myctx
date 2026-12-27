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

-- 3. Refuse if something has no place in the old tables. Every change since the upgrade is in the log under the
-- new names, so the rest is for what the upgrade itself made and for changes that somebody made by hand.
DO $$
BEGIN
  IF EXISTS (SELECT FROM context.audit_log WHERE starts_with(table_name, 'context.record'))
    OR EXISTS (SELECT FROM vault.agents WHERE documents_level <> 'edit' OR files_level = 'read')
    OR EXISTS (
      SELECT FROM context.record_grants
      WHERE level IS DISTINCT FROM 'read' OR ends_at IS NOT NULL OR binding IS NOT NULL
    )
    OR EXISTS (SELECT FROM mcp.blob_uploads WHERE document_id IS NULL)
    OR EXISTS (SELECT FROM context.record_versions WHERE purge_at IS NOT NULL)
    OR EXISTS (
      SELECT FROM context.records WHERE deleted_at IS NOT NULL OR prefix <> ''
        OR kind = 'document' AND sensitive
        OR kind = 'file' AND num_nonnulls(starts_on, ends_on, external_key) > 0
    )
    -- Each file is on one document, and has its space, tag, people, circles and assistants.
    OR EXISTS (
      SELECT FROM context.records f
      LEFT JOIN context.record_links l ON l.to_id = f.id AND l.relation = 'attachment'
      LEFT JOIN context.records d ON d.id = l.from_id
      WHERE f.kind = 'file' AND (
        f.space IS DISTINCT FROM d.space
        OR f.tags <> CASE WHEN 'no-embed' = ANY(d.tags) THEN '{no-embed}' ELSE '{}' END::text[]
        OR (SELECT count(*) FROM context.record_links x WHERE x.to_id = f.id AND x.relation = 'attachment') <> 1
        OR ARRAY(
          SELECT (m.user_id, m.role, m.added_at)::text FROM context.record_members m WHERE m.record_id = f.id
          UNION ALL SELECT (c.circle, c.access, c.added_at)::text FROM context.record_circles c WHERE c.record_id = f.id
          UNION ALL SELECT (a.user_id, a.agent_id)::text FROM context.agent_records a WHERE a.record_id = f.id
          ORDER BY 1
        ) <> ARRAY(
          SELECT (m.user_id, m.role, m.added_at)::text FROM context.record_members m WHERE m.record_id = d.id
          UNION ALL SELECT (c.circle, c.access, c.added_at)::text FROM context.record_circles c WHERE c.record_id = d.id
          UNION ALL SELECT (a.user_id, a.agent_id)::text FROM context.agent_records a WHERE a.record_id = d.id
          ORDER BY 1
        )
      )
    )
    OR EXISTS (
      SELECT FROM context.record_links l JOIN context.records t ON t.id = l.to_id
      WHERE l.relation <> 'attachment' AND t.kind = 'file'
    ) THEN
    RAISE EXCEPTION 'The old tables cannot hold secret fields that became a document, or what was saved since the upgrade. Use the backup from before it.'
      USING ERRCODE = '55000';
  END IF;
END;
$$;

-- 4. Rows. The new tables still have their names.
INSERT INTO
  context.documents (
    id,
    space,
    title,
    body,
    tags,
    starts_on,
    ends_on,
    external_key,
    version,
    archived_at,
    search_tsv,
    created_by,
    updated_by,
    created_at, updated_at, search_aliases
  )
SELECT
  r.id,
  r.space,
  r.title,
  t.body,
  r.tags,
  r.starts_on,
  r.ends_on,
  r.external_key,
  r.revision,
  r.archived_at,
  t.search_tsv,
  r.created_by,
  r.updated_by,
  r.created_at,
  r.updated_at,
  t.search_aliases
FROM context.records r JOIN context.record_texts t ON t.record_id = r.id
WHERE r.kind = 'document';
INSERT INTO context.document_keys (document_id, user_id, space, key, current)
SELECT
  record_id,
  user_id,
  space,
  key,
  current
FROM context.record_keys;
-- The old rules also ask which version was current when somebody got access.
INSERT INTO context.document_members (document_id, role, from_version, added_by, added_at, user_id)
SELECT
  m.record_id,
  m.role,
  coalesce(x.version, 1),
  m.added_by,
  m.added_at,
  m.user_id
FROM context.record_members m JOIN context.documents d ON d.id = m.record_id
CROSS JOIN LATERAL (
  SELECT max(a.document_version) AS version FROM context.audit_log a
  WHERE a.document_id = d.id AND a.table_name = 'context.documents' AND a.changed_at <= m.added_at
) x;
INSERT INTO context.document_circles (document_id, circle, access, from_version, added_by, added_at)
SELECT
  c.record_id,
  c.circle,
  c.access,
  coalesce(x.version, 1),
  c.added_by,
  c.added_at
FROM context.record_circles c JOIN context.documents d ON d.id = c.record_id
CROSS JOIN LATERAL (
  SELECT max(a.document_version) AS version FROM context.audit_log a
  WHERE a.document_id = d.id AND a.table_name = 'context.documents' AND a.changed_at <= c.added_at
) x;
INSERT INTO context.document_links (from_id, to_id, relation, note, created_by, created_at)
SELECT
  from_id,
  to_id,
  relation,
  note,
  created_by,
  created_at
FROM context.record_links
WHERE relation <> 'attachment';
INSERT INTO vault.agent_documents (user_id, agent_id, document_id)
SELECT
  a.user_id,
  a.agent_id,
  a.record_id
FROM context.agent_records a JOIN context.documents d ON d.id = a.record_id;

-- The upgrade archived the files of archived documents. The log has no entry about that.
INSERT INTO vault.entries (id, document_id, kind, is_secret, archived_at)
SELECT
  r.id,
  l.from_id,
  'file',
  r.sensitive,
  CASE WHEN d.archived_at IS null OR EXISTS (
    SELECT FROM context.audit_log a
    WHERE a.document_id = r.id AND 'archived_at' = any(a.changed_fields)
  ) THEN r.archived_at END
FROM context.records r
JOIN context.record_links l ON l.to_id = r.id AND l.relation = 'attachment'
JOIN context.documents d ON d.id = l.from_id;
INSERT INTO
  vault.file_versions (
    id,
    entry_id,
    revision,
    filename,
    description,
    mime_type,
    external_uri,
    size_bytes,
    checksum,
    replaced_at,
    created_by,
    created_at
  )
SELECT
  id,
  record_id,
  version,
  title,
  body,
  mime_type,
  external_uri,
  size_bytes,
  checksum,
  replaced_at,
  created_by,
  created_at
FROM context.record_versions
WHERE kind = 'file';
INSERT INTO vault.file_pages (file_id, checksum, extractor, page_no, body, terms, sections)
SELECT
  p.version_id,
  v.checksum,
  p.extractor,
  p.page_no,
  p.body,
  p.terms,
  p.sections
FROM context.record_pages p JOIN context.record_versions v ON v.id = p.version_id
WHERE v.checksum IS NOT null;
INSERT INTO
  vault.secret_approvals (
    id,
    user_id,
    document_id,
    requested_at,
    request_until,
    decision,
    reported_name,
    agent_id,
    binding,
    granted_at,
    file_id
  )
SELECT
  g.id,
  g.user_id,
  e.document_id,
  g.asked_at,
  g.answer_until,
  'always',
  g.reported_name,
  g.agent_id,
  'upgrade',
  g.granted_at,
  v.id AS file_id
FROM context.record_grants g JOIN vault.entries e ON e.id = g.record_id
JOIN vault.file_versions v ON v.entry_id = e.id AND v.replaced_at IS null;

-- The log had the texts, and the reasons of a save.
DELETE FROM context.audit_log
WHERE table_name = 'vault.entries' AND action = 'READ' AND new_data ? 'agent_id' AND NOT new_data ? 'versions';
UPDATE context.audit_log SET new_data = new_data - 'agent_id'
WHERE action = 'READ' AND new_data ? 'agent_id';
UPDATE context.audit_log a SET
  new_data = a.new_data || CASE v.kind
    WHEN 'document'
      THEN (
        SELECT to_jsonb(x) FROM (
          SELECT v.title, v.body, v.tags, v.starts_on, v.ends_on, r.external_key -- noqa: LT09, RF01
        ) x
      )
    ELSE jsonb_build_object(
      'filename', v.title, 'description', v.body, 'external_uri', v.external_uri, 'checksum', v.checksum
    )
  END,
  change_reason = CASE WHEN a.version_id = v.id THEN v.change_reason ELSE a.change_reason END
FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
WHERE
  a.document_id = v.record_id
  AND a.new_data IS NOT null
  AND a.new_data ->> 'redacted' IS null
  AND a.action IN ('INSERT', 'UPDATE')
  AND CASE v.kind
    WHEN 'file' THEN a.version_id = v.id
    -- An entry that changed no text had the text of that time too.
    ELSE a.table_name = 'context.documents' AND v.version = (
      SELECT max(n.version) FROM context.record_versions n
      WHERE n.record_id = a.document_id AND n.version <= a.document_version
    )
  END;
UPDATE context.audit_log a SET document_id = e.document_id FROM vault.entries e
WHERE a.document_id = e.id;

INSERT INTO context.title_terms (document_id, normalized, terms)
SELECT
  t.record_id,
  t.normalized,
  t.terms
FROM context.record_titles t JOIN context.documents d ON d.id = t.record_id;
INSERT INTO vault.file_terms (file_id, filename, description)
SELECT
  id,
  btrim(regexp_replace(lower(public.unaccent(filename)), '[^[:alnum:]]+', ' ', 'g')),
  btrim(regexp_replace(lower(public.unaccent(description)), '[^[:alnum:]]+', ' ', 'g'))
FROM vault.file_versions;
DELETE FROM context.preview_passages
WHERE document_id IN (SELECT id FROM vault.entries);
INSERT INTO context.embedding_work (profile, document_id)
SELECT DISTINCT
  w.profile,
  e.document_id
FROM context.embedding_work w JOIN vault.entries e ON e.id = w.document_id
ON CONFLICT DO NOTHING;
DELETE FROM context.embedding_work
WHERE document_id IN (SELECT id FROM vault.entries);
INSERT INTO context.document_embeddings (document_id, model, chunk_no, start_char, end_char, embedding)
SELECT
  c.record_id,
  c.model,
  c.chunk_no,
  c.start_char,
  c.end_char,
  c.embedding::real[]
FROM context.record_chunks c JOIN context.documents d ON d.id = c.record_id;
INSERT INTO
  context.target_embeddings (
    document_id, model, chunk_no, start_char, end_char, embedding, file_id, label, page_no, extractor
  )
SELECT
  e.document_id,
  c.model,
  c.chunk_no,
  c.start_char,
  c.end_char,
  c.embedding::real[],
  v.id,
  v.filename,
  c.page_no,
  c.extractor
FROM context.record_chunks c
JOIN vault.entries e ON e.id = c.record_id
JOIN vault.file_versions v ON v.id = c.version_id
WHERE c.page_no > 0 OR v.description = '';

-- 5. The new tables go.
ALTER TABLE vault.agents DROP COLUMN documents_level, DROP COLUMN files_level;
ALTER TABLE mcp.blob_uploads RENAME COLUMN sensitive TO is_secret;
ALTER TABLE mcp.blob_uploads ALTER COLUMN document_id SET NOT NULL, DROP COLUMN space, DROP COLUMN prefix;
DELETE FROM mcp.file_links
WHERE kind = 'upload';
ALTER TABLE mcp.file_links
DROP CONSTRAINT file_links_target,
ALTER COLUMN target_id SET NOT NULL,
ADD COLUMN activation bytea,
ADD CONSTRAINT file_links_check1 CHECK (kind = 'download' AND octet_length(activation) = 32 OR activation IS null);
ALTER DOMAIN context.file_link_kind DROP CONSTRAINT file_link_kind_check;
ALTER DOMAIN context.file_link_kind
ADD CONSTRAINT file_link_kind_check CHECK (value IN ('download', 'secret', 'upload'));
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

-- 6. Keys and indexes, after the rows.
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
CREATE INDEX idx_mcp_auth_audit_log_secret_reads ON mcp.auth_audit_log (
  coalesce(details ->> 'document_id', details ->> 'item_id'), occurred_at DESC
)
WHERE action = 'secret.read';
