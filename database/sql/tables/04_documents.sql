-- Documents, and the keys that people save them under.

-- The server cannot read a date after 9999-12-30 22:00 UTC or an infinite one. "Never" is NULL.
CREATE TABLE context.documents (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  space text NOT NULL CHECK (space ~ '^[a-z][a-z0-9_-]*$' AND char_length(space) <= 63),
  title text NOT NULL,
  body text DEFAULT '' NOT NULL,
  tags text[] DEFAULT '{}' NOT NULL CHECK (context.valid_tags(tags)),
  starts_on timestamptz,
  ends_on timestamptz,
  external_key text,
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
  CONSTRAINT documents_title_check CHECK (
    title <> '' AND title = btrim(title) AND char_length(title) <= 300 AND title !~ '[[:cntrl:]]'
  ),
  CONSTRAINT documents_external_key_check CHECK (
    external_key = btrim(external_key)
    AND char_length(external_key) <= 200
    AND external_key !~ '[[:cntrl:]]'
    AND external_key ~ '^(email|thread|paperless):[0-9a-f]{32}:'
  )
);
CREATE INDEX idx_documents_active ON context.documents (space, updated_at DESC) WHERE archived_at IS null;
CREATE INDEX idx_documents_ends_on ON context.documents (ends_on)
WHERE ends_on IS NOT null AND archived_at IS null;
CREATE UNIQUE INDEX idx_documents_external_key ON context.documents (space, external_key)
WHERE external_key IS NOT null AND archived_at IS null;
CREATE INDEX idx_documents_search_trgm ON context.documents USING gin (search_text public.gin_trgm_ops);
CREATE INDEX idx_documents_search_tsv ON context.documents USING gin (search_tsv);
CREATE INDEX idx_documents_tags ON context.documents USING gin (tags);
ALTER TABLE context.documents ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE context.documents IS
'Single searchable table for family & personal context (1 doc = 1 row, Markdown body, tags for people & topics). Active filter is archived_at IS NULL. Keep raw passport numbers / SSNs in vault.secrets.';
COMMENT ON COLUMN context.documents.external_key IS
'Import key: which source record this document came from. Keys chosen by people are in context.document_keys.';
COMMENT ON COLUMN context.documents.search_aliases IS
'Derived synonyms, translations and alternate spellings. Searchable by every reader of this document.';

-- A key decides where one person's next save goes, so it belongs to that person and not to the
-- document. See docs/decisions/0008-document-keys.md.
CREATE TABLE context.document_keys (
  document_id uuid NOT NULL REFERENCES context.documents (id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE CASCADE,
  space text NOT NULL,
  key text NOT NULL,
  current boolean DEFAULT true NOT NULL,
  PRIMARY KEY (document_id, user_id),
  CONSTRAINT document_keys_key_check CHECK (
    key <> ''
    AND key = btrim(key)
    AND char_length(key) <= 200
    AND key !~ '[[:cntrl:]]'
    AND key !~ '^(email|thread|paperless):[0-9a-f]{32}:'
  )
);
CREATE UNIQUE INDEX idx_document_keys_current ON context.document_keys (user_id, space, key) WHERE current;
CREATE INDEX idx_document_keys_key ON context.document_keys (key);
ALTER TABLE context.document_keys ENABLE ROW LEVEL SECURITY;
