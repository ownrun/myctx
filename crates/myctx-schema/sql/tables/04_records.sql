-- Records, which are documents and files, their texts, and the keys that people save documents under.

-- What an assistant finds. The text is in record_texts, because PostgreSQL hides rows and not columns.
-- The server cannot read a date after 9999-12-30 22:00 UTC or an infinite one. "Never" is NULL.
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
  -- Lets a version belong only to a record of its own kind.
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
CREATE INDEX records_in_space ON context.records (space, updated_at DESC)
WHERE archived_at IS null AND deleted_at IS null;
-- The newest of one kind first. A list stops after one page.
CREATE INDEX records_updated ON context.records (kind, updated_at DESC, id DESC)
WHERE archived_at IS null AND deleted_at IS null;
CREATE INDEX records_created ON context.records (kind, created_at DESC, id DESC)
WHERE archived_at IS null AND deleted_at IS null;
CREATE INDEX records_ending ON context.records (ends_on)
WHERE ends_on IS NOT null AND archived_at IS null AND deleted_at IS null;
CREATE INDEX records_in_prefix ON context.records (space, lower(prefix) text_pattern_ops) WHERE prefix <> '';
CREATE INDEX records_tags ON context.records USING gin (tags);
CREATE INDEX records_due ON context.records (purge_at) WHERE purge_at IS NOT null;
CREATE INDEX records_import ON context.records (external_key) WHERE external_key IS NOT null;
-- A record in the trash gives its key free.
CREATE UNIQUE INDEX records_external_key ON context.records (space, external_key)
WHERE external_key IS NOT null AND archived_at IS null AND deleted_at IS null;
ALTER TABLE context.records ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE context.records IS
'All documents and files, one row each, without their text. Everybody who can see a record sees this row, and also an assistant that may not read it. Active means that archived_at and deleted_at are empty.';
COMMENT ON COLUMN context.records.external_key IS
'Import key: which mail or scan this document came from. Keys chosen by people are in context.record_keys.';
COMMENT ON COLUMN context.records.revision IS
'Counts each change, also one that makes no version. A save names the revision it is based on.';
COMMENT ON COLUMN context.records.purge_at IS
'The day in the trash is over. From then on nobody can open or restore the record.';

-- The current text of a document, and the description of a file. That of a sensitive record is encrypted: body is
-- empty and sealed has it.
CREATE TABLE context.record_texts (
  record_id uuid PRIMARY KEY REFERENCES context.records (id) ON DELETE CASCADE,
  body context.document_body DEFAULT '' NOT NULL,
  search_aliases text[] DEFAULT '{}' NOT NULL,
  sealed context.sealed_value,
  CONSTRAINT record_texts_search_aliases CHECK (
    cardinality(search_aliases) <= 32
    AND coalesce(array_ndims(search_aliases), 1) = 1
    AND array_position(search_aliases, null::text) IS null
    AND length(array_to_string(search_aliases, ' ')) <= 2048
  ),
  CONSTRAINT record_texts_sealed CHECK (sealed IS null OR body = '' AND search_aliases = '{}')
);
ALTER TABLE context.record_texts ENABLE ROW LEVEL SECURITY;
COMMENT ON COLUMN context.record_texts.search_aliases IS
'Derived synonyms, translations and alternate spellings. Searchable by everybody who can read this text.';

-- Which mail or scan a record came from. The server remembers this when it imports, and a change of the text, of the
-- import key or of the attached files does not change it. A document has a row for its own key, and a conversation one
-- more for each of its mails. A file has the keys of the mails or the scan that it came with. The sender of a mail in a
-- sensitive record is encrypted: sender is empty and sealed has it.
CREATE TABLE context.record_imports (
  record_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  external_key context.external_key NOT NULL,
  sender context.short_description,
  sealed context.sealed_value,
  sent_at timestamptz,
  PRIMARY KEY (record_id, external_key),
  CONSTRAINT record_imports_sealed CHECK (num_nonnulls(sender, sealed) < 2),
  CONSTRAINT record_imports_sent_at CHECK (
    sent_at > '-infinity'::timestamptz AND sent_at < '9999-12-30 22:00:01+00'::timestamptz
  )
);
CREATE INDEX record_imports_external_key ON context.record_imports (external_key);
ALTER TABLE context.record_imports ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE context.record_imports IS
'Which mails, scans and conversations a record was imported from. Only an import adds rows, and they go with the record.';

-- A key decides where one person's next save goes, so it belongs to that person and not to the
-- document. It is no longer current when the document has left the space: it stays taken there, but no save uses it.
-- See docs/decisions/0008-document-keys.md.
CREATE TABLE context.record_keys (
  record_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE CASCADE,
  space context.space_name NOT NULL,
  key context.external_key NOT NULL,
  current boolean DEFAULT true NOT NULL,
  PRIMARY KEY (record_id, user_id),
  CONSTRAINT record_keys_own CHECK (key !~ '^(email|thread|paperless):[0-9a-f]{32}:')
);
CREATE UNIQUE INDEX record_keys_current ON context.record_keys (user_id, space, key) WHERE current;
CREATE INDEX record_keys_key ON context.record_keys (key);
ALTER TABLE context.record_keys ENABLE ROW LEVEL SECURITY;
