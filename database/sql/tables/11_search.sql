-- Words prepared for search. All of it is derived from documents, files and field names.

CREATE TABLE context.search_settings (
  singleton boolean DEFAULT true PRIMARY KEY CHECK (singleton),
  languages regconfig[] DEFAULT '{}' NOT NULL
);
ALTER TABLE context.search_settings ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE context.search_settings IS
'One row. languages lists the text search configurations applied on top of the unstemmed simple one. Change it only through context.search_set_languages, which recomputes the index.';

CREATE TABLE context.search_vocab (
  word text NOT NULL
);
CREATE INDEX idx_search_vocab_trgm ON context.search_vocab USING gin (word public.gin_trgm_ops);
CREATE INDEX idx_search_vocab_word ON context.search_vocab (word);
ALTER TABLE context.search_vocab ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE context.search_vocab IS
'Every search lexeme of every document. Global across users: read only through context.my_search_expansions. Insert-only; a stale word matches no visible document and is ignored.';

-- A title ends with a blank that no query contains. When a name is appended, a
-- quoted phrase must then be whole in either of them and cannot run across.
CREATE TABLE context.title_terms (
  document_id uuid PRIMARY KEY REFERENCES context.documents (id) ON DELETE CASCADE,
  normalized text NOT NULL,
  words tsvector GENERATED ALWAYS AS (to_tsvector('simple'::regconfig, normalized)) STORED,
  terms tsvector DEFAULT '' NOT NULL
);
ALTER TABLE context.title_terms ENABLE ROW LEVEL SECURITY;

CREATE TABLE vault.file_terms (
  file_id uuid PRIMARY KEY REFERENCES vault.files (id) ON DELETE CASCADE,
  filename text NOT NULL,
  description text NOT NULL
);
ALTER TABLE vault.file_terms ENABLE ROW LEVEL SECURITY;

-- Only search reads this table, as its owner. No policy lets anyone else in.
-- Names can be too long for an index entry, so only the document is indexed.
CREATE TABLE vault.field_terms (
  document_id uuid NOT NULL REFERENCES vault.secrets (document_id) ON DELETE CASCADE,
  name text NOT NULL,
  normalized text NOT NULL,
  terms tsvector NOT NULL
);
CREATE INDEX field_terms_document ON vault.field_terms (document_id);
ALTER TABLE vault.field_terms ENABLE ROW LEVEL SECURITY;

-- Only the final page of results needs this map. Word sets disclose document content and follow the
-- live read rule of the document.
CREATE TABLE context.preview_passages (
  document_id uuid PRIMARY KEY REFERENCES context.documents (id) ON DELETE CASCADE,
  languages regconfig[] NOT NULL,
  starts integer[] NOT NULL,
  words tsvector[] NOT NULL,
  CONSTRAINT preview_passages_check CHECK (cardinality(starts) = (cardinality(words) + 1))
);
ALTER TABLE context.preview_passages ENABLE ROW LEVEL SECURITY;
ALTER TABLE context.preview_passages FORCE ROW LEVEL SECURITY;

INSERT INTO context.search_settings (languages) VALUES ('{english}');
