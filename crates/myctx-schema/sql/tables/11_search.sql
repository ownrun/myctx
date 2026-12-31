-- Words prepared for search. All of it is derived from records and their texts.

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
'Every search lexeme of every text that is not sensitive. Global across users: only context._expand_readable reads it, for words of texts that the caller can read. A save adds words, and context.rebuild_vocabulary removes those that no text has.';

-- What a record is found by without its text: normalized and words are the title, terms also has the tags
-- and the prefix. Everybody who can see the record can see them.
CREATE TABLE context.record_titles (
  record_id uuid PRIMARY KEY REFERENCES context.records (id) ON DELETE CASCADE,
  normalized text NOT NULL,
  words tsvector GENERATED ALWAYS AS (to_tsvector('simple'::regconfig, normalized)) STORED,
  terms tsvector DEFAULT '' NOT NULL
);
ALTER TABLE context.record_titles ENABLE ROW LEVEL SECURITY;

-- The words of a text, with title, tags, other spellings and prefix in the first part. A tsvector holds at most
-- 1 MB, so a long text has several parts. They follow the read rule of the text.
CREATE TABLE context.record_words (
  record_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  part_no integer NOT NULL,
  start_char integer NOT NULL,
  terms tsvector NOT NULL,
  PRIMARY KEY (record_id, part_no)
);
CREATE INDEX record_words_terms ON context.record_words USING gin (terms);
ALTER TABLE context.record_words ENABLE ROW LEVEL SECURITY;

-- Only the final page of results needs this map. Word sets disclose the text and follow its read rule.
CREATE TABLE context.preview_passages (
  record_id uuid PRIMARY KEY REFERENCES context.records (id) ON DELETE CASCADE,
  languages regconfig[] NOT NULL,
  starts integer[] NOT NULL,
  words tsvector[] NOT NULL,
  CONSTRAINT preview_passages_check CHECK (cardinality(starts) = (cardinality(words) + 1))
);
ALTER TABLE context.preview_passages ENABLE ROW LEVEL SECURITY;
ALTER TABLE context.preview_passages FORCE ROW LEVEL SECURITY;

-- The text files whose text the worker still has to read. Only IDs and times. A worker with the lease reads for the
-- person in reader, until ready_at. Then another one can take the job.
CREATE TABLE context.file_text_work (
  record_id uuid PRIMARY KEY REFERENCES context.records (id) ON DELETE CASCADE,
  ready_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  lease uuid UNIQUE,
  reader uuid
);
CREATE INDEX file_text_work_ready ON context.file_text_work (ready_at, record_id);
ALTER TABLE context.file_text_work ENABLE ROW LEVEL SECURITY;

INSERT INTO context.search_settings (languages) VALUES ('{english}');
