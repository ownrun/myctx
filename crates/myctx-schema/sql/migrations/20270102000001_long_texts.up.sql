-- A text can have any length. Its words for search move to a table with a row for each part of the text. The upgrade
-- fills it when it loads the rules.
ALTER DOMAIN context.document_body DROP CONSTRAINT document_body_check;

CREATE TABLE context.record_words (
  record_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  part_no integer NOT NULL,
  start_char integer NOT NULL,
  terms tsvector NOT NULL,
  PRIMARY KEY (record_id, part_no)
);
CREATE INDEX record_words_terms ON context.record_words USING gin (terms);
ALTER TABLE context.record_words ENABLE ROW LEVEL SECURITY;
ALTER TABLE context.record_texts DROP COLUMN search_tsv;
