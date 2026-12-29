-- This stops if a text is longer than the old limit.
ALTER DOMAIN context.document_body ADD CONSTRAINT document_body_check CHECK (char_length(value) <= 250000);
ALTER TABLE context.record_texts ADD COLUMN search_tsv tsvector DEFAULT '' NOT NULL;
DO $$
DECLARE part record;
BEGIN
  FOR part IN SELECT record_id, terms FROM context.record_words ORDER BY record_id, part_no LOOP
    UPDATE context.record_texts SET search_tsv = search_tsv || part.terms WHERE record_id = part.record_id;
  END LOOP;
END;
$$;
CREATE INDEX record_texts_search ON context.record_texts USING gin (search_tsv);
DROP TABLE context.record_words;
