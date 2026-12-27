DO $$
DECLARE doc uuid;
BEGIN
  SELECT record_id INTO doc FROM context.record_texts WHERE char_length(body) > 250000 LIMIT 1;
  IF doc IS NOT NULL THEN
    RAISE EXCEPTION 'The text of record % has more than 250,000 characters. The old version cannot hold it.', doc
      USING ERRCODE = '55000';
  END IF;
END;
$$;
ALTER DOMAIN context.document_body ADD CONSTRAINT document_body_check CHECK (char_length(value) <= 250000);

-- The old worker takes a piece with some vectors for finished. So a text that is only partly indexed starts again. Its
-- job is still in the queue.
DELETE FROM context.record_chunks c USING (
  SELECT
    k.version_id,
    k.model,
    k.extractor,
    k.page_no
  FROM context.record_chunks k
  JOIN context.record_texts t ON t.record_id = k.record_id
  LEFT JOIN context.record_pages p
    ON p.version_id = k.version_id AND p.extractor = k.extractor AND p.page_no = k.page_no
  GROUP BY k.version_id, k.model, k.extractor, k.page_no
  HAVING max(k.end_char) < max(length(CASE WHEN k.page_no = 0 THEN t.body ELSE p.body END))
) part
WHERE
  (c.version_id, c.model, c.extractor, c.page_no) = (part.version_id, part.model, part.extractor, part.page_no);

-- The words of a long text can count twice where its parts overlap, until its next save.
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
