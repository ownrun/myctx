-- Which mails, scans and conversations a record came from is no longer in the text.
--
-- The program reads the old texts before this, because PostgreSQL has no key for the encrypted ones, and puts what it
-- finds in a temporary table:
--   imported_mails (record_id, external_key, sender, sealed, sent_at): each mail of a document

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

CREATE TEMP TABLE IF NOT EXISTS imported_mails (
  record_id uuid, external_key text, sender text, sealed bytea, sent_at timestamptz
) ON COMMIT DROP;
INSERT INTO context.record_imports (record_id, external_key, sender, sealed, sent_at)
SELECT DISTINCT ON (m.record_id, m.external_key)
  m.record_id,
  m.external_key,
  m.sender,
  m.sealed,
  m.sent_at
FROM pg_temp.imported_mails m;
INSERT INTO context.record_imports (record_id, external_key)
SELECT
  id,
  split_part(external_key, ':detached:', 1)
FROM context.records
WHERE external_key ~ '^(email|thread|paperless):[0-9a-f]{32}:'
ON CONFLICT DO NOTHING;
-- An import saved the files in the transaction that saved a version of their document.
INSERT INTO context.record_imports (record_id, external_key)
SELECT
  f.id,
  i.external_key
FROM context.record_imports i
JOIN context.record_links l ON l.from_id = i.record_id AND l.relation = 'attachment'
JOIN context.records f ON f.id = l.to_id AND f.kind = 'file'
WHERE
  i.external_key NOT LIKE 'thread:%'
  AND EXISTS (
    SELECT FROM context.record_versions v
    WHERE v.record_id = i.record_id AND v.created_at = f.created_at
  )
ON CONFLICT DO NOTHING;
