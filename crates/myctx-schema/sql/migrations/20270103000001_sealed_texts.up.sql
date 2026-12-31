-- Sensitive texts and the logins of services are stored encrypted, with one key for the database.
--
-- The program puts the encrypted values in temporary tables before this, because PostgreSQL has no key:
--   sealed_texts (record_id, body, sealed): each different text of each sensitive record
--   sealed_uploads (file_id, sealed): the description of each sensitive upload
--   sealed_logins (source_id, login): each source

CREATE DOMAIN context.sealed_value AS bytea
CHECK (octet_length(value) >= 49)
CHECK (substring(value FROM 1 FOR 1) = '\x02');

CREATE TABLE mcp.database_key (
  singleton boolean DEFAULT true PRIMARY KEY CHECK (singleton),
  sealed bytea NOT NULL,
  proof bytea NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL
);
ALTER TABLE mcp.database_key ENABLE ROW LEVEL SECURITY;

-- 1. The texts.
ALTER TABLE context.record_texts ADD COLUMN sealed context.sealed_value;
ALTER TABLE context.record_versions ADD COLUMN sealed context.sealed_value;

CREATE TEMP TABLE IF NOT EXISTS sealed_texts (record_id uuid, body text, sealed bytea) ON COMMIT DROP;
-- The migration before this one counted placeholders instead of the values of secret fields.
WITH change AS (
  SELECT
    q.user_id,
    sum(octet_length(s.sealed) - 49 - octet_length(t.body)) AS bytes
  FROM context.record_texts t JOIN context.quota_objects q ON q.object_id = t.record_id AND q.kind = 'content_bytes'
  JOIN context.records r ON r.id = t.record_id AND r.sensitive
  JOIN pg_temp.sealed_texts s ON s.record_id = t.record_id AND s.body = t.body
  GROUP BY q.user_id
)

UPDATE context.quota_usage u
SET
  used = u.used + (
    SELECT sum(c.bytes) FROM change c
    WHERE u.user_id IS null OR c.user_id = u.user_id
  )
WHERE u.resource = 'content_bytes' AND EXISTS (
  SELECT FROM change c
  WHERE u.user_id IS null OR c.user_id = u.user_id
);
UPDATE context.record_texts t SET body = '', sealed = s.sealed, search_aliases = '{}'
FROM pg_temp.sealed_texts s, context.records r
WHERE r.id = t.record_id AND r.sensitive AND s.record_id = t.record_id AND s.body = t.body;
UPDATE context.record_versions v SET body = '', sealed = s.sealed
FROM pg_temp.sealed_texts s, context.records r
WHERE r.id = v.record_id AND r.sensitive AND s.record_id = v.record_id AND s.body = v.body;

-- The text of files, what the search made of a text, and vectors. All of it says what the text is about.
DELETE FROM context.record_pages p USING context.records r
WHERE r.id = p.record_id AND r.sensitive;
DELETE FROM context.record_chunks c USING context.records r
WHERE r.id = c.record_id AND r.sensitive;
DELETE FROM context.preview_passages p USING context.records r
WHERE r.id = p.record_id AND r.sensitive;
DELETE FROM context.embedding_work w USING context.records r
WHERE r.id = w.record_id AND r.sensitive;
DELETE FROM context.record_words w USING context.records r
WHERE r.id = w.record_id AND r.sensitive;

DO $$
BEGIN
  IF EXISTS (SELECT FROM context.record_texts t JOIN context.records r ON r.id = t.record_id WHERE (t.sealed IS NOT NULL) <> r.sensitive)
     OR EXISTS (SELECT FROM context.record_versions v JOIN context.records r ON r.id = v.record_id WHERE (v.sealed IS NOT NULL) <> r.sensitive) THEN
    RAISE EXCEPTION 'A sensitive text is not encrypted. Upgrade with the server key and the recovery key, see docs/operations.md'
      USING ERRCODE = '55000';
  END IF;
END $$;
ALTER TABLE context.record_texts
ADD CONSTRAINT record_texts_sealed CHECK (sealed IS null OR body = '' AND search_aliases = '{}');
ALTER TABLE context.record_versions ADD CONSTRAINT record_versions_sealed CHECK (sealed IS null OR body = '');

-- 2. Uploads in progress. A link can hold a readable description. Links last minutes, so people make new ones.
DELETE FROM mcp.file_links;
ALTER TABLE mcp.blob_uploads ADD COLUMN sealed_description context.sealed_value;
CREATE TEMP TABLE IF NOT EXISTS sealed_uploads (file_id uuid, sealed bytea) ON COMMIT DROP;
UPDATE mcp.blob_uploads u SET description = '', sealed_description = s.sealed
FROM pg_temp.sealed_uploads s
WHERE u.sensitive AND s.file_id = u.file_id;
DO $$
BEGIN
  IF EXISTS (SELECT FROM mcp.blob_uploads WHERE sensitive AND description <> '') THEN
    RAISE EXCEPTION 'The description of a sensitive upload is not encrypted. Upgrade with the server key and the recovery key, see docs/operations.md'
      USING ERRCODE = '55000';
  END IF;
END $$;
ALTER TABLE mcp.blob_uploads ADD CONSTRAINT blob_uploads_sealed
CHECK (CASE WHEN sensitive THEN description = '' ELSE sealed_description IS null END);

-- 3. The logins.
ALTER TABLE ingest.sources ADD COLUMN login context.sealed_value;
CREATE TEMP TABLE IF NOT EXISTS sealed_logins (source_id uuid, login bytea) ON COMMIT DROP;
UPDATE ingest.sources s SET login = l.login FROM pg_temp.sealed_logins l
WHERE l.source_id = s.id;
DO $$
BEGIN
  IF EXISTS (SELECT FROM ingest.sources WHERE login IS NULL) THEN
    RAISE EXCEPTION 'The login of a connected service is not encrypted. Upgrade with the server key and the recovery key, see docs/operations.md'
      USING ERRCODE = '55000';
  END IF;
END $$;
ALTER TABLE ingest.sources
ALTER COLUMN login SET NOT NULL,
DROP COLUMN aad_owner,
DROP COLUMN credentials_enc,
DROP COLUMN credentials_nonce,
DROP COLUMN key_version;
DROP DOMAIN context.credential_key_version;
COMMENT ON TABLE ingest.sources IS
'Mailboxes and Paperless servers of a person. Row rules limit access to the owner.';
