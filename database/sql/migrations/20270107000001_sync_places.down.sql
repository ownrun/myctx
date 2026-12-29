CREATE DOMAIN context.imap_uid AS bigint CHECK (value BETWEEN 1 AND 4294967295);
CREATE DOMAIN context.imap_uid_validity AS bigint CHECK (value BETWEEN 1 AND 4294967295);
CREATE DOMAIN context.imap_folder AS context.line
CHECK (char_length(value) BETWEEN 1 AND 200)
CHECK (value = 'INBOX' OR value !~ '^[Ii][Nn][Bb][Oo][Xx]$');

CREATE TABLE ingest.imap_cursors (
  source_id uuid NOT NULL REFERENCES ingest.sources (id) ON DELETE CASCADE,
  folder context.imap_folder NOT NULL,
  uidvalidity context.imap_uid_validity,
  last_uid context.imap_uid,
  updated_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (source_id, folder)
);
ALTER TABLE ingest.imap_cursors ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.imap_cursors IS
'Incremental IMAP UIDVALIDITY + last synced UID watermarks per (source_id, folder).';

-- Only mailboxes have places.
INSERT INTO ingest.imap_cursors (source_id, folder, uidvalidity, last_uid, updated_at)
SELECT
  source_id,
  part,
  (place ->> 'uidvalidity')::bigint,
  (place ->> 'last_uid')::bigint,
  updated_at
FROM ingest.sync_places;

DROP TABLE ingest.sync_places;
DROP DOMAIN context.sync_part;
