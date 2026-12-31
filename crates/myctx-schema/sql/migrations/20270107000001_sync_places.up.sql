-- How far the sync of a source came, as JSON that only the connector of the source reads.
-- Before, the columns were those of a mailbox.
CREATE DOMAIN context.sync_part AS context.line
CHECK (char_length(value) BETWEEN 1 AND 200);

CREATE TABLE ingest.sync_places (
  source_id uuid NOT NULL REFERENCES ingest.sources (id) ON DELETE CASCADE,
  part context.sync_part NOT NULL,
  place jsonb NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (source_id, part)
);
ALTER TABLE ingest.sync_places ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.sync_places IS
'How far the sync came in each part of a source, such as a folder. Only the connector of the source reads the place.';

INSERT INTO ingest.sync_places (source_id, part, place, updated_at)
SELECT
  source_id,
  folder,
  jsonb_build_object('uidvalidity', uidvalidity::bigint, 'last_uid', last_uid::bigint),
  updated_at
FROM ingest.imap_cursors;

DROP TABLE ingest.imap_cursors;
DROP DOMAIN context.imap_folder;
DROP DOMAIN context.imap_uid_validity;
DROP DOMAIN context.imap_uid;
