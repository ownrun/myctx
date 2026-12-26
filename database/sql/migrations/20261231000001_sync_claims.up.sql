-- One server at a time syncs a source. A claim replaces a lock that kept a connection open.
CREATE TABLE ingest.sync_claims (
  source_id uuid PRIMARY KEY REFERENCES ingest.sources (id) ON DELETE CASCADE,
  ticket uuid NOT NULL,
  expires_at timestamptz NOT NULL
);
ALTER TABLE ingest.sync_claims ENABLE ROW LEVEL SECURITY;
