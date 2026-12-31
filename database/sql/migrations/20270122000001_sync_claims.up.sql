-- Until now, a lock that kept a connection open said who syncs a connected account.
CREATE TABLE ingest.sync_claims (
  connected_account_id uuid PRIMARY KEY REFERENCES ingest.connected_accounts (id) ON DELETE CASCADE,
  ticket uuid NOT NULL,
  expires_at timestamptz NOT NULL
);
ALTER TABLE ingest.sync_claims ENABLE ROW LEVEL SECURITY;
