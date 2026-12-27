-- The key for sensitive texts and logins, encrypted for the key of the server and the recovery key.

-- One row, or none on a server without sensitive records and connected services.
CREATE TABLE mcp.database_key (
  singleton boolean DEFAULT true PRIMARY KEY CHECK (singleton),
  sealed bytea NOT NULL,
  -- Shows that a server with the key of the server made this row.
  proof bytea NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL
);
ALTER TABLE mcp.database_key ENABLE ROW LEVEL SECURITY;
