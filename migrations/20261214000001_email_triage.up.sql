-- Hash-only per-user email triage state (e.g. skipped/dismissed messages in Live Email Feed).
-- Zero subjects, senders, bodies, or credentials stored — only source-bound SHA-256 external_key slugs.
-- Only lifecontext_mcp receives SELECT, INSERT, DELETE grants; per-user and space_* roles receive ZERO grants.

CREATE TABLE ingest.email_triage (
  owner_role   TEXT NOT NULL REFERENCES mcp.users(db_role),
  source_id    UUID NOT NULL REFERENCES ingest.sources(id) ON DELETE CASCADE,
  external_key TEXT NOT NULL CHECK (
    external_key ~ '^email:[0-9a-f]{32}:[0-9a-f]{24}$'
    AND external_key LIKE ('email:' || replace(source_id::text, '-', '') || ':%')
  ),
  status       TEXT NOT NULL DEFAULT 'dismissed' CHECK (status IN ('dismissed')),
  dismissed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (source_id, external_key)
);

COMMENT ON TABLE ingest.email_triage IS
  'Per-user hash-only email triage state (dismissed/skipped messages). Stores only source-bound email:<source32>:<hash24> keys (zero subject, sender, or body). Granted SELECT, INSERT, DELETE only to lifecontext_mcp.';

CREATE INDEX idx_ingest_email_triage_owner_key
  ON ingest.email_triage (owner_role, external_key);

CREATE INDEX idx_ingest_email_triage_owner_source
  ON ingest.email_triage (owner_role, source_id);

REVOKE ALL ON TABLE ingest.email_triage FROM PUBLIC;
