-- Reverse 20261214000002_paperless_triage.up.sql:
-- restore IMAP-only check constraints on ingest.email_triage and ingest.sources.

ALTER TABLE ingest.email_triage DROP CONSTRAINT IF EXISTS chk_ingest_triage_external_key;
ALTER TABLE ingest.email_triage
  ADD CONSTRAINT chk_ingest_triage_external_key CHECK (
    external_key ~ '^email:[0-9a-f]{32}:[0-9a-f]{24}$'
    AND external_key LIKE ('email:' || replace(source_id::text, '-', '') || ':%')
  );

COMMENT ON TABLE ingest.email_triage IS
  'Per-user hash-only email triage state (dismissed/skipped messages). Stores only source-bound email:<source32>:<hash24> keys (zero subject, sender, or body). Granted SELECT, INSERT, DELETE only to lifecontext_mcp.';

ALTER TABLE ingest.sources DROP CONSTRAINT IF EXISTS chk_ingest_sources_kind;
ALTER TABLE ingest.sources ADD CONSTRAINT chk_ingest_sources_kind
  CHECK (kind IN ('imap'));
