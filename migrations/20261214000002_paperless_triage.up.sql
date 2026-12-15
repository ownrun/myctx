-- Extend ingest.sources kind check constraint and ingest.email_triage
-- external_key check constraint to accept both IMAP and Paperless-ngx sources.

ALTER TABLE ingest.sources DROP CONSTRAINT IF EXISTS chk_ingest_sources_kind;
ALTER TABLE ingest.sources ADD CONSTRAINT chk_ingest_sources_kind
  CHECK (kind IN ('imap', 'paperless'));

DO $$
DECLARE
  v_conname TEXT;
BEGIN
  FOR v_conname IN
    SELECT c.conname
    FROM pg_catalog.pg_constraint c
    JOIN pg_catalog.pg_class t ON t.oid = c.conrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
    WHERE n.nspname = 'ingest'
      AND t.relname = 'email_triage'
      AND c.contype = 'c'
      AND pg_catalog.pg_get_constraintdef(c.oid) LIKE '%external_key%'
  LOOP
    EXECUTE format('ALTER TABLE ingest.email_triage DROP CONSTRAINT %I', v_conname);
  END LOOP;
END $$;

ALTER TABLE ingest.email_triage
  ADD CONSTRAINT chk_ingest_triage_external_key CHECK (
    (
      external_key ~ '^email:[0-9a-f]{32}:[0-9a-f]{24}$'
      AND external_key LIKE ('email:' || replace(source_id::text, '-', '') || ':%')
    )
    OR (
      external_key ~ '^paperless:[0-9a-f]{32}:[0-9]{1,12}$'
      AND external_key LIKE ('paperless:' || replace(source_id::text, '-', '') || ':%')
    )
  );

COMMENT ON TABLE ingest.email_triage IS
  'Per-user hash-only triage state (dismissed/skipped feed items). Stores only source-bound email:<source32>:<hash24> or paperless:<source32>:<doc_id> keys (zero subject, sender, title, or body). Granted SELECT, INSERT, DELETE only to lifecontext_mcp.';
