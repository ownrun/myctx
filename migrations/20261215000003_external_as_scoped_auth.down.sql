-- Migration 15 (external_as_scoped_auth) removes built-in OAuth broker tables,
-- runtime admin privileges, and per-user vault booleans in favor of external-AS
-- scope-gated RLS and durable Console sessions.
DO $$
BEGIN
  RAISE EXCEPTION 'Migration 15 (external_as_scoped_auth) is irreversible; restore from a pg_dump backup instead.'
    USING ERRCODE = '0A000';
END $$;
