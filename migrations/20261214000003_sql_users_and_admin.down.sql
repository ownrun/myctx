-- Migration 12 (sql_users_and_admin) replaced per-user PostgreSQL roles and
-- mcp.users with SQL-managed UUIDv7 context.users and static 4-role RLS.

DO $$
BEGIN
  RAISE EXCEPTION 'Migration 12 (sql_users_and_admin) is irreversible; restore from a pg_dump backup instead.'
    USING ERRCODE = '0A000';
END $$;
