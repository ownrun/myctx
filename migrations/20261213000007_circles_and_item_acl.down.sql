-- Migration 07 (circles_and_item_acl) rewrote RLS policies, triggers, views,
-- and search() from space_* group roles to SQL-managed circles and item ACLs.

DO $$
BEGIN
  RAISE EXCEPTION 'Migration 07 (circles_and_item_acl) is irreversible; restore from a pg_dump backup instead.'
    USING ERRCODE = '0A000';
END $$;
