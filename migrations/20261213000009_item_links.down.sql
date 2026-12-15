-- Reverse 20261213000009_item_links.up.sql:
-- restore migration 07 audit_log check and policy, and drop context.item_links and its triggers.

DROP POLICY IF EXISTS rls_audit_log_select ON context.audit_log;

CREATE POLICY rls_audit_log_select ON context.audit_log
  FOR SELECT
  USING (
    CASE
      WHEN table_name IN ('context.circles', 'context.circle_members') THEN
        context.my_circle_member_exists(space)

      WHEN table_name = 'context.items' THEN
        context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR item_version > context.my_item_from_version(item_id)
          OR (
            item_version = context.my_item_from_version(item_id)
            AND (old_data IS NULL OR COALESCE((old_data->>'redacted')::BOOLEAN, FALSE) = TRUE)
          )
        )

      WHEN table_name = 'vault.secrets' THEN
        pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
        AND context.my_item_access(item_id) >= 1
        AND (
          context.my_secret_from_version(item_id) = 1
          OR COALESCE(item_version, 0) >= context.my_secret_from_version(item_id)
          OR (action = 'READ' AND changed_at >= context.my_item_added_at(item_id))
        )

      WHEN table_name = 'vault.files' THEN
        pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
        AND context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR changed_at >= context.my_item_added_at(item_id)
        )

      WHEN table_name IN ('context.item_members', 'context.item_circles') THEN
        context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR changed_at >= context.my_item_added_at(item_id)
        )

      ELSE FALSE
    END
  );

ALTER TABLE context.audit_log DROP CONSTRAINT IF EXISTS audit_log_table_name_check;
ALTER TABLE context.audit_log ADD CONSTRAINT audit_log_table_name_check
  CHECK (table_name IN (
    'context.items',
    'vault.secrets',
    'vault.files',
    'context.circles',
    'context.circle_members',
    'context.item_members',
    'context.item_circles'
  ));

DROP TRIGGER IF EXISTS trg_audit_item_links ON context.item_links;
DROP TRIGGER IF EXISTS trg_item_links_before_write ON context.item_links;
DROP TABLE IF EXISTS context.item_links;
DROP FUNCTION IF EXISTS context.trg_audit_item_links();
DROP FUNCTION IF EXISTS context.trg_item_links_before_write();
