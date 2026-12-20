-- Invalidate after an update so the trigger can never replace NEW with OLD.
-- Deletes still retire approvals before the file foreign key is checked.
DROP TRIGGER retire_file_access ON vault.files;
CREATE TRIGGER retire_file_access BEFORE DELETE ON vault.files
  FOR EACH ROW WHEN (OLD.is_secret) EXECUTE FUNCTION vault.retire_file_access();
CREATE TRIGGER retire_updated_file_access AFTER UPDATE ON vault.files
  FOR EACH ROW WHEN (OLD.is_secret) EXECUTE FUNCTION vault.retire_file_access();

-- Old attachment audit entries include checksums and storage references.
-- Check current file visibility even for entries predating protection.
CREATE FUNCTION context.file_history_visible(file_id uuid) RETURNS boolean
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF context.has_scope('console:full') THEN RETURN true; END IF;
  IF NOT context.has_scope('vault:read') OR NOT has_schema_privilege(current_user,'vault','USAGE') THEN
    RETURN false;
  END IF;
  RETURN EXISTS (SELECT FROM vault.files f WHERE f.id=file_id);
END;
$$;
REVOKE ALL ON FUNCTION context.file_history_visible(uuid) FROM PUBLIC;
CREATE POLICY file_history ON context.audit_log AS RESTRICTIVE FOR SELECT
  USING (table_name <> 'vault.files' OR
    context.file_history_visible(coalesce(new_data->>'file_id',old_data->>'file_id')::uuid));
ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_file_history;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_file_history();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.file_history_visible(uuid) TO myctx_user;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
