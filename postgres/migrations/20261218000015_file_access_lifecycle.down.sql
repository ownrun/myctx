DO $$
BEGIN
  IF EXISTS (SELECT FROM vault.files WHERE is_secret)
     OR EXISTS (SELECT FROM mcp.blob_uploads WHERE is_secret) THEN
    RAISE EXCEPTION 'Cannot remove file history protection with secret files' USING ERRCODE = '55000';
  END IF;
END;
$$;
DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_file_history() RENAME TO grant_static_roles;
DROP POLICY file_history ON context.audit_log;
DROP FUNCTION context.file_history_visible(uuid);
DROP TRIGGER retire_updated_file_access ON vault.files;
DROP TRIGGER retire_file_access ON vault.files;
CREATE TRIGGER retire_file_access BEFORE UPDATE OR DELETE ON vault.files
  FOR EACH ROW WHEN (OLD.is_secret) EXECUTE FUNCTION vault.retire_file_access();
SELECT context.grant_static_roles();
