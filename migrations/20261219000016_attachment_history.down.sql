-- Refuse to discard a revision chain or re-enable superseded attachments.
DO $$
BEGIN
  IF EXISTS (SELECT FROM vault.files WHERE revision > 1 OR superseded) THEN
    RAISE EXCEPTION 'Attachment history requires this schema' USING ERRCODE='55000';
  END IF;
END;
$$;
DROP POLICY attachment_history_write ON vault.files;
DROP POLICY attachment_history_read ON vault.files;
DROP TRIGGER sync_attachment_protection ON vault.files;
DROP FUNCTION vault.sync_attachment_protection();
DROP TRIGGER validate_attachment_revision ON vault.files;
DROP FUNCTION vault.check_attachment_revision();
DROP INDEX vault.attachment_revisions;
DROP INDEX vault.attachment_head;
ALTER TABLE vault.files DROP COLUMN attachment_id, DROP COLUMN revision, DROP COLUMN superseded;
-- The old reader compares whole snapshot numbers. All surviving field grants
-- still refer to unchanged keys. Never rebind a missing or stale key.
UPDATE vault.secret_approvals a SET secret_version = s.version
FROM vault.secrets s WHERE a.item_id=s.item_id AND a.file_id IS NULL
  AND a.secret_version=(s.key_versions ->> a.key_name)::integer;

DO $$
DECLARE
  req text := pg_get_functiondef('vault.request_secret_target'::regproc);
  decide text := pg_get_functiondef('vault.decide_secret_request'::regproc);
BEGIN
  req := replace(req,'v integer; snapshot integer;', 'v integer;');
  req := replace(req,'SELECT coalesce((key_versions ->> p_key)::integer,version),version INTO v,snapshot FROM vault.secrets',
    'SELECT version INTO v FROM vault.secrets');
  req := replace(req,'AND version = snapshot;', 'AND version = v;');
  EXECUTE replace(req,'p_item,snapshot,space_name','p_item,v,space_name');
  EXECUTE replace(decide,'coalesce((s.key_versions ->> r.key_name)::integer,s.version) = r.secret_version',
    's.version = r.secret_version');
END;
$$;
DROP TRIGGER retire_secret_access ON vault.secrets;
DROP FUNCTION vault.retire_changed_keys();
CREATE TRIGGER retire_secret_access AFTER UPDATE ON vault.secrets
  FOR EACH ROW WHEN (OLD.version IS DISTINCT FROM NEW.version)
  EXECUTE FUNCTION vault.retire_secret_access();
DROP TRIGGER version_secret_keys ON vault.secrets;
DROP FUNCTION vault.track_key_versions();
ALTER TABLE vault.secrets DROP COLUMN key_versions;
DROP POLICY history_start ON context.audit_log;
DROP POLICY history_start ON vault.secret_versions;
ALTER TABLE context.audit_log ALTER COLUMN changed_at SET DEFAULT now();
DROP TRIGGER version_history_start ON context.item_members;
DROP TRIGGER version_history_start ON context.item_circles;
DROP TRIGGER version_history_start ON context.circle_members;
DROP FUNCTION context.stamp_history_start();
