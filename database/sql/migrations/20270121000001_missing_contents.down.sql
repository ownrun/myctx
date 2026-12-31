DO $$
BEGIN
  IF EXISTS (SELECT FROM context.audit_log WHERE action = 'MISSING') THEN
    RAISE feature_not_supported USING MESSAGE =
      'The log says that contents of files are missing, and the old version cannot keep that. Restore the backup from before the upgrade';
  END IF;
END $$;
ALTER TABLE context.audit_log DROP CONSTRAINT audit_log_action_check;
ALTER TABLE context.audit_log
ADD CONSTRAINT audit_log_action_check CHECK (action IN ('INSERT', 'UPDATE', 'DELETE', 'READ'));
