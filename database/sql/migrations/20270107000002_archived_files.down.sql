DO $$
BEGIN
  IF EXISTS (SELECT FROM context.audit_log WHERE table_name = 'context.record_circles'
             AND change_reason = 'Upgrade: it was archived before somebody got access through this circle') THEN
    RAISE feature_not_supported USING MESSAGE =
      'The upgrade stopped sharing archived sensitive files with circles. Restore the backup from before the upgrade';
  END IF;
END $$;
