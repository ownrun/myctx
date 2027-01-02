-- An older worker would keep trying a login that the server refused.
DO $$
BEGIN
  IF EXISTS (SELECT FROM ingest.connected_accounts WHERE login_refused) THEN
    RAISE feature_not_supported USING MESSAGE = 'Change the refused logins before reverting to a worker that would try them again.';
  END IF;
END;
$$;
ALTER TABLE ingest.connected_accounts DROP COLUMN login_refused;
