DROP TRIGGER guard_file_protection ON vault.files;
DROP FUNCTION vault.guard_file_protection();
DO $$
DECLARE
  req text := pg_get_functiondef('vault.request_secret_target(uuid,text,uuid,uuid)'::regprocedure);
  redeem text := pg_get_functiondef('vault.redeem_secret_file(uuid,uuid)'::regprocedure);
BEGIN
  EXECUTE replace(req,'OR p_item IS NULL','OR token_until IS NULL OR p_item IS NULL');
  EXECUTE replace(replace(redeem,
    'OR to_timestamp((client->>''connection_until'')::bigint) <= clock_timestamp()',
    'OR NOT coalesce(to_timestamp((client->>''connection_until'')::bigint) > clock_timestamp(),false)'),
    'r.connection_until IS NOT DISTINCT FROM ', 'r.connection_until=');
END;
$$;
