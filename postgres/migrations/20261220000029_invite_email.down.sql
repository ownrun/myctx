-- Replace the existing function in place to preserve its owner, grants and search path.
DO $migration$
DECLARE
  ddl text := pg_get_functiondef('mcp.redeem_invite(bytea,text,text,text,boolean)'::regprocedure);
  old_value constant text := $value$btrim(COALESCE(p_email, ''))$value$;
  old_check constant text := $check$  IF char_length(v_email) > 320 OR v_email ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid email' USING ERRCODE = '22023';
  END IF;

  v_email_verified := COALESCE(p_email_verified, FALSE) AND v_email <> '';$check$;
BEGIN
  IF strpos(ddl, old_value) = 0 OR strpos(ddl, old_check) = 0 THEN
    RAISE EXCEPTION 'Unexpected mcp.redeem_invite definition';
  END IF;
  ddl := replace(ddl, old_value, $value$left(btrim(COALESCE(p_email, '')), 320)$value$);
  EXECUTE replace(ddl, old_check, $check$  v_email_verified := COALESCE(p_email_verified, FALSE) AND v_email <> '';$check$);
END
$migration$;
