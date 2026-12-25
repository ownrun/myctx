-- Remove two owner-rights functions that nothing calls (decision 0011). The grants name them.
DO $$
DECLARE
  src text := pg_get_functiondef('context.grant_roles_before_page_words()'::regprocedure);
  users constant text := E'\n            context.user_exists(TEXT),';
  roles constant text := E'\n            context.my_circle_role(TEXT),';
BEGIN
  IF strpos(src,users) = 0 OR strpos(src,roles) = 0 THEN RAISE EXCEPTION 'the static grants have changed'; END IF;
  EXECUTE replace(replace(src,users,''),roles,'');
END;
$$;
DROP FUNCTION context.user_exists(text);
DROP FUNCTION context.my_circle_role(text);

-- It only calls request_secret_target, which its callers may run themselves.
ALTER FUNCTION vault.request_secret_key(uuid,text,uuid) SECURITY INVOKER;
