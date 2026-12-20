-- A space change alters who can see a record, in either direction, so it
-- needs the sharing scope like every other sharing change. The Console
-- passes: console:full grants every scope.
CREATE FUNCTION context.trg_guard_sharing_space_move() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_pg_role text := coalesce(nullif(nullif(current_setting('role',true),'none'),''),session_user);
BEGIN
  IF pg_trigger_depth() = 1 AND v_pg_role NOT IN ('postgres','context')
     AND NOT context.has_scope('sharing:write') THEN
    RAISE EXCEPTION 'permission denied: changing item space requires sharing:write'
      USING ERRCODE = '42501', DETAIL = 'sharing_scope_required';
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION context.trg_guard_sharing_space_move() FROM PUBLIC;
CREATE TRIGGER trg_items_guard_sharing_space_move BEFORE UPDATE OF space ON context.items
  FOR EACH ROW WHEN (OLD.space IS DISTINCT FROM NEW.space)
  EXECUTE FUNCTION context.trg_guard_sharing_space_move();
