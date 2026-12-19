-- On-demand import matches records by external_key across every visible
-- space, so a forged importer key would pull a private thread into someone
-- else's record. Only the owner of source <src32> may label a record
-- email|thread|paperless:<src32>:... SECURITY DEFINER because user roles
-- have no access to ingest.
CREATE FUNCTION context.trg_items_source_key_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_pg_role text := coalesce(nullif(nullif(current_setting('role',true),'none'),''),session_user);
  v_src text := substring(NEW.external_key from '^(?:email|thread|paperless):([0-9a-f]{32}):');
BEGIN
  -- Depth > 1 is trg_item_circles_after_delete_space_sync appending ':detached:' to an existing key.
  IF v_src IS NULL OR pg_trigger_depth() <> 1 OR v_pg_role IN ('postgres','context') THEN
    RETURN NEW;
  END IF;
  -- An unchanged key passes, so other writers can still edit an imported record.
  IF TG_OP = 'UPDATE' THEN
    IF NEW.external_key IS NOT DISTINCT FROM OLD.external_key THEN
      RETURN NEW;
    END IF;
  END IF;
  IF NOT EXISTS (
    SELECT FROM ingest.sources s
    WHERE s.id = v_src::uuid AND s.owner_user_id = context.acting_user_id()
  ) THEN
    RAISE EXCEPTION 'permission denied: external_key % is reserved for imports by the owner of that source', NEW.external_key
      USING ERRCODE = '42501', DETAIL = 'source_key_reserved';
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION context.trg_items_source_key_guard() FROM PUBLIC;
-- Fires after trg_items_before_write (alphabetical), which trims external_key.
CREATE TRIGGER trg_items_source_key_guard BEFORE INSERT OR UPDATE ON context.items
  FOR EACH ROW EXECUTE FUNCTION context.trg_items_source_key_guard();
