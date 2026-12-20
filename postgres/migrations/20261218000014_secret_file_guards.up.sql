-- Keep the original token-bound flow for sign-ins without an expiry claim.
-- The pending deadline and gateway capability TTL still apply. Both the
-- approval and the retry must have the same (possibly absent) expiry.
DO $$
DECLARE
  req text := pg_get_functiondef('vault.request_secret_target(uuid,text,uuid,uuid)'::regprocedure);
  redeem text := pg_get_functiondef('vault.redeem_secret_file(uuid,uuid)'::regprocedure);
BEGIN
  IF strpos(req,'OR token_until IS NULL OR p_item IS NULL') = 0 OR
     strpos(redeem,'r.connection_until=') = 0 THEN RAISE EXCEPTION 'Unknown approval gate'; END IF;
  EXECUTE replace(req,'OR token_until IS NULL OR p_item IS NULL','OR p_item IS NULL');
  EXECUTE replace(replace(redeem,
    'OR NOT coalesce(to_timestamp((client->>''connection_until'')::bigint) > clock_timestamp(),false)',
    'OR to_timestamp((client->>''connection_until'')::bigint) <= clock_timestamp()'),
    'r.connection_until=', 'r.connection_until IS NOT DISTINCT FROM ');
END;
$$;

-- Writers can attach a new file as secret, but only a document owner can
-- reclassify an existing attachment. Keep the check in PostgreSQL as well.
CREATE FUNCTION vault.guard_file_protection() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT coalesce(context.has_scope('console:full') AND context.my_item_access(OLD.item_id) >= 3,false)
     OR NOT EXISTS (SELECT FROM context.items WHERE id=OLD.item_id AND archived_at IS NULL FOR SHARE) THEN
    RAISE EXCEPTION 'Only the document owner can change file protection' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION vault.guard_file_protection() FROM PUBLIC;
CREATE TRIGGER guard_file_protection BEFORE UPDATE OF is_secret ON vault.files
  FOR EACH ROW WHEN (OLD.is_secret IS DISTINCT FROM NEW.is_secret)
  EXECUTE FUNCTION vault.guard_file_protection();
