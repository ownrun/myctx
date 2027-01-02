-- Only the owner changes the constraint. Check every stored value, including old versions.
CREATE FUNCTION mcp.require_database_key(candidate bytea) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  ALTER DOMAIN context.sealed_value DROP CONSTRAINT IF EXISTS sealed_value_data_key;
  EXECUTE format('ALTER DOMAIN context.sealed_value ADD CONSTRAINT sealed_value_data_key
                  CHECK (substring(value FROM 2 FOR 8) = %L::bytea)', candidate);
END;
$$;

-- At a move or replacement the new key has no proof yet. Existing sensitive records stay enabled.
CREATE FUNCTION mcp.has_sensitive_records() RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (SELECT FROM context.records WHERE sensitive)
      OR EXISTS (SELECT FROM context.record_versions WHERE sealed IS NOT NULL)
      OR EXISTS (SELECT FROM mcp.blob_uploads WHERE sealed_description IS NOT NULL)
$$;

-- Only the ID and the result of the proof leave the database. The server cannot read the old sealed key.
CREATE FUNCTION mcp.database_key_status(candidate bytea)
RETURNS TABLE (key_id bytea, sensitive boolean, copy_proved boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  col record;
  encrypted boolean;
BEGIN
  IF candidate IS NOT NULL AND NOT EXISTS (SELECT FROM mcp.database_key_id) THEN
    -- The first two starts must not both scan the tables and then wait for the other's locks.
    LOCK TABLE mcp.database_key_id IN SHARE ROW EXCLUSIVE MODE;
  END IF;
  IF NOT EXISTS (SELECT FROM mcp.database_key_id) THEN
    IF EXISTS (SELECT FROM mcp.database_key) THEN
      RAISE EXCEPTION 'Move the sealed database key with myctx db migrate first.';
    END IF;
    -- Every encrypted column uses this domain, including new types of action requests.
    FOR col IN
      SELECT c.oid::regclass AS relation, a.attname
      FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
      WHERE c.relkind = 'r' AND c.relnamespace IN ('context'::regnamespace, 'ingest'::regnamespace, 'mcp'::regnamespace)
        AND NOT a.attisdropped AND a.atttypid = 'context.sealed_value'::regtype
    LOOP
      EXECUTE format('SELECT EXISTS (SELECT FROM %s WHERE %I IS NOT NULL)', col.relation, col.attname)
        INTO encrypted;
      IF encrypted THEN
        RAISE EXCEPTION 'Missing database key ID for encrypted data. Restore the ID from backup.';
      END IF;
    END LOOP;
    IF candidate IS NOT NULL THEN
      -- The singleton index chooses one winner even if a worker starts at the same time.
      INSERT INTO mcp.database_key_id (key_id) VALUES (candidate) ON CONFLICT DO NOTHING;
      IF FOUND THEN PERFORM mcp.require_database_key(candidate); END IF;
    END IF;
  END IF;
  RETURN QUERY SELECT k.key_id::bytea, k.sensitive, k.copy_proved FROM mcp.database_key_id k;
END;
$$;
GRANT EXECUTE ON FUNCTION mcp.database_key_status(bytea) TO myctx_runtime;
