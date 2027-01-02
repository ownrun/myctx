-- The server reads the encrypted data key when it starts. It cannot open it without the main key.
-- The table and this function still have the earlier name of the key.

CREATE FUNCTION mcp.sealed_database_key() RETURNS TABLE (sealed bytea, proof bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT k.sealed, k.proof FROM mcp.database_key k
$$;
GRANT EXECUTE ON FUNCTION mcp.sealed_database_key() TO myctx_runtime;

-- mcp.database_key has row security and no policy. Only its owner writes it with `myctx db migrate` and `myctx db key`.
