-- The server reads the encrypted data key when it starts. It cannot open it without the key of the server.
-- The table and this function still have the earlier name of the key. A server that does not find the function starts
-- as if there were no key.

CREATE FUNCTION mcp.sealed_database_key() RETURNS TABLE (sealed bytea, proof bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT k.sealed, k.proof FROM mcp.database_key k
$$;
GRANT EXECUTE ON FUNCTION mcp.sealed_database_key() TO myctx_mcp;

-- mcp.database_key has row security and no policy. Only its owner writes it with `myctx db migrate` and `myctx db key`.
