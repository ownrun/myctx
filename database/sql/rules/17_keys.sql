-- The server reads the encrypted database key when it starts. It cannot open it without the key of the server.

CREATE FUNCTION mcp.sealed_database_key() RETURNS TABLE (sealed bytea, proof bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT k.sealed, k.proof FROM mcp.database_key k
$$;
GRANT EXECUTE ON FUNCTION mcp.sealed_database_key() TO myctx_mcp;

-- mcp.database_key has row security and no policy. Only its owner writes it with `myctx db migrate` and `myctx db key`.
