DO $$
BEGIN
  IF EXISTS (SELECT FROM mcp.database_key_id WHERE copy_proved OR NOT legacy)
    OR (EXISTS (SELECT FROM mcp.database_key_id) AND NOT EXISTS (SELECT FROM mcp.database_key)) THEN
    RAISE feature_not_supported USING MESSAGE = 'Cannot discard a proof or a database key without its old sealed copy';
  END IF;
END;
$$;

DROP TABLE mcp.database_key_id;
DROP DOMAIN context.key_id;
