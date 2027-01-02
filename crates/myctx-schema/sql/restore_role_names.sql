-- Run as a separate administrator in the maintenance database. See decision 0026 section 6.
BEGIN;
ALTER ROLE myctx_request RENAME TO myctx_user;
ALTER ROLE myctx_runtime RENAME TO myctx_mcp;
ALTER ROLE myctx_owner RENAME TO context;
COMMIT;
