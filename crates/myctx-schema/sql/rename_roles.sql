-- Run as a separate administrator in the maintenance database. See decision 0026 section 6.
BEGIN;
ALTER ROLE context RENAME TO myctx_owner;
ALTER ROLE myctx_mcp RENAME TO myctx_runtime;
ALTER ROLE myctx_user RENAME TO myctx_request;
COMMIT;
