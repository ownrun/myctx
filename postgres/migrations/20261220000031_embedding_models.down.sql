DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_embedding_models() RENAME TO grant_static_roles;
DROP TRIGGER guard_embedding_publication ON context.target_embeddings;
DROP TRIGGER guard_embedding_publication ON context.document_embeddings;
DROP FUNCTION context.guard_embedding_publication(), context.active_embedding_model(),
    mcp.embedding_worker_enabled(text,text,boolean), mcp.embedding_worker_failed(text);
DROP TABLE context.embedding_models;
