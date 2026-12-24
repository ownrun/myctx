DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_model_cutoff() RENAME TO grant_static_roles;
DROP FUNCTION context.embedding_cutoff(text);
ALTER TABLE context.embedding_models DROP COLUMN max_distance;
