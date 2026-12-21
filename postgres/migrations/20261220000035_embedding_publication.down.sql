DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_embedding_publication() RENAME TO grant_static_roles;
DROP FUNCTION context.lock_embedding_claim(uuid,uuid,text);
