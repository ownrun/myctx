DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_semantic_search() RENAME TO grant_static_roles;
DROP FUNCTION context.search_ordinary_files(uuid[]);
DROP FUNCTION context.search_document_levels();
