DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_search() RENAME TO grant_static_roles;
DROP FUNCTION context.search_targets(text,boolean,integer);
DROP FUNCTION context.search_secret_labels(text);
SELECT context.grant_static_roles();
