CREATE OR REPLACE FUNCTION context.search(p_query text DEFAULT NULL::text, p_space text DEFAULT NULL::text, p_tags text[] DEFAULT NULL::text[], p_include_archived boolean DEFAULT false, p_limit integer DEFAULT 10)
 RETURNS TABLE(id uuid, space text, title text, snippet text, tags text[], external_key text, starts_on timestamp with time zone, ends_on timestamp with time zone, version integer, updated_at timestamp with time zone, updated_by text, score double precision, match_type text)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT i.id, i.space, i.title,
         CASE WHEN c.terms IS NULL THEN left(regexp_replace(i.body, '\s+', ' ', 'g'), 240)
              ELSE context.search_headline(i.body, c.terms, (SELECT languages FROM context.search_settings))
         END, i.tags, i.external_key, i.starts_on, i.ends_on, i.version, i.updated_at,
         i.updated_by, c.score, c.match_type
  FROM context.search_candidates(p_query,p_space,p_tags,p_include_archived,p_limit) WITH ORDINALITY c
  JOIN context.documents i ON i.id=c.id
  ORDER BY c.ordinality
$$;

DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_preview_passages() RENAME TO grant_static_roles;
DROP TRIGGER index_preview_passages ON context.documents;
DROP TRIGGER update_preview_passages ON context.documents;
DROP FUNCTION context.refresh_preview_passages();
DROP FUNCTION context.make_preview_passages(uuid,text,regconfig[]);
DROP FUNCTION context.document_headline(text,tsquery,regconfig[],context.preview_passages);
DROP FUNCTION context.preview_window(text,tsquery,regconfig[],context.preview_passages);
DROP TABLE context.preview_passages;
