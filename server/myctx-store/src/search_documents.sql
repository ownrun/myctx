-- Match complete words and longer word prefixes in titles independently
-- of the body ranking window. Normalization leaves only alphanumeric words.
-- Quotes, OR and exclusions stay with the document query parser.
WITH title_query AS MATERIALIZED (
    SELECT string_agg(quote_literal(word) ||
                      CASE WHEN length(word) >= 4 THEN ':*' ELSE '' END, ' & ')::tsquery AS prefixes,
           string_agg(quote_literal(word), ' & ')::tsquery AS exact
    FROM unnest(string_to_array(context.search_norm($1), ' ')) word
    WHERE $13 AND word <> ''
    HAVING count(*) BETWEEN 1 AND 24 AND max(length(word)) <= 40
), eligible AS MATERIALIZED (
    SELECT i.id, i.title FROM context.documents i
    WHERE ($2::text IS NULL OR i.space = $2 OR EXISTS (
        SELECT FROM context.document_circles c WHERE c.document_id = i.id AND c.circle = $2
    ))
    AND ($3::text[] IS NULL OR i.tags @> $3)
    AND ($6::integer IS NULL OR (i.ends_on IS NOT NULL AND CASE WHEN $8::boolean
        THEN floor(extract(epoch FROM (i.ends_on - now())) / 86400)::integer <= $6
             AND NOT ('travel' = ANY(i.tags) AND i.ends_on < now())
        ELSE i.ends_on <= now() + make_interval(days => $6) AND ($7::boolean OR i.ends_on >= now())
    END))
    AND ($9::text IS NULL
        OR ($9 = 'email' AND starts_with(i.external_key, 'email:'))
        OR ($9 = 'note' AND (i.external_key IS NULL OR NOT starts_with(i.external_key, 'email:'))))
    AND ($10::text IS NULL OR starts_with(i.external_key, $10))
    AND ($4 OR i.archived_at IS NULL)
), titles AS (
    SELECT d.id, CASE WHEN context.search_norm(d.title)=context.search_norm($1) THEN 3
                      WHEN t.words @@ q.exact THEN 2 ELSE 1 END AS title_rank
    FROM title_query q CROSS JOIN eligible d
    CROSS JOIN LATERAL (SELECT to_tsvector('simple',context.search_norm(d.title)) AS words) t
    WHERE t.words @@ q.prefixes
), lexical AS (
    SELECT id, snippet, score, match_type, ordinality, title_rank
    FROM context.search($1, $2, $3, $4, $5) WITH ORDINALITY
    FULL JOIN titles USING (id)
), targets AS (
    SELECT t.*, row_number() OVER (
        PARTITION BY doc ORDER BY lower(label) = lower($1) DESC NULLS LAST,
                                  kind, label, file_id
    ) AS position
    FROM context.search_targets($1, $11, $12,
        CASE WHEN $2 IS NULL AND $3 IS NULL AND $6 IS NULL AND $9 IS NULL AND $10 IS NULL
             THEN NULL ELSE ARRAY(SELECT id FROM eligible) END) t
), grouped AS (
    SELECT doc, jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
        'kind', kind, 'file_id', file_id, 'page', page, 'excerpt', excerpt,
        CASE WHEN kind='secret_field' THEN 'key' ELSE 'filename' END, label
    )) ORDER BY position) AS matches,
    bool_or(lower(label) = lower($1)) IS TRUE AS exact_name
    FROM targets GROUP BY doc
), hits AS (
    SELECT i.id, i.space, i.title,
           CASE WHEN l.title_rank IS NOT NULL AND l.snippet IS NULL THEN left(i.body,240)
                ELSE l.snippet END AS snippet, i.tags, i.external_key, i.starts_on, i.ends_on,
           floor(extract(epoch FROM (i.ends_on - now())) / 86400)::integer AS days_left,
           i.version, i.updated_at, i.updated_by, i.created_at, i.archived_at,
           coalesce(l.score,0::float8) AS score,
           CASE WHEN l.title_rank IS NOT NULL THEN 'title+fts'
                ELSE coalesce(l.match_type, g.matches->0->>'kind') END AS match_type,
           g.matches, l.ordinality, (l.title_rank = 3) IS TRUE AS exact_title,
           greatest(l.title_rank, CASE WHEN g.exact_name THEN 3 ELSE 0 END) AS title_rank,
           CASE WHEN g.doc IS NOT NULL THEN row_number() OVER (
               PARTITION BY g.doc IS NOT NULL ORDER BY g.exact_name DESC, i.updated_at DESC, i.id
           ) END AS target_rank
    FROM lexical l FULL JOIN grouped g ON g.doc = l.id
    JOIN eligible d ON d.id=coalesce(l.id,g.doc)
    JOIN context.documents i ON i.id=d.id
)
-- Keep the scalar access level outside the ranking windows so PostgreSQL
-- can defer it until after the caller's ORDER BY and LIMIT.
SELECT i.*, context.my_document_access(i.id) AS my_access_level FROM hits i
