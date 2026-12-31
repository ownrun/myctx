-- The function returns the hits and says what the caller may read. Text comes later, under the caller's own policies.
SELECT i.id,i.kind,i.space,i.prefix,i.title,w.terms,i.tags,
       context.record_key(i.id,i.space,i.external_key) AS external_key,i.starts_on,i.ends_on,
       floor(extract(epoch FROM (i.ends_on-now()))/86400)::integer AS days_left,
       i.revision,i.sensitive,i.updated_at,context.person_name(i.updated_by) AS updated_by,i.archived_at,
       w.score,w.match_type,w.exact_title,w.page,w.extractor,
       w.access_level AS my_access_level,w.can_read,w.access_us
FROM context.search_records(
    q=>$1,p_space=>$2,p_prefix=>$3,p_kind=>$4,p_tags=>$5,p_archived=>$6,p_limit=>$7,p_sort=>$8,
    p_days=>$9,p_origin=>$10,p_connected_account_prefix=>$11,p_extractor=>$12,p_file_type=>$13,p_document=>$14,p_attached=>$15,
    p_sensitive=>$16
) WITH ORDINALITY w
CROSS JOIN LATERAL (SELECT * FROM context.records WHERE id=w.record_id LIMIT 1) i
ORDER BY w.ordinality
