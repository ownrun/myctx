-- What nobody sees in a list: quotas, the texts in the logs, ended approvals and the search index.
SELECT format('quota of %s for %s: %s, expected %s', test.person(u.user_id), u.resource, u.used, x.used) FROM (
  SELECT a.user_id, x.resource, sum(x.used)::bigint AS used FROM context.quota_objects q
  JOIN context.records r ON r.id = q.object_id JOIN context.record_texts t ON t.record_id = r.id
  CROSS JOIN LATERAL (SELECT q.user_id UNION SELECT NULL) a
  CROSS JOIN LATERAL (VALUES ('documents', 1), ('content_bytes', octet_length(r.title) + octet_length(test.text(t.body, t.sealed)))) x (resource, used)
  WHERE q.kind = 'content_bytes' GROUP BY 1, 2
) x FULL JOIN (SELECT user_id, resource::text AS resource, used FROM context.quota_usage WHERE resource IN ('documents', 'content_bytes')) u
  ON u.user_id IS NOT DISTINCT FROM x.user_id AND u.resource = x.resource
WHERE u.used IS DISTINCT FROM x.used
UNION ALL SELECT format('server quota of files: %s, expected %s', u.used, x.used) FROM context.quota_usage u, (
  SELECT coalesce(sum(size_bytes), 0) AS used FROM (SELECT DISTINCT record_id, coalesce(checksum, external_uri), size_bytes FROM context.record_versions WHERE kind = 'file') v) x
WHERE u.user_id IS NULL AND u.resource = 'file_bytes' AND u.used IS DISTINCT FROM x.used
UNION ALL SELECT 'not the present state in the newest version: ' || r.title FROM context.records r
JOIN context.record_texts t ON t.record_id = r.id JOIN context.record_versions v ON v.record_id = r.id AND v.replaced_at IS NULL
WHERE (r.title, t.body, t.sealed::bytea, r.tags, r.starts_on, r.ends_on) IS DISTINCT FROM (v.title, v.body, v.sealed::bytea, v.tags, v.starts_on, v.ends_on)
UNION ALL SELECT 'record without a quota: ' || title FROM context.records r
WHERE NOT EXISTS (SELECT FROM context.quota_objects WHERE object_id = r.id AND kind = 'content_bytes')
UNION ALL SELECT concat('text in the log: ', table_name, ' ', new_data, old_data) FROM context.audit_log
WHERE concat(new_data, old_data) ~ 'zq|\.pdf|title|body|"name"|description|note' AND table_name NOT IN ('context.circles', 'mcp.user_invites')
UNION ALL SELECT 'field in the log: ' || a.changed_fields::text FROM context.audit_log a
WHERE a.changed_fields && ARRAY(SELECT name FROM test.fields) AND table_name <> 'context.document_links'
UNION ALL SELECT format('approval of %s for %s: %s', g.name, test.name(record_id), level) FROM context.record_grants
JOIN test.agents g USING (agent_id) WHERE (g.name, test.name(record_id), level) NOT IN (('dad-home', 'front-sharp.pdf', 'read'), ('mom-selected', 'front-sharp.pdf', 'read'))
UNION ALL SELECT 'the sign-in log has ' || count(*) || ' ended approvals' FROM mcp.auth_audit_log
WHERE action = 'secret.invalidate' AND occurred_at > (SELECT at FROM test.upgrade)
HAVING count(*) <> (SELECT count(*) FROM test.approvals WHERE id NOT IN (SELECT id FROM context.record_grants))
-- An old program that saves with the revision it knows must not overwrite the fields.
UNION ALL SELECT 'the revision did not grow: ' || title FROM context.records r WHERE id IN (SELECT document_id FROM test.fields)
AND revision <= (SELECT max(document_version) FROM test.log WHERE document_id = r.id)
UNION ALL SELECT 'still ordinary: ' || title FROM context.records WHERE id IN (SELECT document_id FROM test.fields) AND NOT sensitive
UNION ALL SELECT 'other spellings of ' || title FROM context.records JOIN context.record_texts ON record_id = id WHERE sensitive AND search_aliases <> '{}'
UNION ALL SELECT 'PostgreSQL saw a secret value in ' || place FROM test.leaks
UNION ALL SELECT 'the upgrade did not look for secret values' WHERE (SELECT count(*) FROM test.traps) <> 3
UNION ALL SELECT 'no title words: ' || title FROM context.records r WHERE NOT EXISTS (SELECT FROM context.record_titles t WHERE t.record_id = r.id)
UNION ALL SELECT 'work for the vectors of ' || title FROM context.records r WHERE sensitive
  AND EXISTS (SELECT FROM context.embedding_work w WHERE w.record_id = r.id)
