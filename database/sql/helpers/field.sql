-- All versions of all fields that the caller can see, as one list. Only tests need it.
CREATE TEMP VIEW fields WITH (security_invoker = true) AS
SELECT
  v.id,
  v.entry_id,
  e.document_id,
  v.revision,
  e.name,
  v.value,
  v.created_by,
  v.replaced_at IS NOT null AS replaced,
  coalesce(v.replaced_at, e.archived_at) AS archived_at
FROM vault.field_versions v JOIN vault.entries e ON e.id = v.entry_id;
GRANT SELECT ON fields TO myctx_user;

-- Save a secret field the way the Console does: a new value replaces the current one.
CREATE FUNCTION pg_temp.field(doc uuid, field text, new_value text) RETURNS uuid
LANGUAGE sql AS $$
  SELECT vault.save_field(doc, field, 'v1:0000000000000000:' || new_value,
    (SELECT id FROM pg_temp.fields f WHERE f.document_id = doc AND f.name = field AND f.archived_at IS NULL))
$$;
