-- Only active, readable documents contribute names. Materialize the access
-- decision before matching top-level keys or current protected filenames.
CREATE FUNCTION context.search_secret_labels(needle text)
RETURNS TABLE(item_id uuid, file_id uuid, label text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH visible AS MATERIALIZED (
    SELECT i.id FROM context.items i
    JOIN (SELECT s.item_id FROM vault.secrets s
          UNION SELECT f.item_id FROM vault.files f WHERE f.is_secret AND f.archived_at IS NULL
    ) candidates ON candidates.item_id = i.id
    WHERE needle <> '' AND i.archived_at IS NULL
      AND context.has_scope('context:read') AND context.my_is_enabled()
      AND context._item_access_for_user(i.id,context.acting_user_id()) >= 1
  )
  SELECT v.id, NULL::uuid, k
  FROM visible v JOIN vault.secrets s ON s.item_id = v.id
  CROSS JOIN LATERAL jsonb_object_keys(s.data) AS k
  WHERE strpos(context.search_norm(k), needle) > 0
  UNION ALL
  SELECT v.id, f.id, f.filename
  FROM visible v JOIN vault.files f ON f.item_id = v.id
  WHERE f.is_secret AND f.archived_at IS NULL AND strpos(context.search_norm(f.filename), needle) > 0
$$;

-- Invoker rights keep ordinary file and page visibility under the caller's RLS.
-- Do not plan the vault query for a role without USAGE on that schema.
CREATE FUNCTION context.search_targets(q text, include_secrets boolean, extractor_version integer)
RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  literal text := lower(btrim(q));
  needle text := context.search_norm(q);
BEGIN
  IF needle IS NULL OR needle = '' OR NOT context.has_scope('context:read') THEN RETURN; END IF;
  IF literal ~ '^"[^"]+"$' THEN
    literal := btrim(literal, '"');
  ELSIF literal ~ '(^|[[:space:]])(-[^[:space:]]|or([[:space:]]|$))' THEN
    -- Leave compound syntax to the document query parser.
    RETURN;
  END IF;
  IF include_secrets THEN
    RETURN QUERY SELECT h.item_id, CASE WHEN h.file_id IS NULL THEN 'secret_field' ELSE 'secret_file' END,
                        h.file_id, h.label, NULL::integer, NULL::text
                 FROM context.search_secret_labels(needle) h;
  END IF;
  IF has_schema_privilege(current_user,'vault','USAGE') AND context.has_scope('vault:read') THEN
    RETURN QUERY
      SELECT f.item_id, 'file'::text, f.id, f.filename, hit.page_no,
             substr(hit.body, greatest(1, hit.pos - 60), 200)
      FROM vault.files f
      JOIN context.items i ON i.id = f.item_id
      LEFT JOIN LATERAL (
        SELECT p.page_no, p.body, strpos(lower(p.body), literal) AS pos
        FROM vault.file_pages p
        WHERE p.file_id = f.id AND p.checksum = f.checksum AND p.extractor = extractor_version
          AND NOT f.is_secret AND strpos(lower(p.body), literal) > 0
        ORDER BY p.page_no LIMIT 1
      ) hit ON true
      WHERE i.archived_at IS NULL AND f.archived_at IS NULL AND NOT f.is_secret
        AND (strpos(context.search_norm(f.filename), needle) > 0
          OR strpos(context.search_norm(f.description), needle) > 0 OR hit.page_no IS NOT NULL);
  END IF;
END;
$$;

REVOKE ALL ON FUNCTION context.search_secret_labels(text), context.search_targets(text,boolean,integer) FROM PUBLIC;
ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_search;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_search();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.search_secret_labels(text),
      context.search_targets(text,boolean,integer) TO myctx_user;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
