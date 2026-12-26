-- Bring PostgreSQL text CHECK constraints into step with domain/myctx-types.
-- Clean any legacy rows before adding each constraint without changing document
-- versions, history or update times.
CREATE FUNCTION context.valid_tags(p_tags text[]) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    SET search_path = pg_catalog
    AS $$
  SELECT p_tags IS NOT NULL
    AND coalesce(array_ndims(p_tags), 1) = 1
    AND cardinality(p_tags) <= 50
    AND NOT EXISTS (
      SELECT 1
      FROM unnest(p_tags) AS t
      WHERE t IS NULL
        OR t = ''
        OR t <> btrim(t)
        OR t <> lower(t)
        OR char_length(t) > 64
        OR t ~ '[[:cntrl:]]'
    );
$$;
REVOKE ALL ON FUNCTION context.valid_tags(text[]) FROM PUBLIC;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_domain_text_constraints;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_domain_text_constraints();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.valid_tags(text[]) TO myctx_user;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();

ALTER TABLE context.documents DISABLE TRIGGER USER;

WITH cleaned AS (
  SELECT
    id,
    space,
    external_key,
    archived_at,
    updated_at,
    left(space, 63) AS new_space,
    CASE
      WHEN external_key IS NULL THEN NULL
      WHEN external_key = btrim(external_key)
       AND char_length(external_key) <= 200
       AND external_key !~ '[[:cntrl:]]'
       AND external_key ~ '^(email|thread|paperless):[0-9a-f]{32}:'
      THEN external_key
      ELSE btrim(left(btrim(regexp_replace(external_key, '[[:cntrl:]]+', '', 'g')), 200))
    END AS base_key
  FROM context.documents
), ranked AS (
  SELECT
    id,
    space,
    external_key,
    new_space,
    CASE
      WHEN base_key IS NULL OR archived_at IS NOT NULL THEN base_key
      WHEN row_number() OVER (
        PARTITION BY new_space, base_key, (archived_at IS NULL)
        ORDER BY (space = new_space AND external_key = base_key) DESC, updated_at DESC, id ASC
      ) = 1 THEN base_key
      ELSE left(base_key, 160) || ':dedup:' || replace(id::text, '-', '')
    END AS new_key
  FROM cleaned
)
UPDATE context.documents d
SET space = r.new_space,
    external_key = r.new_key
FROM ranked r
WHERE d.id = r.id
  AND (d.space IS DISTINCT FROM r.new_space OR d.external_key IS DISTINCT FROM r.new_key);

UPDATE context.documents
SET title = COALESCE(
  NULLIF(btrim(left(btrim(regexp_replace(title, '[[:cntrl:]]+', ' ', 'g')), 300)), ''),
  'Untitled'
)
WHERE NOT (
  title <> ''
  AND title = btrim(title)
  AND char_length(title) <= 300
  AND title !~ '[[:cntrl:]]'
);

UPDATE context.documents
SET tags = COALESCE(ARRAY(
  SELECT cleaned
  FROM (
    SELECT DISTINCT btrim(left(btrim(lower(regexp_replace(t, '[[:cntrl:]]+', ' ', 'g'))), 64)) AS cleaned
    FROM unnest(tags) AS t
    WHERE t IS NOT NULL
  ) s
  WHERE cleaned <> ''
  ORDER BY cleaned
  LIMIT 50
), '{}'::text[])
WHERE NOT context.valid_tags(tags);

ALTER TABLE context.documents ENABLE TRIGGER USER;

ALTER TABLE context.documents
  DROP CONSTRAINT documents_space_check,
  ADD CONSTRAINT documents_space_check CHECK (
    space ~ '^[a-z][a-z0-9_-]*$'
    AND char_length(space) <= 63
  ),
  DROP CONSTRAINT documents_title_check,
  ADD CONSTRAINT documents_title_check CHECK (
    title <> ''
    AND title = btrim(title)
    AND char_length(title) <= 300
    AND title !~ '[[:cntrl:]]'
  ),
  DROP CONSTRAINT documents_external_key_check,
  ADD CONSTRAINT documents_external_key_check CHECK (
    external_key = btrim(external_key)
    AND char_length(external_key) <= 200
    AND external_key !~ '[[:cntrl:]]'
    AND external_key ~ '^(email|thread|paperless):[0-9a-f]{32}:'
  ),
  ADD CONSTRAINT documents_tags_check CHECK (context.valid_tags(tags));

-- Clean legacy user keys before enforcing length and control-character checks.
DELETE FROM context.document_keys
WHERE NOT (
    key <> ''
    AND key = btrim(key)
    AND char_length(key) <= 200
    AND key !~ '[[:cntrl:]]'
    AND key !~ '^(email|thread|paperless):[0-9a-f]{32}:'
  )
  AND (
    btrim(left(btrim(regexp_replace(key, '[[:cntrl:]]+', ' ', 'g')), 200)) = ''
    OR btrim(left(btrim(regexp_replace(key, '[[:cntrl:]]+', ' ', 'g')), 200))
       ~ '^(email|thread|paperless):[0-9a-f]{32}:'
  );

WITH cleaned AS (
  SELECT
    document_id,
    user_id,
    space,
    key,
    current,
    CASE
      WHEN key <> ''
       AND key = btrim(key)
       AND char_length(key) <= 200
       AND key !~ '[[:cntrl:]]'
       AND key !~ '^(email|thread|paperless):[0-9a-f]{32}:'
      THEN key
      ELSE btrim(left(btrim(regexp_replace(key, '[[:cntrl:]]+', ' ', 'g')), 200))
    END AS new_key
  FROM context.document_keys
), losers AS (
  SELECT document_id, user_id
  FROM (
    SELECT
      document_id,
      user_id,
      row_number() OVER (
        PARTITION BY user_id, space, new_key
        ORDER BY (key = new_key) DESC, document_id DESC
      ) AS rn
    FROM cleaned
    WHERE current
  ) r
  WHERE rn > 1
)
UPDATE context.document_keys k
SET current = false
FROM losers l
WHERE k.document_id = l.document_id AND k.user_id = l.user_id;

UPDATE context.document_keys
SET key = btrim(left(btrim(regexp_replace(key, '[[:cntrl:]]+', ' ', 'g')), 200))
WHERE NOT (
  key <> ''
  AND key = btrim(key)
  AND char_length(key) <= 200
  AND key !~ '[[:cntrl:]]'
  AND key !~ '^(email|thread|paperless):[0-9a-f]{32}:'
);

ALTER TABLE context.document_keys
  DROP CONSTRAINT document_keys_key_check,
  ADD CONSTRAINT document_keys_key_check CHECK (
    key <> ''
    AND key = btrim(key)
    AND char_length(key) <= 200
    AND key !~ '[[:cntrl:]]'
    AND key !~ '^(email|thread|paperless):[0-9a-f]{32}:'
  );

ALTER TABLE vault.files DISABLE TRIGGER USER;
UPDATE vault.files
SET filename = COALESCE(
  NULLIF(btrim(left(btrim(regexp_replace(filename, '[[:cntrl:]]+', ' ', 'g')), 200)), ''),
  'attachment'
)
WHERE NOT (
  filename <> ''
  AND filename = btrim(filename)
  AND char_length(filename) <= 200
  AND filename !~ '[[:cntrl:]]'
);
ALTER TABLE vault.files ENABLE TRIGGER USER;

ALTER TABLE vault.files
  DROP CONSTRAINT files_filename_check,
  ADD CONSTRAINT files_filename_check CHECK (
    filename <> ''
    AND filename = btrim(filename)
    AND char_length(filename) <= 200
    AND filename !~ '[[:cntrl:]]'
  );

UPDATE mcp.blob_uploads
SET filename = COALESCE(
  NULLIF(btrim(left(btrim(regexp_replace(filename, '[[:cntrl:]]+', ' ', 'g')), 200)), ''),
  'attachment'
)
WHERE NOT (
  filename <> ''
  AND filename = btrim(filename)
  AND char_length(filename) <= 200
  AND filename !~ '[[:cntrl:]]'
);

ALTER TABLE mcp.blob_uploads
  DROP CONSTRAINT blob_uploads_filename_check,
  ADD CONSTRAINT blob_uploads_filename_check CHECK (
    filename <> ''
    AND filename = btrim(filename)
    AND char_length(filename) <= 200
    AND filename !~ '[[:cntrl:]]'
  );

WITH cleaned AS (
  SELECT
    source_id,
    folder,
    updated_at,
    (
      folder <> ''
      AND folder = btrim(folder)
      AND char_length(folder) <= 200
      AND folder !~ '[[:cntrl:]]'
    ) AS is_valid,
    btrim(left(btrim(regexp_replace(folder, '[[:cntrl:]]+', ' ', 'g')), 200)) AS new_folder
  FROM ingest.imap_cursors
), ranked AS (
  SELECT
    source_id,
    folder,
    new_folder,
    row_number() OVER (
      PARTITION BY source_id, new_folder
      ORDER BY is_valid DESC, updated_at DESC, folder ASC
    ) AS rn
  FROM cleaned
)
DELETE FROM ingest.imap_cursors c
USING ranked r
WHERE c.source_id = r.source_id
  AND c.folder = r.folder
  AND (r.new_folder = '' OR r.rn > 1);

UPDATE ingest.imap_cursors
SET folder = btrim(left(btrim(regexp_replace(folder, '[[:cntrl:]]+', ' ', 'g')), 200))
WHERE NOT (
  folder <> ''
  AND folder = btrim(folder)
  AND char_length(folder) <= 200
  AND folder !~ '[[:cntrl:]]'
);

ALTER TABLE ingest.imap_cursors
  DROP CONSTRAINT imap_cursors_folder_check,
  ADD CONSTRAINT imap_cursors_folder_check CHECK (
    folder <> ''
    AND folder = btrim(folder)
    AND char_length(folder) <= 200
    AND folder !~ '[[:cntrl:]]'
  );
