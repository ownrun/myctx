-- Short forms of the functions that save records. Only tests need them.

-- Save a record as it is now. Dates stay unless they are given.
CREATE FUNCTION pg_temp.save(
  p_id uuid,
  p_title text DEFAULT null,
  p_body text DEFAULT null,
  p_tags text[] DEFAULT null,
  p_prefix text DEFAULT null,
  p_aliases text[] DEFAULT null, p_starts timestamptz DEFAULT '-infinity', p_ends timestamptz DEFAULT '-infinity'
) RETURNS integer
LANGUAGE sql AS $$
  SELECT context.save_record(
    r.id, r.revision, CASE WHEN p_starts = '-infinity' THEN r.starts_on ELSE p_starts END,
    CASE WHEN p_ends = '-infinity' THEN r.ends_on ELSE p_ends END, p_title, p_body, p_tags, p_prefix, p_aliases)
  FROM context.records r WHERE r.id = p_id
$$;

CREATE FUNCTION pg_temp.sensitive(p_id uuid, p_sensitive boolean DEFAULT true) RETURNS integer
LANGUAGE sql AS $$
  SELECT context.set_sensitive(r.id, r.revision, p_sensitive) FROM context.records r WHERE r.id = p_id
$$;

-- Add a file to a document, in the same space. Returns the ID of the file.
CREATE FUNCTION pg_temp.file(
  p_document uuid,
  p_name text,
  p_mime text,
  p_checksum text,
  p_sensitive boolean DEFAULT false,
  p_description text DEFAULT '',
  p_uri text DEFAULT null
) RETURNS uuid
LANGUAGE sql AS $$
  SELECT context.add_record('file', r.space, p_name, p_description, p_sensitive => p_sensitive, p_mime => p_mime,
    p_checksum => p_checksum, p_uri => p_uri, p_attach_to => r.id)
  FROM context.records r WHERE r.id = p_document
$$;

CREATE FUNCTION pg_temp.replace_file(p_id uuid, p_mime text, p_checksum text) RETURNS integer
LANGUAGE sql AS $$
  SELECT context.replace_file(r.id, r.revision, p_mime, p_checksum) FROM context.records r WHERE r.id = p_id
$$;

CREATE FUNCTION pg_temp.current_version(p_id uuid) RETURNS uuid
LANGUAGE sql AS $$
  SELECT v.id FROM context.record_versions v WHERE v.record_id = p_id AND v.replaced_at IS NULL
$$;

-- Store the text of a page the way the server does after an upload.
CREATE FUNCTION pg_temp.page(p_file uuid, p_page integer, p_body text, p_extractor integer DEFAULT 1) RETURNS void
LANGUAGE sql AS $$
  INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
  VALUES (pg_temp.current_version(p_file), p_file, p_extractor, p_page, p_body)
$$;
