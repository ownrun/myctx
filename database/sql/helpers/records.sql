-- Short forms of the functions that save records. Only tests need them.

-- Looks like an encrypted text. PostgreSQL cannot tell the difference.
CREATE FUNCTION pg_temp.seal(p_text text) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT AS $$
  SELECT '\x02'::bytea || decode(repeat('00', 32), 'hex') || convert_to(p_text, 'UTF8') || decode(repeat('00', 16), 'hex')
$$;
CREATE FUNCTION pg_temp.unseal(p_sealed bytea) RETURNS text
LANGUAGE sql IMMUTABLE STRICT AS $$
  SELECT convert_from(substring(p_sealed FROM 34 FOR octet_length(p_sealed) - 49), 'UTF8')
$$;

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
    CASE WHEN p_ends = '-infinity' THEN r.ends_on ELSE p_ends END, p_title,
    CASE WHEN NOT r.sensitive THEN p_body END, p_tags, p_prefix, p_aliases,
    CASE WHEN r.sensitive THEN pg_temp.seal(p_body) END)
  FROM context.records r WHERE r.id = p_id
$$;

-- Make records sensitive or ordinary, and convert their texts like the server.
CREATE FUNCTION pg_temp.sensitive(
  p_id uuid, p_revision integer, p_sensitive boolean,
  p_also uuid[] DEFAULT '{}', p_also_revisions integer[] DEFAULT '{}'
) RETURNS integer
LANGUAGE sql AS $$
  SELECT context.set_sensitive(p_id, p_revision, p_sensitive, p_also, p_also_revisions,
    coalesce(array_agg(t.record_id), '{}'),
    coalesce(array_agg(coalesce(pg_temp.unseal(t.sealed), t.body)), '{}'),
    coalesce(array_agg(coalesce(t.sealed, pg_temp.seal(t.body))), '{}'))
  FROM context.texts_to_convert(p_also || p_id, p_also_revisions || p_revision, p_sensitive) t
$$;

CREATE FUNCTION pg_temp.sensitive(p_id uuid, p_sensitive boolean DEFAULT true) RETURNS integer
LANGUAGE sql AS $$
  SELECT pg_temp.sensitive(r.id, r.revision, p_sensitive) FROM context.records r WHERE r.id = p_id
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
  SELECT context.add_record('file', r.space, p_name, CASE WHEN p_sensitive THEN '' ELSE p_description END, p_sensitive => p_sensitive,
    p_sealed => CASE WHEN p_sensitive THEN pg_temp.seal(p_description) END, p_mime => p_mime,
    p_checksum => p_checksum, p_uri => p_uri, p_attach_to => r.id)
  FROM context.records r WHERE r.id = p_document
$$;

-- Remember the mails of a document, and that each of its files came with the first one.
CREATE FUNCTION pg_temp.mails(p_document uuid, VARIADIC p_keys text[]) RETURNS void
LANGUAGE sql AS $$
  SELECT context.remember_import(p_document, p_keys, '{}', '{}', '{}',
    ARRAY(SELECT v.checksum FROM context.record_links l JOIN context.record_versions v ON v.record_id = l.to_id
      WHERE l.from_id = p_document AND l.relation = 'attachment'),
    ARRAY(SELECT p_keys[1] FROM context.record_links l JOIN context.record_versions v ON v.record_id = l.to_id
      WHERE l.from_id = p_document AND l.relation = 'attachment'))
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
