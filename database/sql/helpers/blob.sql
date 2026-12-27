-- Store contents the way an upload does and return their checksum for context.add_record.
CREATE FUNCTION pg_temp.blob(contents bytea) RETURNS text
LANGUAGE sql SECURITY DEFINER AS $$
  INSERT INTO context.blobs AS b (sha256, size_bytes, data)
  VALUES (encode(sha256(contents), 'hex'), octet_length(contents), contents)
  ON CONFLICT (sha256) DO UPDATE SET size_bytes = b.size_bytes
  RETURNING sha256
$$;
