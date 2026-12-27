-- Store a piece of a record the way the worker does. Page 0 is the title and text. Only tests need it.
CREATE FUNCTION pg_temp.chunk(
  p_record uuid,
  p_last integer,
  p_page integer DEFAULT 0,
  p_chunk integer DEFAULT 0,
  p_model text DEFAULT 'compatible/v1/3/test',
  p_embedding real[] DEFAULT ARRAY[1, 0, 0]::real[]
) RETURNS void
LANGUAGE sql AS $$
  INSERT INTO context.record_chunks
    (version_id,record_id,model,extractor,page_no,chunk_no,start_char,end_char,embedding)
  VALUES (pg_temp.current_version(p_record),p_record,p_model,least(p_page,1),p_page,p_chunk,0,p_last,p_embedding)
$$;
