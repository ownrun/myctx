-- What makes a new version is the same for a document and a file, and going back brings back everything.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/chunks.sql
INSERT INTO context.users (username) VALUES ('f_mom');
INSERT INTO context.embedding_users VALUES (context.resolve_user_id('f_mom'), true);
-- What a version holds.
CREATE FUNCTION pg_temp.held(p_version uuid) RETURNS text LANGUAGE sql AS $$
  SELECT (title, body, tags, starts_on, ends_on, mime_type, checksum, external_uri, size_bytes)::text FROM context.record_versions WHERE id = p_version
$$;

DO $$
DECLARE
  this_kind text;
  item uuid;
  first uuid;
  step record;
  before record;
  after record;
  problems text := '';
BEGIN
  PERFORM set_config('myctx.user_id', context.resolve_user_id('f_mom')::text, true), set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_request;
  FOREACH this_kind IN ARRAY ARRAY['document', 'file'] LOOP
    item := context.add_record(this_kind, 'f_mom', 'Trip', 'The way', ARRAY['red'], p_starts => '2027-01-01', p_ends => '2027-02-01',
      p_mime => CASE this_kind WHEN 'file' THEN 'text/plain' END, p_checksum => CASE this_kind WHEN 'file' THEN pg_temp.blob('one') END);
    first := pg_temp.current_version(item);
    FOR step IN SELECT * FROM (VALUES
      (1, 'title', $q$SELECT pg_temp.save($1, 'Travel')$q$, '{title}'::text[], true),
      (2, 'text', $q$SELECT pg_temp.save($1, p_body => 'Longer')$q$, '{body}', true),
      (3, 'tags', $q$SELECT pg_temp.save($1, p_tags => '{blue}')$q$, '{tags}', true),
      (4, 'start', $q$SELECT pg_temp.save($1, p_starts => '2027-01-02')$q$, '{starts_on}', true),
      (5, 'end', $q$SELECT pg_temp.save($1, p_ends => NULL)$q$, '{ends_on}', true),
      (6, 'all of it', $q$SELECT pg_temp.save($1, 'Tour', 'New', '{green}', p_starts => NULL, p_ends => '2027-03-01')$q$,
        '{body,title,tags,starts_on,ends_on}', true),
      (7, 'nothing', $q$SELECT pg_temp.save($1, 'Tour', 'New', '{ GREEN }', p_ends => '2027-03-01')$q$, NULL, false),
      (8, 'search aliases', $q$SELECT pg_temp.save($1, p_aliases => '{journey}')$q$, NULL, false),
      (9, 'prefix', $q$SELECT pg_temp.save($1, p_prefix => 'home')$q$, '{prefix}', false),
      (10, 'the first version', $q$SELECT context.restore_version($1, r.revision, $2) FROM context.records r WHERE r.id = $1$q$,
        '{body,title,tags,starts_on,ends_on}', true),
      (11, 'the first version again', $q$SELECT context.restore_version($1, r.revision, $2) FROM context.records r WHERE r.id = $1$q$, NULL, false),
      (12, 'new contents', $q$SELECT pg_temp.replace_file($1, 'text/plain', pg_temp.blob('two!'))$q$, '{contents}', true),
      (13, 'the same contents', $q$SELECT pg_temp.replace_file($1, 'text/plain', pg_temp.blob('two!'))$q$, NULL, false),
      (14, 'the same contents and a title', $q$SELECT context.replace_file($1, r.revision, 'text/plain', pg_temp.blob('two!'), p_title => 'Two')
        FROM context.records r WHERE r.id = $1$q$, '{title}', true),
      (15, 'another type', $q$SELECT pg_temp.replace_file($1, 'text/csv', pg_temp.blob('two!'))$q$, '{contents}', true),
      (16, 'the first contents', $q$SELECT context.restore_version($1, r.revision, $2) FROM context.records r WHERE r.id = $1$q$,
        '{contents,title}', true)
    ) t (n, what, query, changed, new_version) WHERE this_kind = 'file' OR n < 12 ORDER BY n LOOP
      SELECT r.revision, (SELECT count(*) FROM context.record_versions v WHERE v.record_id = r.id) AS versions,
        (SELECT count(*) FROM context.audit_log a WHERE a.record_id = r.id) AS entries INTO before FROM context.records r WHERE r.id = item;
      EXECUTE step.query USING item, first;
      SELECT r.revision, (SELECT count(*) FROM context.record_versions v WHERE v.record_id = r.id) AS versions,
        (SELECT count(*) FROM context.audit_log a WHERE a.record_id = r.id) AS entries INTO after FROM context.records r WHERE r.id = item;
      IF (after.revision - before.revision, after.versions - before.versions, after.entries - before.entries)
         IS DISTINCT FROM ((step.changed IS NOT NULL)::integer, step.new_version::integer::bigint, (step.changed IS NOT NULL)::integer::bigint)
         OR step.new_version AND step.changed IS DISTINCT FROM (SELECT a.changed_fields FROM context.audit_log a WHERE a.version_id = pg_temp.current_version(item))
         OR (SELECT (r.title, r.tags, r.starts_on, r.ends_on, t.body)::text FROM context.records r JOIN context.record_texts t ON t.record_id = r.id WHERE r.id = item)
           IS DISTINCT FROM (SELECT (v.title, v.tags, v.starts_on, v.ends_on, v.body)::text FROM context.record_versions v WHERE v.id = pg_temp.current_version(item)) THEN
        problems := problems || format(E'\n%s, %s: %s, then %s', this_kind, step.what, before, after);
      END IF;
      IF step.what LIKE 'the first%' AND pg_temp.held(pg_temp.current_version(item)) IS DISTINCT FROM pg_temp.held(first) THEN
        problems := problems || format(E'\n%s, %s: %s', this_kind, step.what, pg_temp.held(pg_temp.current_version(item)));
      END IF;
    END LOOP;
  END LOOP;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL:%', problems; END IF;
END $$;

-- A version from before the upgrade does not know its tags and dates. They stay as they are.
DO $$
DECLARE
  file uuid := (SELECT id FROM context.records WHERE kind = 'file');
  first uuid := (SELECT id FROM context.record_versions WHERE record_id = file AND version = 1);
BEGIN
  RESET ROLE;
  UPDATE context.record_versions SET tags = NULL, starts_on = NULL, ends_on = NULL WHERE id = first;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.save(file, 'Now', p_tags => '{now}', p_ends => '2028-01-01');
  PERFORM context.restore_version(file, r.revision, first) FROM context.records r WHERE r.id = file;
  ASSERT (SELECT (title, tags, starts_on = '2027-01-01', ends_on = '2028-01-01')::text FROM context.records WHERE id = file) = '(Trip,{now},t,t)', 'going back';
  -- New contents and another title keep the search aliases.
  PERFORM pg_temp.save(file, p_aliases => '{journey}');
  PERFORM context.replace_file(file, r.revision, 'text/csv', pg_temp.blob('three'), p_title => 'Trip.csv') FROM context.records r WHERE r.id = file;
  ASSERT (SELECT search_aliases FROM context.record_texts WHERE record_id = file) = '{journey}', 'aliases';
END $$;

-- A save without new contents moves the page texts and vectors along. Nothing is written or indexed again.
DO $$
DECLARE
  file uuid := (SELECT id FROM context.records WHERE kind = 'file');
  work bigint[];
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.page(file, n, 'page ' || n) FROM generate_series(1, 3) n;
  PERFORM pg_temp.chunk(file, 5, n) FROM generate_series(0, 3) n;
  RESET ROLE;
  DELETE FROM context.embedding_work;
  work := ARRAY(SELECT pg_stat_get_xact_tuples_inserted(t::regclass) + CASE t WHEN 'context.embedding_work' THEN pg_stat_get_xact_tuples_updated(t::regclass) ELSE 0 END
    FROM unnest('{context.embedding_work,context.record_pages,context.record_chunks,context.blobs}'::text[]) WITH ORDINALITY u (t, n) ORDER BY n);
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.save(file, p_tags => '{later}');
  PERFORM pg_temp.save(file, p_starts => NULL);
  RESET ROLE;
  ASSERT work = ARRAY(SELECT pg_stat_get_xact_tuples_inserted(t::regclass) + CASE t WHEN 'context.embedding_work' THEN pg_stat_get_xact_tuples_updated(t::regclass) ELSE 0 END
    FROM unnest('{context.embedding_work,context.record_pages,context.record_chunks,context.blobs}'::text[]) WITH ORDINALITY u (t, n) ORDER BY n), 'work for tags';
  ASSERT (SELECT count(*) FROM context.record_pages WHERE version_id = pg_temp.current_version(file)) = 3
    AND (SELECT count(*) FROM context.record_chunks WHERE version_id = pg_temp.current_version(file)) = 4, 'texts and vectors of the current version';
  -- A new title is indexed again. The pages keep their vectors.
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.save(file, 'Again');
  RESET ROLE;
  ASSERT (SELECT array_agg(page_no ORDER BY page_no) FROM context.record_chunks WHERE version_id = pg_temp.current_version(file)) = '{1,2,3}'
    AND (SELECT count(*) FROM context.record_pages WHERE version_id = pg_temp.current_version(file)) = 3
    AND EXISTS (SELECT FROM context.embedding_work WHERE record_id = file), 'a new title';
END $$;
ROLLBACK;
