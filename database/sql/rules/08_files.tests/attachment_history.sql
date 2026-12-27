-- Everybody sees the versions of a file since they got access to it, also when that happens in the same
-- transaction as a change.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('revision_owner'), ('revision_late'), ('revision_direct');
DO $$
DECLARE
  owner_id uuid := context.resolve_user_id('revision_owner');
  late_id uuid := context.resolve_user_id('revision_late');
  direct_id uuid := context.resolve_user_id('revision_direct');
  doc uuid;
  file uuid;
  item record;
  form text;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  SET LOCAL myctx.scopes='console:full';
  INSERT INTO context.circles(name,auto_co_own) VALUES('revision_group',false);
  doc := context.add_record('document', 'revision_owner', 'Versions');
  file := pg_temp.file(doc, 'passport', 'text/plain', pg_temp.blob('original'));
  -- The file is shared on its own. Its document stays private.
  INSERT INTO context.record_circles(record_id,circle,access) VALUES(file,'revision_group','write');
  INSERT INTO context.record_members(record_id,user_id,role) VALUES(file,direct_id,'read');
  PERFORM pg_temp.replace_file(file, 'text/plain', pg_temp.blob('second'));
  INSERT INTO context.circle_members(circle,user_id,role) VALUES
    ('revision_group',late_id,'write'), ('revision_group',direct_id,'read');
  PERFORM pg_temp.replace_file(file, 'text/plain', pg_temp.blob('third'));

  FOR item IN SELECT * FROM (VALUES (owner_id, ARRAY[1,2,3], 1), (direct_id, ARRAY[1,2,3], 0), (late_id, ARRAY[2,3], 0))
      c (person, versions, documents) LOOP
    PERFORM set_config('myctx.user_id',item.person::text,true);
    FOREACH form IN ARRAY ARRAY['', 'on'] LOOP
      PERFORM set_config('myctx.keyword_search', form, true);
      IF (SELECT array_agg(version ORDER BY version) FROM context.record_versions WHERE record_id = file) IS DISTINCT FROM item.versions
         OR (SELECT count(*) FROM context.blobs) <> cardinality(item.versions)
         OR (SELECT count(*) FROM context.records WHERE id = doc) <> item.documents THEN
        RAISE EXCEPTION 'FAIL: % sees the wrong history', context.acting_user();
      END IF;
    END LOOP;
    PERFORM set_config('myctx.keyword_search', '', true);
  END LOOP;

  -- Going back needs a version that the person can see, and room in their storage.
  PERFORM set_config('myctx.user_id',late_id::text,true);
  BEGIN
    PERFORM context.restore_version(file, 3, x) FROM unnest(ARRAY[NULL::uuid]) x;
    RAISE EXCEPTION 'FAIL: went back to nothing';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  PERFORM set_config('myctx.quotas','{"per_user":{"file_bytes":19}}',true);
  IF (SELECT file_bytes FROM context.upload_budget(false,NULL)) IS DISTINCT FROM 0 THEN
    RAISE EXCEPTION 'FAIL: earlier versions were not charged';
  END IF;
  BEGIN
    PERFORM context.restore_version(file, 3, (SELECT id FROM context.record_versions WHERE record_id = file AND version = 1));
    RAISE EXCEPTION 'FAIL: going back bypassed the quota';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  PERFORM set_config('myctx.quotas','',true);
  PERFORM context.restore_version(file, 3, (SELECT id FROM context.record_versions WHERE record_id = file AND version = 1));
  IF (SELECT (version, checksum = encode(sha256('original'),'hex'), change_reason IS NULL)::text FROM context.record_versions
      WHERE record_id = file AND replaced_at IS NULL) IS DISTINCT FROM '(4,t,t)' THEN
    RAISE EXCEPTION 'FAIL: wrong version after going back';
  END IF;
END;
$$;
ROLLBACK;
