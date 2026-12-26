-- Keep approval lifetimes independent. Exercise sharing in the same transaction
-- as changes, including a late circle join and an earlier direct grant.
BEGIN;
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('revision_owner'), ('revision_late'), ('revision_direct');
DO $$
DECLARE
  owner_id uuid := context.resolve_user_id('revision_owner');
  late_id uuid := context.resolve_user_id('revision_late');
  direct_id uuid := context.resolve_user_id('revision_direct');
  doc uuid;
  first_file uuid;
  head uuid;
  next_file uuid;
  pin jsonb;
  code jsonb;
  before_join integer;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  SET LOCAL myctx.actor='revision-test';
  SET LOCAL myctx.reason='verify revision lifetimes';
  SET LOCAL myctx.scopes='console:full';
  INSERT INTO context.circles(name,auto_co_own) VALUES('revision_group',false);
  INSERT INTO context.documents(space,title) VALUES('revision_owner','Versions') RETURNING id INTO doc;
  INSERT INTO context.document_circles(document_id,circle,access) VALUES(doc,'revision_group','write');
  INSERT INTO context.document_members(document_id,user_id,role) VALUES(doc,direct_id,'read');
  INSERT INTO vault.files(document_id,filename,checksum,mime_type)
    VALUES(doc,'passport',pg_temp.blob('original'),'text/plain') RETURNING id INTO first_file;
  INSERT INTO vault.secrets(document_id,data) VALUES(doc,'{"pin":"v1:0000000000000000:a","code":"v1:0000000000000000:b"}');

  SET LOCAL myctx.scopes='context:read';
  PERFORM set_config('myctx.secret_client', jsonb_build_object('issuer','test','subject','user',
    'client_id','agent','binding','one','connection_until',extract(epoch FROM now())::bigint+600)::text,true);
  pin := vault.request_secret_key(doc,'pin',NULL);
  code := vault.request_secret_key(doc,'code',NULL);
  SET LOCAL myctx.scopes='console:full';
  IF NOT vault.decide_secret_request((pin->>'review_id')::uuid,'always') THEN
    RAISE EXCEPTION 'missing pin approval';
  END IF;
  UPDATE vault.secrets SET data='{"pin":"v1:0000000000000000:c","code":"v1:0000000000000000:b"}' WHERE document_id=doc;
  IF NOT vault.decide_secret_request((code->>'review_id')::uuid,'always') THEN
    RAISE EXCEPTION 'unrelated pending request lost';
  END IF;
  UPDATE vault.secrets SET data='{"pin":"v1:0000000000000000:a","code":"v1:0000000000000000:b"}' WHERE document_id=doc;
  SET LOCAL myctx.scopes='context:read';
  IF vault.request_secret_key(doc,'pin',NULL)->>'status' IS DISTINCT FROM 'pending' OR
     vault.request_secret_key(doc,'code',NULL)->>'value' IS DISTINCT FROM 'v1:0000000000000000:b' THEN
    RAISE EXCEPTION 'restore revived approval or unrelated approval lost';
  END IF;
  SET LOCAL myctx.scopes='console:full';
  IF NOT EXISTS (SELECT FROM context.audit_log WHERE document_id=doc AND action='READ'
     AND document_version=3 AND changed_fields=ARRAY['code']) THEN RAISE EXCEPTION 'wrong audit version'; END IF;
  UPDATE vault.secrets SET data=data-'code' WHERE document_id=doc;
  UPDATE vault.secrets SET data=data || '{"code":"v1:0000000000000000:b"}' WHERE document_id=doc;
  SET LOCAL myctx.scopes='context:read';
  IF vault.request_secret_key(doc,'code',NULL)->>'status' IS DISTINCT FROM 'pending' THEN
    RAISE EXCEPTION 'deleted key inherited old approval';
  END IF;
  SET LOCAL myctx.scopes='console:full';

  UPDATE vault.files SET archived_at=now(), superseded=true WHERE id=first_file;
  INSERT INTO vault.files(document_id,filename,checksum,mime_type,attachment_id)
    VALUES(doc,'renamed',pg_temp.blob('second'),'text/plain',first_file) RETURNING id INTO head;
  UPDATE vault.files SET is_secret=true WHERE id=head;
  IF NOT (SELECT is_secret FROM vault.files WHERE id=first_file) THEN
    RAISE EXCEPTION 'earlier version left unprotected';
  END IF;
  UPDATE context.documents SET title='Current' WHERE id=doc RETURNING version INTO before_join;
  INSERT INTO context.circle_members(circle,user_id,role) VALUES
    ('revision_group',late_id,'write'), ('revision_group',direct_id,'read');
  PERFORM set_config('myctx.user_id',late_id::text,true);
  IF EXISTS(SELECT FROM vault.files WHERE id=first_file)
     OR EXISTS(SELECT FROM context.document_versions WHERE document_id=doc)
     OR EXISTS(SELECT FROM vault.secret_versions WHERE document_id=doc)
     OR NOT EXISTS(SELECT FROM vault.files WHERE id=head AND revision=2) THEN
    RAISE EXCEPTION 'late member got incorrect history';
  END IF;
  UPDATE vault.files SET archived_at=NULL WHERE id=first_file;
  IF FOUND THEN RAISE EXCEPTION 'pre-share file restored'; END IF;
  PERFORM set_config('myctx.user_id',direct_id::text,true);
  IF NOT EXISTS(SELECT FROM vault.files WHERE id=first_file)
     OR NOT EXISTS(SELECT FROM context.document_versions WHERE document_id=doc AND version=before_join)
     OR NOT EXISTS(SELECT FROM vault.secret_versions WHERE document_id=doc) THEN
    RAISE EXCEPTION 'earlier grant ignored';
  END IF;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  UPDATE vault.files SET archived_at=now(),superseded=true WHERE id=head;
  INSERT INTO vault.files(document_id,filename,checksum,mime_type,attachment_id)
    VALUES(doc,'renamed',pg_temp.blob('third'),'text/plain',first_file) RETURNING id INTO next_file;
  IF NOT EXISTS(SELECT FROM vault.files WHERE id=next_file AND is_secret AND revision=3) THEN
    RAISE EXCEPTION 'replacement failed to inherit protection';
  END IF;
  BEGIN
    UPDATE vault.files SET is_secret=false WHERE id=first_file;
    RAISE EXCEPTION 'changed protection on an older revision independently';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  UPDATE vault.files SET is_secret=false WHERE id=next_file;
  IF EXISTS(SELECT FROM vault.files WHERE document_id=doc AND is_secret) THEN
    RAISE EXCEPTION 'owner toggle left inconsistent protection';
  END IF;
  UPDATE vault.files SET is_secret=true WHERE id=next_file;
  PERFORM set_config('myctx.quotas','{"per_user":{"file_bytes":19}}',true);
  IF (SELECT file_bytes FROM context.upload_budget(false,NULL)) IS DISTINCT FROM 0 THEN
    RAISE EXCEPTION 'history was not charged to the uploader';
  END IF;
  BEGIN
    UPDATE vault.files SET archived_at=now(),superseded=true WHERE id=next_file;
    INSERT INTO vault.files(document_id,filename,checksum,mime_type,attachment_id)
      SELECT doc,filename,checksum,mime_type,first_file FROM vault.files WHERE id=first_file;
    RAISE EXCEPTION 'restore bypassed quota';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  IF NOT EXISTS(SELECT FROM vault.files WHERE id=next_file AND archived_at IS NULL AND is_secret) THEN
    RAISE EXCEPTION 'failed restore retired the current file';
  END IF;
  UPDATE context.documents SET title='Later' WHERE id=doc;
  UPDATE vault.secrets SET data='{"pin":"v1:0000000000000000:next"}' WHERE document_id=doc;
  PERFORM set_config('myctx.user_id',late_id::text,true);
  IF NOT EXISTS(SELECT FROM vault.files WHERE id=head)
     OR (SELECT count(*) FROM vault.secret_versions WHERE document_id=doc) <> 1
     OR (SELECT count(*) FROM context.document_versions WHERE document_id=doc) <> 1 THEN
    RAISE EXCEPTION 'missing post-join history';
  END IF;
  RESET ROLE;
END;
$$;
ROLLBACK;
