-- A field and two same-named files must have independent approval lifetimes.
BEGIN;
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('secret_file_owner');
-- The first file is old and its size is unknown.
INSERT INTO vault.blobs (sha256, data) VALUES (encode(sha256('first'), 'hex'), 'first');
DO $$
DECLARE
  uid uuid := context.resolve_user_id('secret_file_owner');
  doc uuid;
  first_file uuid;
  second_file uuid;
  ident jsonb := jsonb_build_object('issuer','test','subject','user','client_id','agent',
    'binding','first','connection_until',extract(epoch FROM now())::bigint+600);
  pending jsonb;
  field jsonb;
  sibling jsonb;
  grant_id uuid;
  payload bytea;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.actor','file-test',true);
  PERFORM set_config('myctx.reason','exercise protected files',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.documents(space,title) VALUES('secret_file_owner','Travel') RETURNING id INTO doc;
  INSERT INTO vault.files(document_id,filename,mime_type,checksum,is_secret)
    VALUES(doc,'pin','text/plain',pg_temp.blob('first'),true) RETURNING id INTO first_file;
  INSERT INTO vault.files(document_id,filename,mime_type,checksum,is_secret)
    VALUES(doc,'pin','text/plain',pg_temp.blob('second'),true) RETURNING id INTO second_file;
  IF NOT context.document_has_secret(doc) THEN RAISE EXCEPTION 'missing sharing confirmation'; END IF;
  INSERT INTO vault.secrets(document_id,data) VALUES(doc,'{"pin":"v1:0000000000000000:unrelated"}');

  PERFORM set_config('myctx.scopes','vault:read,vault:write',true);
  IF EXISTS(SELECT FROM vault.files WHERE id=first_file) OR EXISTS(SELECT FROM vault.active_files WHERE id=first_file)
    THEN RAISE EXCEPTION 'ordinary file access leaked a secret'; END IF;
  IF EXISTS(SELECT FROM context.audit_log WHERE table_name='vault.files' AND document_id=doc) THEN
    RAISE EXCEPTION 'file audit metadata leaked'; END IF;
  UPDATE vault.files SET is_secret=false WHERE id=first_file;
  IF FOUND THEN RAISE EXCEPTION 'ordinary file write removed protection'; END IF;

  PERFORM set_config('myctx.scopes','context:read',true);
  PERFORM set_config('myctx.secret_client',ident::text,true);
  IF jsonb_array_length(context.secret_file_names(doc)) <> 2 THEN RAISE EXCEPTION 'missing file names'; END IF;
  pending := vault.request_secret_target(doc,NULL,NULL,first_file);
  sibling := vault.request_secret_target(doc,NULL,NULL,second_file);
  field := vault.request_secret_key(doc,'pin',NULL);
  grant_id := (pending->>'review_id')::uuid;
  IF pending->>'status' IS DISTINCT FROM 'pending' OR
    EXISTS(SELECT FROM vault.redeem_secret_file(first_file,grant_id)) THEN RAISE EXCEPTION 'unapproved'; END IF;
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT vault.decide_secret_request(grant_id,'always') OR
     NOT vault.decide_secret_request((field->>'review_id')::uuid,'deny') OR
     NOT vault.decide_secret_request((sibling->>'review_id')::uuid,'deny') THEN
    RAISE EXCEPTION 'mixed approvals'; END IF;
  UPDATE vault.secrets SET data='{"pin":"v1:0000000000000000:updated"}' WHERE document_id=doc;
  PERFORM set_config('myctx.scopes','context:read',true);
  PERFORM set_config('myctx.secret_client',(ident || '{"client_id":"other"}')::text,true);
  IF EXISTS(SELECT FROM vault.redeem_secret_file(first_file,grant_id)) THEN RAISE EXCEPTION 'other client'; END IF;
  PERFORM set_config('myctx.secret_client',(ident || '{"binding":"renewed"}')::text,true);
  IF EXISTS(SELECT FROM vault.redeem_secret_file(second_file,grant_id)) THEN RAISE EXCEPTION 'other file'; END IF;
  SELECT data INTO payload FROM vault.redeem_secret_file(first_file,grant_id);
  IF payload IS DISTINCT FROM 'first'::bytea THEN RAISE EXCEPTION 'remembered download'; END IF;
  -- Moving contents to another store and learning their size keep the approval.
  RESET ROLE;
  UPDATE vault.blobs SET size_bytes=5 WHERE sha256=encode(sha256('first'),'hex');
  UPDATE vault.files SET size_bytes=5 WHERE id=first_file;
  SET LOCAL ROLE myctx_user;
  IF vault.request_secret_target(doc,NULL,NULL,first_file)->>'status' IS NOT DISTINCT FROM 'pending'
    THEN RAISE EXCEPTION 'a move ended the approval'; END IF;
  PERFORM set_config('myctx.scopes','console:full',true);
  UPDATE vault.files SET description='changed' WHERE id=first_file;
  PERFORM set_config('myctx.scopes','context:read',true);
  IF EXISTS(SELECT FROM vault.redeem_secret_file(first_file,grant_id)) OR
    vault.request_secret_target(doc,NULL,NULL,first_file)->>'status' IS DISTINCT FROM 'pending'
    THEN RAISE EXCEPTION 'grant survived a file change'; END IF;
  RESET ROLE;
  IF (SELECT count(*) FROM mcp.auth_audit_log WHERE user_id=uid AND action='secret.read'
      AND details->>'file_id'=first_file::text) <> 1 THEN RAISE EXCEPTION 'file read audit'; END IF;
END;
$$;
ROLLBACK;
