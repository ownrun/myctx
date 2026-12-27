-- A field and two same-named files must have independent approval lifetimes.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('secret_file_owner');
-- The first file is old and its size is unknown.
INSERT INTO context.blobs (sha256, data) VALUES (encode(sha256('first'), 'hex'), 'first');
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
  doc := context.add_record('document', 'secret_file_owner', 'Travel');
  first_file := pg_temp.file(doc, 'pin', 'text/plain', pg_temp.blob('first'), true);
  second_file := pg_temp.file(doc, 'pin', 'text/plain', pg_temp.blob('second'), true);
  IF NOT context.record_has_secret(doc) THEN RAISE EXCEPTION 'missing sharing confirmation'; END IF;
  PERFORM pg_temp.field(doc,'pin','unrelated');

  PERFORM set_config('myctx.scopes','vault:read,vault:write',true);
  IF EXISTS(SELECT FROM pg_temp.files WHERE id=first_file)
    THEN RAISE EXCEPTION 'ordinary file access leaked a secret'; END IF;
  IF EXISTS(SELECT FROM context.audit_log WHERE table_name='context.entries' AND record_id=doc) THEN
    RAISE EXCEPTION 'file audit metadata leaked'; END IF;
  PERFORM pg_temp.sensitive(first_file, false);
  IF FOUND THEN RAISE EXCEPTION 'ordinary file write removed protection'; END IF;

  PERFORM set_config('myctx.scopes','context:read',true);
  PERFORM set_config('myctx.secret_client',ident::text,true);
  IF jsonb_array_length(context.secret_file_names(doc)) <> 2 THEN RAISE EXCEPTION 'missing file names'; END IF;
  pending := context.request_secret_target(doc,NULL,NULL,first_file);
  sibling := context.request_secret_target(doc,NULL,NULL,second_file);
  field := context.request_secret_key(doc,'pin',NULL);
  grant_id := (pending->>'review_id')::uuid;
  IF pending->>'status' IS DISTINCT FROM 'pending' OR
    EXISTS(SELECT FROM context.redeem_secret_file(first_file,grant_id)) THEN RAISE EXCEPTION 'unapproved'; END IF;
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT context.decide_secret_request(grant_id,'always') OR
     NOT context.decide_secret_request((field->>'review_id')::uuid,'deny') OR
     NOT context.decide_secret_request((sibling->>'review_id')::uuid,'deny') THEN
    RAISE EXCEPTION 'mixed approvals'; END IF;
  PERFORM pg_temp.field(doc,'pin','updated');
  PERFORM set_config('myctx.scopes','context:read',true);
  PERFORM set_config('myctx.secret_client',(ident || '{"client_id":"other"}')::text,true);
  IF EXISTS(SELECT FROM context.redeem_secret_file(first_file,grant_id)) THEN RAISE EXCEPTION 'other client'; END IF;
  PERFORM set_config('myctx.secret_client',(ident || '{"binding":"renewed"}')::text,true);
  IF EXISTS(SELECT FROM context.redeem_secret_file(second_file,grant_id)) THEN RAISE EXCEPTION 'other file'; END IF;
  SELECT data INTO payload FROM context.redeem_secret_file(first_file,grant_id);
  IF payload IS DISTINCT FROM 'first'::bytea THEN RAISE EXCEPTION 'remembered download'; END IF;
  -- Moving contents to another store and learning their size keep the approval.
  RESET ROLE;
  UPDATE context.blobs SET size_bytes=5 WHERE sha256=encode(sha256('first'),'hex');
  UPDATE context.record_versions SET size_bytes=5 WHERE id=first_file;
  SET LOCAL ROLE myctx_user;
  IF context.request_secret_target(doc,NULL,NULL,first_file)->>'status' IS NOT DISTINCT FROM 'pending'
    THEN RAISE EXCEPTION 'a move ended the approval'; END IF;
  PERFORM set_config('myctx.scopes','console:full',true);
  PERFORM pg_temp.replace_file(first_file, 'text/plain', pg_temp.blob('changed'));
  PERFORM set_config('myctx.scopes','context:read',true);
  IF EXISTS(SELECT FROM context.redeem_secret_file(first_file,grant_id)) OR
    context.request_secret_target(doc,NULL,NULL,first_file)->>'status' IS DISTINCT FROM 'denied'
    THEN RAISE EXCEPTION 'grant survived a new version'; END IF;
  RESET ROLE;
  IF (SELECT count(*) FROM mcp.auth_audit_log WHERE user_id=uid AND action='secret.read'
      AND details->>'file_id'=first_file::text) <> 1 THEN RAISE EXCEPTION 'file read audit'; END IF;
END;
$$;
ROLLBACK;
