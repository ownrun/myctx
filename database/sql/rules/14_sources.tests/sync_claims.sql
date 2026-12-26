-- One server at a time syncs a source, and only the current one can save.
BEGIN;
INSERT INTO context.users (username) VALUES ('sync_owner'), ('sync_other');

DO $$
DECLARE
  owner uuid := context.resolve_user_id('sync_owner');
  other uuid := context.resolve_user_id('sync_other');
  mail uuid; rev timestamptz; first uuid; second uuid;
BEGIN
  INSERT INTO ingest.sources(owner_user_id,aad_owner,name,kind,config,credentials_enc,credentials_nonce)
    VALUES (owner,owner::text,'Mail','imap','{}','x','012345678901') RETURNING id, updated_at INTO mail, rev;

  SET LOCAL ROLE myctx_mcp;
  first := ingest.claim_sync(mail);
  ASSERT first IS NOT NULL, 'free source';
  ASSERT ingest.claim_sync(mail) IS NULL, 'claimed twice';
  ASSERT ingest.claim_sync(gen_random_uuid()) IS NULL, 'unknown source';
  ASSERT NOT has_function_privilege('ingest.renew_sync(uuid,timestamptz)','EXECUTE'), 'login renews';

  -- Only the owner can renew, with the scope and the revision that the sync started with.
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.caller','background',true), set_config('myctx.scopes','sources:read,sources:write',true),
    set_config('myctx.user_id',owner::text,true);
  ASSERT NOT has_function_privilege('ingest.claim_sync(uuid)','EXECUTE')
    AND NOT has_function_privilege('ingest.release_sync(uuid)','EXECUTE')
    AND NOT has_table_privilege('ingest.sync_claims','SELECT, INSERT, UPDATE, DELETE'), 'user takes claims';
  ASSERT ingest.renew_sync(first,rev), 'renew';
  ASSERT NOT ingest.renew_sync(gen_random_uuid(),rev), 'unknown ticket';
  ASSERT NOT ingest.renew_sync(first,rev - interval '1 second'), 'changed source';
  PERFORM set_config('myctx.scopes','sources:read',true);
  ASSERT NOT ingest.renew_sync(first,rev), 'renew without sources:write';
  PERFORM set_config('myctx.scopes','sources:read,sources:write',true), set_config('myctx.user_id',other::text,true);
  ASSERT NOT ingest.renew_sync(first,rev), 'renew for someone else';
  PERFORM set_config('myctx.user_id',owner::text,true);

  -- Renewing makes the claim last longer.
  RESET ROLE;
  UPDATE ingest.sync_claims SET expires_at = clock_timestamp() + interval '1 minute' WHERE source_id = mail;
  SET LOCAL ROLE myctx_user;
  ASSERT ingest.renew_sync(first,rev), 'renew before the end';
  RESET ROLE;
  ASSERT (SELECT expires_at > clock_timestamp() + interval '4 minutes' FROM ingest.sync_claims
    WHERE source_id = mail), 'not extended';

  -- The first server stopped answering. It cannot save, and another one takes over.
  UPDATE ingest.sync_claims SET expires_at = clock_timestamp() WHERE source_id = mail;
  SET LOCAL ROLE myctx_user;
  ASSERT NOT ingest.renew_sync(first,rev), 'expired claim';
  SET LOCAL ROLE myctx_mcp;
  second := ingest.claim_sync(mail);
  ASSERT second <> first, 'takeover';
  PERFORM ingest.release_sync(first);
  ASSERT ingest.claim_sync(mail) IS NULL, 'the old server freed the claim of the new one';
  SET LOCAL ROLE myctx_user;
  ASSERT NOT ingest.renew_sync(first,rev) AND ingest.renew_sync(second,rev), 'only the new server saves';

  SET LOCAL ROLE myctx_mcp;
  PERFORM ingest.release_sync(second);
  second := ingest.claim_sync(mail);
  ASSERT second IS NOT NULL, 'free again';

  -- A paused source cannot be saved. A deleted one takes its claim along.
  RESET ROLE;
  UPDATE ingest.sources SET enabled = false WHERE id = mail RETURNING updated_at INTO rev;
  SET LOCAL ROLE myctx_user;
  ASSERT NOT ingest.renew_sync(second,rev), 'paused source';
  RESET ROLE;
  DELETE FROM ingest.sources WHERE id = mail;
  ASSERT NOT EXISTS (SELECT FROM ingest.sync_claims WHERE source_id = mail), 'claim of a deleted source';
END;
$$;
ROLLBACK;
