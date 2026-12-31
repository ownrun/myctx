-- The list of a password manager is for the person and for an assistant with "Use passwords".
-- The request to the phone is only for the person, in the console.
BEGIN;
INSERT INTO context.users (username) VALUES ('vault_owner'), ('vault_other');
DO $$
DECLARE
  owner uuid := context.resolve_user_id('vault_owner');
  other uuid := context.resolve_user_id('vault_other');
  sealed bytea := decode('02' || repeat('00', 48), 'hex');
  vault uuid; mail uuid; tbl text; n bigint;
BEGIN
  INSERT INTO context.agents (user_id,agent_id,default_name,use_connected_accounts) VALUES (owner,repeat('a',64),'Helper',true);
  INSERT INTO ingest.connected_accounts (owner_user_id,name,kind,config,login) VALUES (owner,'Vault','bitwarden','{}',sealed)
    RETURNING id INTO vault;

  -- After a crash the requests are gone, and no write-ahead log has them.
  ASSERT (SELECT relpersistence = 'u' FROM pg_class WHERE oid = 'ingest.password_sign_ins'::regclass), 'logged';

  SET LOCAL ROLE myctx_mcp;
  FOREACH tbl IN ARRAY ARRAY['password_lists','password_sign_ins'] LOOP
    ASSERT NOT has_table_privilege('ingest.' || tbl,'SELECT, INSERT, UPDATE, DELETE'), tbl;
  END LOOP;

  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',owner::text,true), set_config('myctx.scopes','console:full',true);
  INSERT INTO ingest.password_lists (connected_account_id,list) VALUES (vault,sealed);
  INSERT INTO ingest.password_sign_ins (connected_account_id,sign_in,ends_at) VALUES (vault,sealed,now() + interval '15 minutes');

  -- Neither an assistant with "Use connected accounts", nor the background work of the server, nor somebody else.
  FOR n IN 1..3 LOOP
    PERFORM set_config('myctx.user_id',(CASE n WHEN 3 THEN other ELSE owner END)::text,true),
      set_config('myctx.agent_id',CASE n WHEN 1 THEN repeat('a',64) ELSE '' END,true),
      set_config('myctx.caller',CASE n WHEN 2 THEN 'background' ELSE '' END,true),
      set_config('myctx.scopes',CASE n WHEN 3 THEN 'console:full' ELSE 'context:read,context:write' END,true);
    ASSERT NOT EXISTS (SELECT FROM ingest.connected_accounts WHERE id = vault), format('connected account for %s', n);
    ASSERT NOT EXISTS (SELECT FROM ingest.password_lists), format('list for %s', n);
    ASSERT NOT EXISTS (SELECT FROM ingest.password_sign_ins), format('request for %s', n);
    BEGIN
      INSERT INTO ingest.password_sign_ins (connected_account_id,sign_in,ends_at) VALUES (vault,sealed,now());
      RAISE EXCEPTION 'asked as %', n USING ERRCODE = 'P0002';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  END LOOP;

  -- With "Use passwords" and without "Use connected accounts" it reads the list and nothing else, and it changes nothing.
  RESET ROLE;
  UPDATE context.agents SET use_connected_accounts = false, use_passwords = true WHERE user_id = owner;
  INSERT INTO context.agents (user_id,agent_id,default_name,use_passwords) VALUES (other,repeat('b',64),'Other',true);
  INSERT INTO ingest.connected_accounts (owner_user_id,name,kind,config,login) VALUES (owner,'Mail','imap','{}',sealed) RETURNING id INTO mail;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',owner::text,true), set_config('myctx.agent_id',repeat('a',64),true),
    set_config('myctx.scopes','context:read,context:write',true);
  ASSERT (SELECT array_agg(id) FROM ingest.connected_accounts) = ARRAY[vault], 'the connected accounts with "Use passwords"';
  ASSERT (SELECT array_agg(connected_account_id) FROM ingest.password_lists) = ARRAY[vault], 'the list with "Use passwords"';
  ASSERT NOT EXISTS (SELECT FROM ingest.password_sign_ins), 'the request with "Use passwords"';
  UPDATE ingest.password_lists SET read_at = now();
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 0, 'an assistant changed the list';
  DELETE FROM ingest.password_lists;
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 0, 'an assistant deleted the list';
  UPDATE ingest.connected_accounts SET enabled = false;
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 0, 'an assistant paused a connected account';
  DELETE FROM ingest.connected_accounts;
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 0, 'an assistant deleted a connected account';
  FOREACH tbl IN ARRAY ARRAY[
      format('INSERT INTO ingest.password_sign_ins (connected_account_id,sign_in,ends_at) VALUES (%L,%L,now())', vault, sealed),
      format('INSERT INTO ingest.password_lists (connected_account_id,list) VALUES (%L,%L)', mail, sealed)] LOOP
    BEGIN
      EXECUTE tbl;
      RAISE EXCEPTION 'an assistant did: %', tbl USING ERRCODE = 'P0002';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  END LOOP;
  PERFORM set_config('myctx.scopes','vault:read,vault:write',true);
  ASSERT NOT EXISTS (SELECT FROM ingest.password_lists), 'the list with a sign-in for files';
  PERFORM set_config('myctx.user_id',other::text,true), set_config('myctx.agent_id',repeat('b',64),true),
    set_config('myctx.scopes','context:read,context:write',true);
  ASSERT NOT EXISTS (SELECT FROM ingest.connected_accounts), 'a connected account for the assistant of somebody else';
  ASSERT NOT EXISTS (SELECT FROM ingest.password_lists), 'the list for the assistant of somebody else';
  PERFORM set_config('myctx.user_id',owner::text,true), set_config('myctx.agent_id','',true), set_config('myctx.scopes','console:full',true);
  DELETE FROM ingest.connected_accounts WHERE id = mail;

  -- A new name changes nothing, a pause ends the request, and another login makes the list worthless.
  UPDATE ingest.connected_accounts SET name = 'Passwords', enabled = true, config = '{}', login = sealed WHERE id = vault;
  ASSERT EXISTS (SELECT FROM ingest.password_lists), 'the list went with a new name';
  ASSERT EXISTS (SELECT FROM ingest.password_sign_ins), 'the request went with a new name';
  UPDATE ingest.connected_accounts SET enabled = false WHERE id = vault;
  ASSERT NOT EXISTS (SELECT FROM ingest.password_sign_ins), 'the request of a paused connected account';
  PERFORM set_config('myctx.agent_id',repeat('a',64),true), set_config('myctx.scopes','context:read,context:write',true);
  ASSERT EXISTS (SELECT FROM ingest.connected_accounts), 'an assistant does not see a paused connected account';
  ASSERT NOT EXISTS (SELECT FROM ingest.password_lists), 'an assistant reads the list of a paused connected account';
  PERFORM set_config('myctx.agent_id','',true), set_config('myctx.scopes','console:full',true);
  ASSERT EXISTS (SELECT FROM ingest.password_lists), 'the list went with a pause';
  UPDATE ingest.connected_accounts SET enabled = true WHERE id = vault;
  INSERT INTO ingest.password_sign_ins (connected_account_id,sign_in,ends_at) VALUES (vault,sealed,now() + interval '15 minutes');
  UPDATE ingest.connected_accounts SET config = '{"base_url":"https://vault.example.com"}' WHERE id = vault;
  ASSERT NOT EXISTS (SELECT FROM ingest.password_sign_ins), 'the request of an old server';
  ASSERT NOT EXISTS (SELECT FROM ingest.password_lists), 'the list of an old server';
  INSERT INTO ingest.password_lists (connected_account_id,list) VALUES (vault,sealed);
  INSERT INTO ingest.password_sign_ins (connected_account_id,sign_in,ends_at) VALUES (vault,sealed,now() + interval '15 minutes');
  UPDATE ingest.connected_accounts SET login = sealed || '\x00' WHERE id = vault;
  ASSERT NOT EXISTS (SELECT FROM ingest.password_sign_ins), 'the request of an old login';
  ASSERT NOT EXISTS (SELECT FROM ingest.password_lists), 'the list of an old login';

  -- The clean-up removes what nobody answered in time.
  INSERT INTO ingest.password_sign_ins (connected_account_id,sign_in,ends_at) VALUES (vault,sealed,now() + interval '1 minute');
  SET LOCAL ROLE myctx_mcp;
  PERFORM mcp.prune_links();
  SET LOCAL ROLE myctx_user;
  ASSERT EXISTS (SELECT FROM ingest.password_sign_ins), 'removed too early';
  UPDATE ingest.password_sign_ins SET ends_at = now() - interval '1 second';
  SET LOCAL ROLE myctx_mcp;
  PERFORM mcp.prune_links();
  SET LOCAL ROLE myctx_user;
  ASSERT NOT EXISTS (SELECT FROM ingest.password_sign_ins), 'an old request stays';

  INSERT INTO ingest.password_lists (connected_account_id,list) VALUES (vault,sealed);
  DELETE FROM ingest.connected_accounts WHERE id = vault;
  RESET ROLE;
  ASSERT NOT EXISTS (SELECT FROM ingest.password_lists), 'the list of a deleted connected account';
END;
$$;
ROLLBACK;
