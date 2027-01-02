-- Only one worker at a time syncs a connected account.
BEGIN;
INSERT INTO context.users (username) VALUES ('sync_owner'), ('sync_disabled');

DO $$
DECLARE
  owner uuid := context.resolve_user_id('sync_owner');
  other uuid := context.resolve_user_id('sync_disabled');
  account record; refused uuid; late uuid; early uuid; first record; second record;
BEGIN
  -- What a claim without an account must not find.
  FOR account IN SELECT * FROM (VALUES
      (owner, 'Paused', 'imap', '{}', false, null),
      (owner, 'On request', 'imap', '{"sync_mode":"manual"}', true, null),
      (owner, 'Archive', 'paperless', '{}', true, null),
      (owner, 'Later', 'imap', '{}', true, now() + interval '1 hour'),
      (other, 'Of a disabled person', 'imap', '{}', true, null)
    ) x (owner_id, name, kind, config, enabled, next_at) LOOP
    INSERT INTO ingest.connected_accounts(owner_user_id,name,kind,config,enabled,next_sync_at,login)
      VALUES (account.owner_id,account.name,account.kind,account.config::jsonb,account.enabled,account.next_at,
        decode('02' || repeat('00', 48), 'hex'));
  END LOOP;
  INSERT INTO ingest.connected_accounts(owner_user_id,name,kind,config,login,login_refused)
    VALUES (owner,'Refused','imap','{}',decode('02' || repeat('00', 48), 'hex'),true)
    RETURNING id INTO refused;
  UPDATE context.users SET enabled = false WHERE id = other;
  SET LOCAL ROLE myctx_runtime;
  ASSERT NOT EXISTS (SELECT FROM ingest.claim_sync(60)), 'nothing is due';
  SELECT * INTO first FROM ingest.claim_sync(60, refused);
  ASSERT first.connected_account_id = refused, 'a refused login still allows sync on request';
  PERFORM ingest.release_sync(first.ticket);
  RESET ROLE;

  INSERT INTO ingest.connected_accounts(owner_user_id,name,kind,config,next_sync_at,login)
    VALUES (owner,'Due later','imap','{}',now() - interval '1 minute',decode('02' || repeat('00', 48), 'hex'))
    RETURNING id INTO late;
  INSERT INTO ingest.connected_accounts(owner_user_id,name,kind,config,next_sync_at,login)
    VALUES (owner,'Due first','imap','{}',now() - interval '1 hour',decode('02' || repeat('00', 48), 'hex'))
    RETURNING id INTO early;

  -- Each one gets another account, the longest overdue first.
  SET LOCAL ROLE myctx_runtime;
  SELECT * INTO first FROM ingest.claim_sync(60);
  ASSERT first.connected_account_id = early AND first.owner_user_id = owner AND first.ticket IS NOT NULL, 'first';
  SELECT * INTO second FROM ingest.claim_sync(60);
  ASSERT second.connected_account_id = late, 'second';
  ASSERT NOT EXISTS (SELECT FROM ingest.claim_sync(60)), 'claimed twice';
  ASSERT NOT EXISTS (SELECT FROM ingest.claim_sync(60, early)), 'claimed twice by a request';
  ASSERT NOT EXISTS (SELECT FROM ingest.claim_sync(60, gen_random_uuid())), 'unknown account';
  PERFORM ingest.release_sync(second.ticket);
  SELECT * INTO second FROM ingest.claim_sync(60);
  ASSERT second.connected_account_id = late, 'free again';

  -- One that cannot be loaded gets a later turn, but its owner can ask for a sync at once.
  PERFORM ingest.release_sync(second.ticket, 300);
  ASSERT NOT EXISTS (SELECT FROM ingest.claim_sync(60)), 'its turn is later';
  ASSERT EXISTS (SELECT FROM ingest.claim_sync(60, late)), 'its owner has to wait too';

  -- The first worker stopped. Another one takes over, and the first one cannot free it.
  RESET ROLE;
  ASSERT (SELECT updated_at = first.revision FROM ingest.connected_accounts WHERE id = early), 'revision';
  UPDATE ingest.sync_claims SET expires_at = clock_timestamp() WHERE connected_account_id = early;
  SET LOCAL ROLE myctx_runtime;
  SELECT * INTO second FROM ingest.claim_sync(60);
  ASSERT second.connected_account_id = early AND second.ticket <> first.ticket, 'takeover';
  PERFORM ingest.release_sync(first.ticket);
  ASSERT NOT EXISTS (SELECT FROM ingest.claim_sync(60, early)), 'the old worker freed the claim of the new one';
  RESET ROLE;
  ASSERT (SELECT updated_at > first.revision FROM ingest.connected_accounts WHERE id = early), 'the old worker can still save';

  -- A person can ask for an account that is not due.
  SELECT id INTO late FROM ingest.connected_accounts WHERE name = 'Later' AND owner_user_id = owner;
  SET LOCAL ROLE myctx_runtime;
  ASSERT EXISTS (SELECT FROM ingest.claim_sync(60, late)), 'on request';

  -- People and the login reach the claims only through these functions, and people not even so.
  ASSERT NOT has_table_privilege('ingest.sync_claims','SELECT, INSERT, UPDATE, DELETE'), 'login reads claims';
  RESET ROLE; SET LOCAL ROLE myctx_request;
  ASSERT NOT has_table_privilege('ingest.sync_claims','SELECT, INSERT, UPDATE, DELETE')
    AND NOT has_function_privilege('ingest.claim_sync(integer,uuid)','EXECUTE')
    AND NOT has_function_privilege('ingest.release_sync(uuid,integer)','EXECUTE'), 'user takes claims';
  RESET ROLE;
  DELETE FROM ingest.connected_accounts WHERE id = early;
  ASSERT NOT EXISTS (SELECT FROM ingest.sync_claims WHERE connected_account_id = early), 'claim of a deleted account';
END;
$$;
ROLLBACK;
