-- Mailboxes and Paperless servers belong to one person. The row rules decide, not the server's queries.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('src_owner'), ('src_other'), ('src_disabled');

-- What the caller cannot do with the connected accounts of the owner. It changes nothing.
CREATE FUNCTION pg_temp.refused(owner uuid, mail uuid, new_key text) RETURNS text LANGUAGE plpgsql AS $$
DECLARE item record; n integer; missing text[] := '{}';
BEGIN
  FOR item IN SELECT * FROM (VALUES
      ('added', 'INSERT INTO ingest.connected_accounts(owner_user_id,name,kind,config,login) VALUES ($1,''More'',''imap'',''{}'',decode(''02'' || repeat(''00'', 48), ''hex''))'),
      ('dismissed', 'INSERT INTO ingest.email_triage(owner_user_id,connected_account_id,external_key) VALUES ($1,$2,$3)'),
      ('logged', 'INSERT INTO ingest.audit_log(owner_user_id,owner_role,connected_account_id,action,actor) VALUES ($1,''src_owner'',$2,''connected_account.created'',''test'')'),
      ('changed', 'UPDATE ingest.connected_accounts SET enabled = true'),
      ('restored', 'DELETE FROM ingest.email_triage'),
      ('deleted', 'DELETE FROM ingest.connected_accounts')
    ) x (what, call) LOOP
    BEGIN
      EXECUTE item.call USING owner, mail, new_key;
      GET DIAGNOSTICS n = ROW_COUNT;
      RAISE EXCEPTION 'undo' USING ERRCODE = 'P0003';
    EXCEPTION
      WHEN insufficient_privilege THEN missing := missing || item.what;
      WHEN SQLSTATE 'P0003' THEN IF n = 0 THEN missing := missing || item.what; END IF;
    END;
  END LOOP;
  RETURN nullif(array_to_string(missing, ','), '');
END $$;

DO $$
DECLARE
  owner uuid := context.resolve_user_id('src_owner');
  other uuid := context.resolve_user_id('src_other');
  disabled uuid := context.resolve_user_id('src_disabled');
  client jsonb := '{"client_id":"app","issuer":"https://example.test","subject":"user"}';
  mail uuid; foreign_mail uuid; hidden uuid; aid text; n bigint; tbl text; key text; other_key text; doc uuid;
  passwords uuid; allowed text; saved text; kept uuid; scan uuid; talk text; gone uuid; menu uuid; paper text; gone_scan uuid; talk_doc uuid; mails text; imports text[]; trashed text[];
BEGIN
  INSERT INTO ingest.connected_accounts(owner_user_id,name,kind,config,login)
    VALUES (disabled,'Mail','imap','{}',decode('02' || repeat('00', 48), 'hex')) RETURNING id INTO hidden;
  UPDATE context.users SET enabled = false WHERE id = disabled;

  -- The server's login reaches no connected account, log or position directly.
  SET LOCAL ROLE myctx_mcp;
  FOREACH tbl IN ARRAY ARRAY['connected_accounts','sync_places','email_triage','audit_log'] LOOP
    ASSERT NOT has_table_privilege('ingest.' || tbl,'SELECT, INSERT, UPDATE, DELETE'), tbl;
  END LOOP;

  -- Each person adds a connected account of their own, and only of their own.
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.caller','',true), set_config('myctx.scopes','console:full',true),
    set_config('myctx.user_id',other::text,true);
  INSERT INTO ingest.connected_accounts(owner_user_id,name,kind,config,login)
    VALUES (other,'Mail','imap','{}',decode('02' || repeat('00', 48), 'hex')) RETURNING id INTO foreign_mail;
  other_key := 'email:' || replace(foreign_mail::text,'-','') || ':0123456789abcdef01234567';
  INSERT INTO ingest.sync_places(connected_account_id,part,place) VALUES (foreign_mail,'INBOX','{}');
  INSERT INTO ingest.email_triage(owner_user_id,connected_account_id,external_key) VALUES (other,foreign_mail,other_key);

  PERFORM set_config('myctx.user_id',owner::text,true);
  INSERT INTO ingest.connected_accounts(owner_user_id,name,kind,config,login)
    VALUES (owner,'Mail','imap','{}',decode('02' || repeat('00', 48), 'hex')) RETURNING id INTO mail;
  key := 'email:' || replace(mail::text,'-','') || ':0123456789abcdef01234567';
  INSERT INTO ingest.sync_places(connected_account_id,part,place) VALUES (mail,'INBOX','{}');
  INSERT INTO ingest.email_triage(owner_user_id,connected_account_id,external_key) VALUES (owner,mail,key);
  INSERT INTO ingest.audit_log(owner_user_id,owner_role,action,actor) VALUES (owner,'src_owner','connected_account.created','test');

  -- Without a filter in the query, only the person's own rows come back.
  ASSERT (SELECT array_agg(id) FROM ingest.connected_accounts) = ARRAY[mail], 'connected_accounts';
  ASSERT (SELECT array_agg(connected_account_id) FROM ingest.sync_places) = ARRAY[mail], 'positions';
  ASSERT (SELECT array_agg(connected_account_id) FROM ingest.email_triage) = ARRAY[mail], 'dismissed';
  UPDATE ingest.connected_accounts SET name = 'Changed';
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 1, 'changed another connected account';
  -- No WHERE: a condition on a column would also apply the rule for reading.
  BEGIN
    DELETE FROM ingest.email_triage;
    GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 1, 'restored mail of another connected account';
    DELETE FROM ingest.connected_accounts;
    GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 1, 'deleted another connected account';
    RAISE EXCEPTION 'undo' USING ERRCODE = 'P0003';
  EXCEPTION WHEN SQLSTATE 'P0003' THEN NULL; END;
  UPDATE ingest.sync_places SET place = '[9]' WHERE connected_account_id = foreign_mail;
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 0, 'moved another position';

  BEGIN
    INSERT INTO ingest.connected_accounts(owner_user_id,name,kind,config,login)
      VALUES (other,'Planted','imap','{}',decode('02' || repeat('00', 48), 'hex'));
    RAISE EXCEPTION 'added a connected account for someone else' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    UPDATE ingest.connected_accounts SET owner_user_id = other WHERE id = mail;
    RAISE EXCEPTION 'gave a connected account away' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    INSERT INTO ingest.sync_places(connected_account_id,part,place) VALUES (foreign_mail,'Sent','{}');
    RAISE EXCEPTION 'added a position to another connected account' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    INSERT INTO ingest.email_triage(owner_user_id,connected_account_id,external_key)
      VALUES (owner,foreign_mail,left(other_key,-1) || '8');
    RAISE EXCEPTION 'dismissed mail of another connected account' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    INSERT INTO ingest.email_triage(owner_user_id,connected_account_id,external_key)
      VALUES (other,mail,left(key,-1) || '8');
    RAISE EXCEPTION 'dismissed mail in the name of someone else' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    INSERT INTO ingest.audit_log(owner_user_id,owner_role,action,actor) VALUES (other,'src_other','connected_account.created','test');
    RAISE EXCEPTION 'wrote to the log of someone else' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  -- The log can only grow, and only the database owner reads it.
  ASSERT has_table_privilege('ingest.audit_log','INSERT')
    AND NOT has_table_privilege('ingest.audit_log','SELECT, UPDATE, DELETE'), 'log';

  -- A mail stays known in the trash, also after its last day, but only to who has it.
  ASSERT context.mail_is_known(ARRAY[key]), 'the sync brings back what was dismissed';
  DELETE FROM ingest.email_triage;
  ASSERT NOT context.mail_is_known(ARRAY[key]), 'known before the import';
  doc := context.add_record('document','src_owner','Trip',p_key => key);
  ASSERT context.mail_is_known(ARRAY[key]), 'not known after the import';
  PERFORM context.move_to_trash(doc,1,0);
  ASSERT context.mail_is_known(ARRAY[key]), 'the sync brings back what was deleted';
  PERFORM set_config('myctx.user_id',other::text,true);
  ASSERT NOT context.mail_is_known(ARRAY[key]), 'told someone else';
  PERFORM set_config('myctx.user_id',owner::text,true);

  -- One import is sensitive and archived, one is ordinary, and two sensitive ones were deleted, one of them for good. A person
  -- needs no approval.
  saved := left(key,-1) || '9';
  kept := context.add_record('document','src_owner','Contract',p_key => saved);
  PERFORM pg_temp.sensitive(kept);
  UPDATE context.records SET archived_at = now() WHERE id = kept;
  PERFORM context.add_record('document','src_owner','Menu',p_key => left(key,-1) || 'a');
  doc := context.add_record('document','src_owner','Old contract',p_key => left(key,-1) || 'b');
  PERFORM pg_temp.sensitive(doc), context.move_to_trash(doc,2,30);
  gone := doc;
  doc := context.add_record('document','src_owner','Older contract',p_key => left(key,-1) || 'd');
  PERFORM pg_temp.sensitive(doc), context.move_to_trash(doc,2,0);
  ASSERT NOT EXISTS (SELECT FROM context.sensitive_imports(ARRAY[saved], true)), 'asked a person';
  -- The sync leaves out a new mail only if its conversation, or a file on that, is sensitive.
  talk := replace(key,'email:','thread:');
  doc := context.add_record('document','src_owner','Talk',p_key => talk);
  talk_doc := doc;
  ASSERT NOT context.mail_is_known(ARRAY[left(key,-1) || 'c', talk]), 'an ordinary conversation';
  scan := pg_temp.file(doc,'scan.pdf','application/pdf',pg_temp.blob('x'),true);
  ASSERT context.mail_is_known(ARRAY[left(key,-1) || 'c', talk]), 'a conversation with a sensitive file';
  PERFORM context.move_to_trash(scan,(SELECT revision FROM context.records WHERE id = scan),30);
  ASSERT context.mail_is_known(ARRAY[left(key,-1) || 'c', talk]), 'a conversation with a deleted sensitive file';
  PERFORM context.restore_from_trash(scan);
  menu := (SELECT id FROM context.records WHERE title = 'Menu');
  -- An ordinary mail in the trash, a mail without its attachment, and a document from Paperless without its file.
  PERFORM context.move_to_trash(context.add_record('document','src_owner','Bill',p_key => left(key,-1) || 'e'),1,30);
  PERFORM context.move_to_trash(pg_temp.file(context.add_record('document','src_owner','Ticket',p_key => left(key,-1) || 'f'),
    'ticket.pdf','application/pdf',pg_temp.blob('y')),1,30);
  paper := replace(left(key,-24),'email:','paperless:') || '7';
  doc := context.add_record('document','src_owner','Lease',p_key => paper);
  gone_scan := pg_temp.file(doc,'lease.pdf','application/pdf',pg_temp.blob('z'));
  PERFORM pg_temp.mails(doc, paper), context.move_to_trash(gone_scan,1,30);
  imports := ARRAY[saved, key, left(key,-1) || 'b', left(key,-1) || 'd', left(key,-1) || 'e', left(key,-1) || 'f', talk, paper];
  -- Again a conversation, with two mails. A key in its text means nothing.
  mails := replace(left(key,-1) || '0','email:','thread:');
  doc := context.add_record('document','src_owner','Trip talk', format('- **Message-Keys:** `%s`', left(key,-1) || '4'), p_key => mails);
  PERFORM pg_temp.mails(doc, left(key,-1) || '2', left(key,-1) || '3'), context.move_to_trash(doc,1,30);
  -- Imported again, so the new record counts. Of a conversation it may have other mails.
  PERFORM context.move_to_trash(context.add_record('document','src_owner','Fee',p_key => left(key,-1) || '5'),1,30);
  PERFORM context.add_record('document','src_owner','Fee',p_key => left(key,-1) || '5');
  PERFORM pg_temp.mails(context.add_record('document','src_owner','Trip talk',p_key => mails), left(key,-1) || '3');
  imports := imports || ARRAY[mails, left(key,-1) || '3', left(key,-1) || '2', left(key,-1) || '4', left(key,-1) || '5', other_key];
  trashed := ARRAY[key, left(key,-1) || 'b', left(key,-1) || 'd', left(key,-1) || 'e', left(key,-1) || '2', paper];
  ASSERT (SELECT array_agg(k ORDER BY k) FROM context.deleted_imports(imports) k) = (SELECT array_agg(k ORDER BY k) FROM unnest(trashed) k), 'the trash for its person';
  -- The sync brings back no mail of a deleted conversation, but a new reply.
  ASSERT context.mail_is_known(ARRAY[left(key,-1) || '2', mails]), 'a mail of a deleted conversation';
  ASSERT context.mail_is_known(ARRAY[left(key,-1) || '3']), 'a mail of a saved conversation';
  ASSERT NOT context.mail_is_known(ARRAY[left(key,-1) || '4', mails]), 'a new reply to a deleted conversation';
  ASSERT NOT context.mail_is_known(ARRAY[left(key,-1) || '6']), 'a mail that nobody knows';
  ASSERT NOT context.mail_is_known(ARRAY[other_key]), 'a mail that somebody else dismissed';
  INSERT INTO ingest.email_triage(owner_user_id,connected_account_id,external_key) VALUES (owner,mail,key);

  -- An assistant that may edit takes the key from an import, also from one with a sensitive file. The original stays
  -- protected.
  PERFORM set_config('myctx.scopes','context:read,context:write,vault:read,vault:write',true);
  SELECT id INTO aid FROM context.observe_agent(client,extract(epoch FROM now())::bigint+600);
  PERFORM set_config('myctx.agent_id',aid,true);
  UPDATE context.records SET external_key = NULL WHERE id IN (menu, talk_doc);
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 2, 'an import keeps its key';
  PERFORM set_config('myctx.agent_id','',true);

  -- An assistant needs the setting Allow. Old scopes do not replace it.
  PERFORM set_config('myctx.agent_id',aid,true);
  FOREACH allowed IN ARRAY ARRAY['context:read,context:write,vault:read,vault:write,sharing:write','sources:read,sources:write'] LOOP
    PERFORM set_config('myctx.scopes',allowed,true);
    ASSERT NOT EXISTS (SELECT FROM ingest.connected_accounts), 'read without Allow';
    ASSERT NOT EXISTS (SELECT FROM ingest.sync_places), 'positions without Allow';
    ASSERT NOT EXISTS (SELECT FROM ingest.email_triage), 'read dismissed mail without Allow';
    ASSERT NOT EXISTS (SELECT FROM context.deleted_imports(imports)), 'told of the trash without Allow';
    ASSERT NOT EXISTS (SELECT FROM context.sensitive_imports(ARRAY[saved], false)), 'told of sensitive imports without Allow';
    ASSERT pg_temp.refused(owner,mail,left(key,-1) || '8') = 'added,dismissed,logged,changed,restored,deleted', 'changes without Allow';
  END LOOP;
  RESET ROLE;
  INSERT INTO context.agent_accounts VALUES (owner,aid,mail,'allow');
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes','vault:read,vault:write,sources:read,sources:write',true);
  ASSERT NOT EXISTS (SELECT FROM ingest.connected_accounts), 'read with a sign-in for files';
  PERFORM set_config('myctx.scopes','context:read',true);
  ASSERT (SELECT count(*) FROM ingest.connected_accounts) = 1, 'with Allow';
  -- The server hides from it what the person deleted.
  ASSERT (SELECT array_agg(k ORDER BY k) FROM context.deleted_imports(imports) k) = (SELECT array_agg(k ORDER BY k) FROM unnest(trashed) k), 'which imports are in the trash';
  -- It still has to ask before it reads a mail that is saved as a sensitive record.
  ASSERT (SELECT array_agg((record_id, deleted) ORDER BY record_id) FROM context.sensitive_imports(
      ARRAY[saved, key, left(key,-1) || 'a', left(key,-1) || 'b', left(key,-1) || 'd', talk], false))
    = ARRAY[(kept, false), (gone, true)], 'which imports are sensitive';
  ASSERT (SELECT array_agg(record_id) FROM context.sensitive_imports(ARRAY[talk], true)) = ARRAY[scan], 'which files are sensitive';
  ASSERT NOT EXISTS (SELECT FROM context.sensitive_imports(ARRAY[talk], true, talk_doc)), 'the files of the record that gets replies';
  ASSERT (SELECT array_agg(record_id) FROM context.sensitive_imports(ARRAY[saved, talk], true, talk_doc)) = ARRAY[kept], 'another record';
  -- The assistant of somebody else, with Allow for all of theirs.
  PERFORM set_config('myctx.user_id',other::text,true);
  RESET ROLE;
  INSERT INTO context.agents (user_id,agent_id,default_name) VALUES (other,repeat('b',64),'Other');
  UPDATE ingest.connected_accounts SET assistant_access = 'allow' WHERE owner_user_id = other;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.agent_id',repeat('b',64),true);
  ASSERT (SELECT array_agg(id) FROM ingest.connected_accounts) = ARRAY[foreign_mail], 'the assistant of someone else';
  ASSERT NOT EXISTS (SELECT FROM context.sensitive_imports(ARRAY[saved], true)), 'told the assistant of someone else';
  ASSERT NOT EXISTS (SELECT FROM context.deleted_imports(imports)), 'told the assistant of someone else of the trash';
  PERFORM set_config('myctx.user_id',owner::text,true), set_config('myctx.agent_id',aid,true);
  ASSERT NOT EXISTS (SELECT FROM ingest.sync_places), 'positions with a sign-in for reading';
  ASSERT pg_temp.refused(owner,mail,left(key,-1) || '8') = 'added,dismissed,logged,changed,restored,deleted', 'changes with a sign-in for reading';
  PERFORM set_config('myctx.scopes','context:read,context:write',true);
  ASSERT pg_temp.refused(owner,mail,left(key,-1) || '8') = 'added,changed,deleted', 'only the console changes connected accounts';
  ASSERT NOT EXISTS (SELECT FROM ingest.sync_places), 'an assistant sees the position of a sync';
  ASSERT NOT context.mail_is_known(ARRAY[key]), 'an assistant asked about the trash';

  -- Allow for the mailbox opens no other account, but the person has all of them.
  RESET ROLE;
  INSERT INTO ingest.connected_accounts(owner_user_id,name,kind,config,login)
    VALUES (owner,'Passwords','bitwarden','{}',decode('02' || repeat('00', 48), 'hex')) RETURNING id INTO passwords;
  INSERT INTO ingest.sync_places(connected_account_id,part,place) VALUES (passwords,'all','{}');
  SET LOCAL ROLE myctx_user;
  ASSERT NOT EXISTS (SELECT FROM ingest.connected_accounts WHERE id = passwords), 'read a password manager';
  ASSERT NOT EXISTS (SELECT FROM ingest.sync_places WHERE connected_account_id = passwords), 'the position of a password manager';
  -- The sync, which an assistant can start, saves its state and its position, but adds and deletes no connected account.
  PERFORM set_config('myctx.agent_id','',true), set_config('myctx.caller','background',true);
  UPDATE ingest.connected_accounts SET last_sync_at = now() WHERE id = mail;
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 1, 'the state of a sync';
  ASSERT EXISTS (SELECT FROM ingest.sync_places WHERE connected_account_id = mail), 'the position of a sync';
  ASSERT pg_temp.refused(owner,mail,left(key,-1) || '8') = 'added,deleted', 'what a sync cannot do';
  PERFORM set_config('myctx.caller','',true), set_config('myctx.scopes','console:full',true);
  DELETE FROM ingest.connected_accounts WHERE id = passwords;
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 1, 'the person has no password manager';
  PERFORM set_config('myctx.agent_id',aid,true), set_config('myctx.scopes','context:read,context:write',true);

  -- An assistant whose ID got lost is refused.
  PERFORM set_config('myctx.agent_id','',true);
  BEGIN
    PERFORM FROM ingest.connected_accounts;
    RAISE EXCEPTION 'read without an ID' USING ERRCODE = 'P0002';
  EXCEPTION WHEN raise_exception THEN
    ASSERT SQLERRM = 'Unidentified caller', SQLERRM;
  END;

  -- The scheduler finds the connected accounts of enabled people. Users cannot ask for that list.
  ASSERT NOT has_function_privilege('ingest.connected_accounts_to_sync()','EXECUTE'), 'user lists all connected accounts';
  RESET ROLE;
  UPDATE ingest.connected_accounts SET config = '{"sync_mode":"manual"}' WHERE id = foreign_mail;
  SET LOCAL ROLE myctx_mcp;
  ASSERT (SELECT due FROM ingest.connected_accounts_to_sync() WHERE connected_account_id = mail AND owner_user_id = owner), 'due';
  ASSERT (SELECT NOT due FROM ingest.connected_accounts_to_sync() WHERE connected_account_id = foreign_mail), 'manual';
  ASSERT NOT EXISTS (SELECT FROM ingest.connected_accounts_to_sync() WHERE connected_account_id = hidden), 'disabled person';
  RESET ROLE;
  UPDATE ingest.connected_accounts SET next_sync_at = now() + interval '1 hour' WHERE id = mail;
  ASSERT (SELECT NOT due FROM ingest.connected_accounts_to_sync() WHERE connected_account_id = mail), 'not due yet';
  UPDATE ingest.connected_accounts SET enabled = false WHERE id = mail;
  ASSERT NOT EXISTS (SELECT FROM ingest.connected_accounts_to_sync() WHERE connected_account_id = mail), 'paused';
END;
$$;
ROLLBACK;
