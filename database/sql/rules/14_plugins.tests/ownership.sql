-- Mailboxes and Paperless servers belong to one person. The row rules decide, not the server's queries.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('src_owner'), ('src_other'), ('src_disabled');

DO $$
DECLARE
  owner uuid := context.resolve_user_id('src_owner');
  other uuid := context.resolve_user_id('src_other');
  disabled uuid := context.resolve_user_id('src_disabled');
  client jsonb := '{"client_id":"app","issuer":"https://example.test","subject":"user"}';
  mail uuid; foreign_mail uuid; hidden uuid; aid text; n bigint; tbl text; key text; other_key text; doc uuid;
  saved text; kept uuid; scan uuid; talk text; gone uuid; menu uuid; paper text; mails text; imports text[]; trashed text[]; got text;
BEGIN
  INSERT INTO ingest.plugins(owner_user_id,name,kind,config,login)
    VALUES (disabled,'Mail','imap','{}',decode('02' || repeat('00', 48), 'hex')) RETURNING id INTO hidden;
  UPDATE context.users SET enabled = false WHERE id = disabled;

  -- The server's login reaches no plugin, log or position directly.
  SET LOCAL ROLE myctx_mcp;
  FOREACH tbl IN ARRAY ARRAY['plugins','sync_places','email_triage','audit_log'] LOOP
    ASSERT NOT has_table_privilege('ingest.' || tbl,'SELECT, INSERT, UPDATE, DELETE'), tbl;
  END LOOP;

  -- Each person adds a plugin of their own, and only of their own.
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.caller','',true), set_config('myctx.scopes','console:full',true),
    set_config('myctx.user_id',other::text,true);
  INSERT INTO ingest.plugins(owner_user_id,name,kind,config,login)
    VALUES (other,'Mail','imap','{}',decode('02' || repeat('00', 48), 'hex')) RETURNING id INTO foreign_mail;
  other_key := 'email:' || replace(foreign_mail::text,'-','') || ':0123456789abcdef01234567';
  INSERT INTO ingest.sync_places(plugin_id,part,place) VALUES (foreign_mail,'INBOX','{}');
  INSERT INTO ingest.email_triage(owner_user_id,plugin_id,external_key) VALUES (other,foreign_mail,other_key);

  PERFORM set_config('myctx.user_id',owner::text,true);
  INSERT INTO ingest.plugins(owner_user_id,name,kind,config,login)
    VALUES (owner,'Mail','imap','{}',decode('02' || repeat('00', 48), 'hex')) RETURNING id INTO mail;
  key := 'email:' || replace(mail::text,'-','') || ':0123456789abcdef01234567';
  INSERT INTO ingest.sync_places(plugin_id,part,place) VALUES (mail,'INBOX','{}');
  INSERT INTO ingest.email_triage(owner_user_id,plugin_id,external_key) VALUES (owner,mail,key);
  INSERT INTO ingest.audit_log(owner_user_id,owner_role,action,actor) VALUES (owner,'src_owner','plugin.created','test');

  -- Without a filter in the query, only the person's own rows come back.
  ASSERT (SELECT array_agg(id) FROM ingest.plugins) = ARRAY[mail], 'plugins';
  ASSERT (SELECT array_agg(plugin_id) FROM ingest.sync_places) = ARRAY[mail], 'positions';
  ASSERT (SELECT array_agg(plugin_id) FROM ingest.email_triage) = ARRAY[mail], 'dismissed';
  UPDATE ingest.plugins SET name = 'Changed';
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 1, 'changed another plugin';
  -- No WHERE: a condition on a column would also apply the rule for reading.
  BEGIN
    DELETE FROM ingest.email_triage;
    GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 1, 'restored mail of another plugin';
    DELETE FROM ingest.plugins;
    GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 1, 'deleted another plugin';
    RAISE EXCEPTION 'undo' USING ERRCODE = 'P0003';
  EXCEPTION WHEN SQLSTATE 'P0003' THEN NULL; END;
  UPDATE ingest.sync_places SET place = '[9]' WHERE plugin_id = foreign_mail;
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 0, 'moved another position';

  BEGIN
    INSERT INTO ingest.plugins(owner_user_id,name,kind,config,login)
      VALUES (other,'Planted','imap','{}',decode('02' || repeat('00', 48), 'hex'));
    RAISE EXCEPTION 'added a plugin for someone else' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    UPDATE ingest.plugins SET owner_user_id = other WHERE id = mail;
    RAISE EXCEPTION 'gave a plugin away' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    INSERT INTO ingest.sync_places(plugin_id,part,place) VALUES (foreign_mail,'Sent','{}');
    RAISE EXCEPTION 'added a position to another plugin' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    INSERT INTO ingest.email_triage(owner_user_id,plugin_id,external_key)
      VALUES (owner,foreign_mail,left(other_key,-1) || '8');
    RAISE EXCEPTION 'dismissed mail of another plugin' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    INSERT INTO ingest.email_triage(owner_user_id,plugin_id,external_key)
      VALUES (other,mail,left(key,-1) || '8');
    RAISE EXCEPTION 'dismissed mail in the name of someone else' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    INSERT INTO ingest.audit_log(owner_user_id,owner_role,action,actor) VALUES (other,'src_other','plugin.created','test');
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
  ASSERT NOT context.mail_is_known(ARRAY[left(key,-1) || 'c', talk]), 'an ordinary conversation';
  scan := pg_temp.file(doc,'scan.pdf','application/pdf',pg_temp.blob('x'),true);
  ASSERT context.mail_is_known(ARRAY[left(key,-1) || 'c', talk]), 'a conversation with a sensitive file';
  PERFORM context.move_to_trash(scan,(SELECT revision FROM context.records WHERE id = scan),30);
  ASSERT (SELECT array_agg(id) FROM context.sensitive_conversations(mail)) = ARRAY[doc], 'a conversation with a deleted sensitive file';
  PERFORM context.restore_from_trash(scan);
  -- A deleted conversation counts until its last day is over, but only for the owner of the mailbox.
  INSERT INTO context.record_members(record_id,user_id,role) VALUES (doc,other,'read');
  PERFORM context.move_to_trash(doc,(SELECT revision FROM context.records WHERE id = doc),30);
  ASSERT (SELECT array_agg(id) FROM context.sensitive_conversations(mail)) = ARRAY[doc], 'a deleted conversation';
  PERFORM set_config('myctx.user_id',other::text,true);
  ASSERT NOT EXISTS (SELECT FROM context.sensitive_conversations(mail)), 'told a reader about a deleted conversation';
  PERFORM set_config('myctx.user_id',owner::text,true);
  RESET ROLE;
  UPDATE context.records SET purge_at = clock_timestamp() WHERE id = doc;
  SET LOCAL ROLE myctx_user;
  ASSERT NOT EXISTS (SELECT FROM context.sensitive_conversations(mail)), 'a conversation that is gone';
  RESET ROLE;
  UPDATE context.records SET purge_at = now() + interval '1 day' WHERE id = doc;
  SET LOCAL ROLE myctx_user;
  PERFORM context.restore_from_trash(doc);
  ASSERT NOT EXISTS (SELECT FROM context.sensitive_conversations(foreign_mail)), 'another mailbox';
  PERFORM set_config('myctx.user_id',other::text,true);
  ASSERT EXISTS (SELECT FROM context.records WHERE id = doc), 'a reader finds the conversation';
  ASSERT NOT EXISTS (SELECT FROM context.sensitive_conversations(mail)), 'conversations of someone else';
  PERFORM set_config('myctx.user_id',owner::text,true);
  menu := (SELECT id FROM context.records WHERE title = 'Menu');
  -- An ordinary mail in the trash, a mail without its attachment, and a document from Paperless without its file.
  PERFORM context.move_to_trash(context.add_record('document','src_owner','Bill',p_key => left(key,-1) || 'e'),1,30);
  PERFORM context.move_to_trash(pg_temp.file(context.add_record('document','src_owner','Ticket',p_key => left(key,-1) || 'f'),
    'ticket.pdf','application/pdf',pg_temp.blob('y')),1,30);
  paper := replace(left(key,-24),'email:','paperless:') || '7';
  PERFORM context.move_to_trash(pg_temp.file(context.add_record('document','src_owner','Lease',p_key => paper),
    'lease.pdf','application/pdf',pg_temp.blob('z')),1,30);
  imports := ARRAY[saved, key, left(key,-1) || 'b', left(key,-1) || 'd', left(key,-1) || 'e', left(key,-1) || 'f', talk, paper];
  -- Again a conversation, with two mails. Its key alone does not say which mails it has.
  mails := replace(left(key,-1) || '0','email:','thread:');
  PERFORM context.move_to_trash(context.add_record('document','src_owner','Trip talk',
    format(E'- **Message-Keys:** `%s`, `%s`, `%s`\n\n%s', left(key,-1) || '2', left(key,-1) || '3', other_key, left(key,-1) || '4'),
    p_key => mails),1,30);
  -- Imported again, so the new record counts. Of a conversation it may have other mails.
  PERFORM context.move_to_trash(context.add_record('document','src_owner','Fee',p_key => left(key,-1) || '5'),1,30);
  PERFORM context.add_record('document','src_owner','Fee',p_key => left(key,-1) || '5');
  PERFORM context.add_record('document','src_owner','Trip talk', format('- **Message-Keys:** `%s`', left(key,-1) || '3'), p_key => mails);
  imports := imports || ARRAY[mails, left(key,-1) || '3', left(key,-1) || '2', left(key,-1) || '4', left(key,-1) || '5', other_key];
  trashed := ARRAY[key, left(key,-1) || 'b', left(key,-1) || 'd', left(key,-1) || 'e', left(key,-1) || '2', paper];
  ASSERT (SELECT array_agg(k ORDER BY k) FROM context.deleted_imports(imports) k) = (SELECT array_agg(k ORDER BY k) FROM unnest(trashed) k), 'the trash for its person';
  -- The sync brings back no mail of a deleted conversation, but a new reply.
  ASSERT context.mail_is_known(ARRAY[left(key,-1) || '2', mails]), 'a mail of a deleted conversation';
  ASSERT NOT context.mail_is_known(ARRAY[left(key,-1) || '4', mails]), 'a new reply to a deleted conversation';
  ASSERT NOT context.mail_is_known(ARRAY[left(key,-1) || '6']), 'a mail that nobody knows';
  ASSERT NOT context.mail_is_known(ARRAY[other_key]), 'a mail that somebody else dismissed';
  INSERT INTO ingest.email_triage(owner_user_id,plugin_id,external_key) VALUES (owner,mail,key);

  -- An assistant that may edit takes the key from an ordinary import, but not from one with a sensitive file.
  PERFORM set_config('myctx.scopes','context:read,context:write,vault:read,vault:write',true);
  SELECT id INTO aid FROM context.observe_agent(client,extract(epoch FROM now())::bigint+600);
  PERFORM set_config('myctx.agent_id',aid,true);
  ASSERT NOT EXISTS (SELECT FROM context.sensitive_conversations(mail)), 'told an assistant';
  UPDATE context.records SET external_key = NULL WHERE id = menu;
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 1, 'an ordinary import keeps its key';
  BEGIN
    UPDATE context.records SET external_key = NULL WHERE id = doc;
    RAISE EXCEPTION 'took the key' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN
    GET STACKED DIAGNOSTICS got = PG_EXCEPTION_DETAIL;
    ASSERT got = 'person_required', got;
  END;
  PERFORM set_config('myctx.agent_id','',true);

  -- An assistant needs the scope, and loses it when limited to selected documents.
  PERFORM set_config('myctx.scopes','context:read',true);
  SELECT id INTO aid FROM context.observe_agent(client,extract(epoch FROM now())::bigint+600);
  PERFORM set_config('myctx.agent_id',aid,true);
  ASSERT NOT EXISTS (SELECT FROM ingest.plugins), 'read without sources:read';
  ASSERT NOT EXISTS (SELECT FROM context.deleted_imports(imports)), 'told of the trash without sources:read';
  ASSERT NOT EXISTS (SELECT FROM ingest.email_triage), 'read dismissed mail without sources:read';
  PERFORM set_config('myctx.scopes','sources:read',true);
  ASSERT (SELECT count(*) FROM ingest.plugins) = 1, 'sources:read';
  -- The server hides from it what the person deleted.
  ASSERT (SELECT array_agg(k ORDER BY k) FROM context.deleted_imports(imports) k) = (SELECT array_agg(k ORDER BY k) FROM unnest(trashed) k), 'which imports are in the trash';
  -- It reads the mailbox but finds no records, and still has to ask.
  ASSERT NOT EXISTS (SELECT FROM context.records), 'found records without context:read';
  ASSERT (SELECT array_agg((record_id, deleted) ORDER BY record_id) FROM context.sensitive_imports(
      ARRAY[saved, key, left(key,-1) || 'a', left(key,-1) || 'b', left(key,-1) || 'd', talk], false))
    = ARRAY[(kept, false), (gone, true)], 'which imports are sensitive';
  ASSERT (SELECT array_agg(record_id) FROM context.sensitive_imports(ARRAY[talk], true)) = ARRAY[scan], 'which files are sensitive';
  ASSERT NOT EXISTS (SELECT FROM context.sensitive_imports(ARRAY[talk], true, doc)), 'the files of the record that gets replies';
  ASSERT (SELECT array_agg(record_id) FROM context.sensitive_imports(ARRAY[saved, talk], true, doc)) = ARRAY[kept], 'another record';
  PERFORM set_config('myctx.user_id',other::text,true);
  ASSERT NOT EXISTS (SELECT FROM context.sensitive_imports(ARRAY[saved], true)), 'told the assistant of someone else';
  ASSERT NOT EXISTS (SELECT FROM context.deleted_imports(imports)), 'told the assistant of someone else of the trash';
  PERFORM set_config('myctx.user_id',owner::text,true);
  UPDATE ingest.plugins SET name = 'Again';
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 0, 'changed without sources:write';
  DELETE FROM ingest.email_triage;
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 0, 'restored without sources:write';
  DELETE FROM ingest.plugins;
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 0, 'deleted without sources:write';
  ASSERT NOT EXISTS (SELECT FROM ingest.sync_places), 'positions without sources:write';
  BEGIN
    INSERT INTO ingest.plugins(owner_user_id,name,kind,config,login)
      VALUES (owner,'More','imap','{}',decode('02' || repeat('00', 48), 'hex'));
    RAISE EXCEPTION 'added a plugin without sources:write' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    INSERT INTO ingest.email_triage(owner_user_id,plugin_id,external_key) VALUES (owner,mail,left(key,-1) || '8');
    RAISE EXCEPTION 'dismissed without sources:write' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    INSERT INTO ingest.audit_log(owner_user_id,owner_role,action,actor) VALUES (owner,'src_owner','plugin.created','test');
    RAISE EXCEPTION 'logged without sources:write' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  PERFORM set_config('myctx.scopes','sources:read,sources:write',true);
  UPDATE ingest.plugins SET name = 'Again';
  GET DIAGNOSTICS n = ROW_COUNT; ASSERT n = 1, 'sources:write';
  ASSERT NOT context.mail_is_known(ARRAY[key]), 'an assistant asked about the trash';

  RESET ROLE;
  UPDATE context.agents SET selected_only = true WHERE user_id = owner AND agent_id = aid;
  SET LOCAL ROLE myctx_user;
  ASSERT NOT EXISTS (SELECT FROM ingest.plugins), 'read with a selection';

  -- An assistant whose ID got lost is refused.
  PERFORM set_config('myctx.agent_id','',true);
  BEGIN
    PERFORM FROM ingest.plugins;
    RAISE EXCEPTION 'read without an ID' USING ERRCODE = 'P0002';
  EXCEPTION WHEN raise_exception THEN
    ASSERT SQLERRM = 'Unidentified caller', SQLERRM;
  END;

  -- The scheduler finds the plugins of enabled people. Users cannot ask for that list.
  ASSERT NOT has_function_privilege('ingest.plugins_to_sync()','EXECUTE'), 'user lists all plugins';
  RESET ROLE;
  UPDATE ingest.plugins SET config = '{"sync_mode":"manual"}' WHERE id = foreign_mail;
  SET LOCAL ROLE myctx_mcp;
  ASSERT (SELECT due FROM ingest.plugins_to_sync() WHERE plugin_id = mail AND owner_user_id = owner), 'due';
  ASSERT (SELECT NOT due FROM ingest.plugins_to_sync() WHERE plugin_id = foreign_mail), 'manual';
  ASSERT NOT EXISTS (SELECT FROM ingest.plugins_to_sync() WHERE plugin_id = hidden), 'disabled person';
  RESET ROLE;
  UPDATE ingest.plugins SET next_sync_at = now() + interval '1 hour' WHERE id = mail;
  ASSERT (SELECT NOT due FROM ingest.plugins_to_sync() WHERE plugin_id = mail), 'not due yet';
  UPDATE ingest.plugins SET enabled = false WHERE id = mail;
  ASSERT NOT EXISTS (SELECT FROM ingest.plugins_to_sync() WHERE plugin_id = mail), 'paused';
END;
$$;
ROLLBACK;
