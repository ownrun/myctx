-- What the server remembers of an import: who can add to it, who sees it, and what a change of the record does to it.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('ri_mom'), ('ri_dad');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('ri_mom');
  dad uuid := context.resolve_user_id('ri_dad');
  aid text := repeat('a', 64);
  every text := 'context:read,context:write,vault:read,vault:write,sharing:write';
  sent timestamptz := '2026-12-20 09:00:00+00';
  box text; foreign_box text; mails text[]; talk text; doc uuid; single uuid; note uuid; scan uuid; other_scan uuid; hidden uuid; attempt record; n integer; got text;
BEGIN
  INSERT INTO context.agents (user_id, agent_id, default_name) VALUES (mom, aid, 'Helper');
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.user_id', dad::text, true);
  SET LOCAL ROLE myctx_request;
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
    VALUES (dad, 'Mail', 'imap', '{}', decode('02' || repeat('00', 48), 'hex')) RETURNING replace(id::text, '-', '') INTO foreign_box;
  PERFORM set_config('myctx.user_id', mom::text, true);
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
    VALUES (mom, 'Mail', 'imap', '{}', decode('02' || repeat('00', 48), 'hex')) RETURNING replace(id::text, '-', '') INTO box;
  mails := ARRAY(SELECT 'email:' || box || ':' || repeat('0', 23) || m FROM generate_series(1, 9) m);
  talk := 'thread:' || box || ':' || repeat('0', 24);

  -- A conversation of two mails. Both have the file.
  INSERT INTO context.circles (name) VALUES ('ri_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('ri_home', dad, 'write');
  doc := context.add_record('document', 'ri_home', 'Trip', p_key => talk);
  scan := pg_temp.file(doc, 'ticket.pdf', 'application/pdf', pg_temp.blob('x'));
  PERFORM context.remember_import(doc, mails[1:2], ARRAY['Lee <lee@example.com>', NULL], '{}', ARRAY[sent, NULL],
    ARRAY[pg_temp.blob('x'), pg_temp.blob('x')], mails[1:2]);
  ASSERT (SELECT array_agg(i.external_key::text ORDER BY i.external_key) FROM context.record_imports i WHERE i.record_id = doc)
    = mails[1:2] || talk, 'the mails of the conversation';
  ASSERT (SELECT array_agg(i.external_key::text ORDER BY i.external_key) FROM context.record_imports i WHERE i.record_id = scan)
    = mails[1:2], 'the mails of the file';
  single := context.add_record('document', 'ri_mom', 'Fee', p_key => mails[3]);
  ASSERT (SELECT array_agg((i.external_key::text, i.record_id) ORDER BY i.external_key) FROM context.imported(mails) i)
    = ARRAY[(mails[1], doc), (mails[2], doc), (mails[3], single)], 'which records the mails are in';

  -- Nobody can write to the table itself.
  FOREACH got IN ARRAY ARRAY['INSERT', 'UPDATE', 'DELETE'] LOOP
    ASSERT NOT has_table_privilege('context.record_imports', got), got;
  END LOOP;
  -- Dad may edit the document, but the mailbox is Mom's. What he writes into the text or as a key changes nothing.
  PERFORM set_config('myctx.user_id', dad::text, true);
  PERFORM pg_temp.save(doc, p_body => format('- **Message-Keys:** `%s`', mails[4]));
  FOR attempt IN SELECT * FROM (VALUES
      ('a mail of somebody else', doc, mails[4]), ('a record of somebody else', single, 'email:' || foreign_box || ':1'), ('no import key', doc, 'trip')
    ) a (what, record, key) LOOP
    BEGIN
      PERFORM pg_temp.mails(attempt.record, attempt.key);
      RAISE EXCEPTION 'remembered %', attempt.what USING ERRCODE = 'P0002';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  END LOOP;
  ASSERT NOT EXISTS (SELECT FROM context.imported(mails[3:4])), 'told Dad of a record of Mom';
  PERFORM set_config('myctx.user_id', mom::text, true);
  ASSERT NOT EXISTS (SELECT FROM context.imported(mails[4:4])), 'a key in the text counts';
  -- An assistant that may edit the document but not use connected accounts cannot either.
  PERFORM set_config('myctx.agent_id', aid, true), set_config('myctx.scopes', every, true);
  ASSERT context.may_edit(doc), 'it may edit the document';
  BEGIN
    PERFORM pg_temp.mails(doc, mails[4]);
    RAISE EXCEPTION 'remembered for an account that it may not use' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  RESET ROLE;
  INSERT INTO context.agent_accounts
    SELECT mom, aid, c.id, 'allow' FROM ingest.connected_accounts c WHERE c.owner_user_id = mom;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.mails(single, mails[5]);
  PERFORM set_config('myctx.agent_id', '', true), set_config('myctx.scopes', 'console:full', true);
  ASSERT (SELECT array_agg(i.record_id) FROM context.imported(mails[5:5]) i) = ARRAY[single], 'an assistant that may use the account';

  -- The sender and the date survive both ways, and PostgreSQL never keeps the readable sender of a sensitive record.
  PERFORM pg_temp.sensitive(doc);
  ASSERT (SELECT i.sender IS NULL AND pg_temp.unseal(i.sealed) = 'Lee <lee@example.com>' AND i.sent_at = sent
    FROM context.record_imports i WHERE i.external_key = mails[1] AND i.record_id = doc), 'the sender of a sensitive record';
  BEGIN
    PERFORM context.remember_import(doc, mails[1:1], ARRAY['Lee'], '{}', '{}', '{}', '{}');
    RAISE EXCEPTION 'a readable sender' USING ERRCODE = 'P0002';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS got = PG_EXCEPTION_DETAIL;
    ASSERT got = 'text_not_sealed', got;
  END;
  BEGIN
    -- The server left out the sender.
    PERFORM context.set_sensitive(doc, r.revision, false, '{}', '{}', ARRAY[doc], ARRAY[pg_temp.unseal(t.sealed)], ARRAY[t.sealed::bytea])
    FROM context.records r JOIN context.record_texts t ON t.record_id = r.id WHERE r.id = doc;
    RAISE EXCEPTION 'an encrypted sender' USING ERRCODE = 'P0002';
  EXCEPTION WHEN check_violation THEN NULL; END;
  PERFORM pg_temp.sensitive(doc, false);
  ASSERT (SELECT i.sender = 'Lee <lee@example.com>' AND i.sealed IS NULL AND i.sent_at = sent
    FROM context.record_imports i WHERE i.external_key = mails[1] AND i.record_id = doc), 'the sender of an ordinary record';

  -- An assistant with a direct query sees no more than of the text.
  FOR attempt IN SELECT * FROM (VALUES
      ('may read', every, false, 0, 3, 2), ('sensitive', every, true, 0, 0, 2), ('only finds', 'vault:read', false, 0, 0, 0),
      ('in the trash', every, false, 30, 0, 0)
    ) a (what, scopes, sensitive, trash_days, rows, found) LOOP
    BEGIN
      IF attempt.sensitive THEN PERFORM pg_temp.sensitive(doc); END IF;
      IF attempt.trash_days > 0 THEN
        PERFORM context.move_to_trash(doc, (SELECT r.revision FROM context.records r WHERE r.id = doc), attempt.trash_days);
      END IF;
      PERFORM set_config('myctx.agent_id', aid, true), set_config('myctx.scopes', attempt.scopes, true);
      SELECT count(*) INTO n FROM context.record_imports i WHERE i.record_id = doc;
      ASSERT n = attempt.rows, format('%s: %s rows', attempt.what, n);
      SELECT count(*) INTO n FROM context.imported(mails[1:2]);
      ASSERT n = attempt.found, format('%s: found %s', attempt.what, n);
      SELECT count(*) INTO n FROM context.mails_to_update(doc);
      ASSERT n = CASE attempt.what WHEN 'may read' THEN 2 ELSE 0 END, format('%s: %s mails to update', attempt.what, n);
      RAISE EXCEPTION 'undo' USING ERRCODE = 'P0003';
    EXCEPTION WHEN SQLSTATE 'P0003' THEN NULL; END;
  END LOOP;

  -- Without the key and without its file it is still the same import. Only a new document gets the file again.
  UPDATE context.records SET external_key = NULL WHERE id = doc;
  DELETE FROM context.record_links WHERE from_id = doc AND to_id = scan;
  ASSERT (SELECT array_agg(i.record_id) FROM context.imported(ARRAY[talk]) i) = ARRAY[doc], 'the key is gone';
  RESET ROLE;
  ASSERT NOT context.has_contents(doc, pg_temp.blob('x')), 'a new document';
  -- A trigger keeps this date.
  PERFORM set_config('session_replication_role', 'replica', true);
  UPDATE context.records SET created_at = created_at - interval '1 day' WHERE id = doc;
  PERFORM set_config('session_replication_role', 'origin', true);
  ASSERT context.has_contents(doc, pg_temp.blob('x')), 'a reply brings the file back';
  -- The file of another document from the same mail is not a file of this one that somebody took off.
  SET LOCAL ROLE myctx_request;
  other_scan := pg_temp.file(single, 'fee.pdf', 'application/pdf', pg_temp.blob('fee'));
  PERFORM context.remember_import(single, mails[3:3], '{}', '{}', '{}', ARRAY[pg_temp.blob('fee')], mails[3:3]);
  PERFORM context.remember_import(doc, mails[3:4], '{}', '{}', '{}', ARRAY[pg_temp.blob('fee')], mails[4:4]);
  ASSERT NOT context.has_contents(doc, pg_temp.blob('fee')), 'the file of another document';
  ASSERT (SELECT array_agg(i.external_key::text) FROM context.record_imports i WHERE i.record_id = other_scan) = mails[3:3],
    'the mails of the file of another document';
  -- Only a document has an import key, so changing nothing is an error.
  BEGIN
    PERFORM context.set_import_key(other_scan, NULL);
    RAISE EXCEPTION 'changed the import key of a file' USING ERRCODE = 'P0002';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  -- Dad attached a file that Mom cannot see. Her import says nothing about it.
  PERFORM set_config('myctx.user_id', dad::text, true);
  hidden := context.add_record('file', 'ri_dad', 'back.pdf', p_mime => 'application/pdf', p_checksum => pg_temp.blob('back'), p_attach_to => doc);
  PERFORM set_config('myctx.user_id', mom::text, true);
  PERFORM context.remember_import(doc, mails[4:4], '{}', '{}', '{}', ARRAY[pg_temp.blob('back')], mails[4:4]);
  RESET ROLE;
  ASSERT NOT EXISTS (SELECT FROM context.record_imports i WHERE i.record_id = hidden), 'a file that the person cannot see';
  SET LOCAL ROLE myctx_request;
  -- A note that somebody wrote was not imported.
  note := context.add_record('document', 'ri_mom', 'Note', format('- **Message-Keys:** `%s`', mails[5]));
  ASSERT NOT EXISTS (SELECT FROM context.record_imports i WHERE i.record_id = note), 'a note';
END $$;
ROLLBACK;
