-- What was imported stays hidden in its mailbox or in Paperless after the clean-up.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('i_mom'), ('i_dad');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('i_mom');
  dad uuid := context.resolve_user_id('i_dad');
  mailbox uuid; scans uuid; removed uuid; box text; others text; mail text; talk text; secret text; scan text; later text; lost text;
  doc uuid; got text[]; n integer;
BEGIN
  INSERT INTO ingest.plugins (owner_user_id, name, kind, config, login)
    VALUES (dad, 'Mail', 'imap', '{}', decode('02' || repeat('00', 48), 'hex')) RETURNING plugins.id INTO mailbox;
  INSERT INTO ingest.plugins (owner_user_id, name, kind, config, login)
    VALUES (dad, 'Scans', 'paperless', '{}', decode('02' || repeat('00', 48), 'hex')) RETURNING plugins.id INTO scans;
  INSERT INTO ingest.plugins (owner_user_id, name, kind, config, login)
    VALUES (dad, 'Old mail', 'imap', '{}', decode('02' || repeat('00', 48), 'hex')) RETURNING plugins.id INTO removed;
  box := replace(mailbox::text, '-', '') || ':' || repeat('a', 23);
  others := replace(removed::text, '-', '') || ':' || repeat('a', 24);
  mail := 'email:' || box || '1';
  talk := 'thread:' || box || '2';
  secret := 'thread:' || box || '3';
  later := 'email:' || box || '4';
  scan := 'paperless:' || replace(scans::text, '-', '') || ':7';
  lost := 'email:' || others;

  -- The circle has joint ownership, so Mom deletes what came from the plugins of Dad.
  PERFORM set_config('myctx.user_id', mom::text, true), set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_user;
  INSERT INTO context.circles (name, auto_co_own) VALUES ('i_home', true);
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('i_home', dad, 'write');
  PERFORM set_config('myctx.user_id', dad::text, true);
  PERFORM context.add_record('document', 'i_home', 'Mail', p_key => mail);
  PERFORM context.add_record('document', 'i_home', 'Talk', format(E'- **Message-Keys:** `%s`, `%s`, `%s`\n\n`%s`',
    'email:' || box || '5', 'email:' || box || '6', lost, 'email:' || box || '7'), p_key => talk);
  PERFORM pg_temp.sensitive(context.add_record('document', 'i_home', 'Secret', format('- **Message-Keys:** `%s`', 'email:' || box || '8'),
    p_key => secret));
  PERFORM context.add_record('document', 'i_home', 'Later', p_key => later);
  PERFORM context.add_record('document', 'i_home', 'Scan', p_key => scan);
  PERFORM context.add_record('document', 'i_home', 'Lost', p_key => lost);
  PERFORM context.add_record('document', 'i_home', 'Written by hand', format('- **Message-Keys:** `%s`', 'email:' || box || '9'));
  PERFORM set_config('myctx.user_id', mom::text, true);
  FOR doc, n IN SELECT r.id, r.revision FROM context.records r WHERE r.space = 'i_home' LOOP
    PERFORM context.move_to_trash(doc, n, CASE WHEN (SELECT r.external_key = later FROM context.records r WHERE r.id = doc) THEN 30 ELSE 0 END);
  END LOOP;
  RESET ROLE;
  -- Dad hid one of them before, and removed one mailbox.
  INSERT INTO ingest.email_triage (plugin_id, owner_user_id, external_key) VALUES (mailbox, dad, 'email:' || box || '6');
  DELETE FROM ingest.plugins p WHERE p.id = removed;

  PERFORM set_config('myctx.user_id', '', true), set_config('myctx.scopes', '', true);
  SET LOCAL ROLE context;
  SELECT records INTO n FROM context.purge_trash();
  ASSERT n = 6, 'removed ' || n;
  RESET ROLE;
  -- The mails of the sensitive conversation are missing, because PostgreSQL cannot read its text.
  got := ARRAY(SELECT t.external_key::text FROM ingest.email_triage t WHERE t.owner_user_id = dad ORDER BY t.external_key::text COLLATE "C");
  ASSERT got = ARRAY[mail, 'email:' || box || '5', 'email:' || box || '6', scan], 'hidden: ' || got::text;
  ASSERT NOT EXISTS (SELECT FROM ingest.email_triage t WHERE t.owner_user_id <> dad), 'hidden for somebody else';

  -- The sync of Dad leaves them out. Mom learns nothing about them.
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id', dad::text, true), set_config('myctx.scopes', 'console:full', true);
  ASSERT context.mail_is_known(ARRAY[mail]) AND context.mail_is_known(ARRAY['email:' || box || '5', talk]), 'the sync brings it back';
  ASSERT context.mail_is_known(ARRAY[later]), 'still in the trash';
  ASSERT NOT context.mail_is_known(ARRAY['email:' || box || '7', talk]), 'a new reply';
  PERFORM set_config('myctx.user_id', mom::text, true);
  ASSERT NOT context.mail_is_known(ARRAY[mail]) AND NOT EXISTS (SELECT FROM ingest.email_triage), 'told somebody else';
  RESET ROLE;
END $$;
ROLLBACK;
