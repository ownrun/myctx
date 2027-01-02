-- Only the owner chooses which mails move to the trash. Repeating the question, the click or the poll moves nothing.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('trash_alice'), ('trash_bob');

DO $$
DECLARE
  alice uuid := context.resolve_user_id('trash_alice');
  bob uuid := context.resolve_user_id('trash_bob');
  sealed bytea := decode('02' || repeat('00', 48), 'hex');
  box uuid;
  revision timestamptz;
  ticket uuid;
  keys text[];
  question uuid;
  asking_agent text;
  another uuid;
  denied_question uuid;
  original uuid;
  archived uuid[] := ARRAY[uuidv7(), uuidv7()];
  with_kept text;
  first uuid := uuidv7();
  last_mail uuid := uuidv7();
  chosen uuid[] := ARRAY[first, NULL, last_mail];
  mails bytea[] := ARRAY[sealed, sealed];
  ask text;
  malformed text;
  claim text;
  answer record;
BEGIN
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login, assistant_access)
  VALUES (alice, 'Mail', 'imap', '{}', sealed, 'allow') RETURNING id, updated_at INTO box, revision;
  UPDATE ingest.connected_accounts SET account_changes_explained_at = NULL WHERE id = box RETURNING updated_at INTO revision;
  keys := ARRAY(SELECT 'email:' || replace(box::text, '-', '') || ':' || repeat(n::text, 24) FROM generate_series(1, 3) n);
  ask := format('SELECT * FROM context.ask_mail_delete(%L, %L, %L::text[], ''test'', uuidv7(), %L, repeat(''a'', 64))',
    box, revision, keys, sealed);
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.assistant(alice, 'app');
  PERFORM context.check_mail_change(box);
  PERFORM context.explain_account_changes(box);
  PERFORM pg_temp.console(bob);
  PERFORM context.explain_account_changes(box);
  PERFORM pg_temp.console(alice);
  PERFORM context.explain_mail_changes(box);
  PERFORM pg_temp.assistant(alice, 'app');
  PERFORM pg_temp.same('not explained by an old page, another person or an assistant', pg_temp.refusal(ask), '42501');
  PERFORM pg_temp.console(alice);
  PERFORM context.explain_account_changes(box);
  PERFORM pg_temp.assistant(alice, 'app', 'context:read');
  PERFORM pg_temp.same('read alone', pg_temp.refusal(ask), '42501');
  PERFORM pg_temp.assistant(bob, 'app');
  PERFORM pg_temp.same('a mailbox of somebody else', pg_temp.refusal(ask), 'P0002');
  PERFORM pg_temp.assistant(alice, 'app');
  malformed := format('SELECT * FROM context.ask_mail_delete(%L, %L, %%L::text[], ''test'', uuidv7(), %L, repeat(''a'', 64))',
    box, revision, sealed);
  PERFORM pg_temp.same('no mails', pg_temp.refusal(format(malformed, '{}'::text[])), '42501');
  PERFORM pg_temp.same('too many mails', pg_temp.refusal(format(malformed, array_fill(keys[1], ARRAY[101]))), '42501');
  PERFORM pg_temp.same('key of another mailbox', pg_temp.refusal(format(malformed,
    ARRAY['email:' || replace(uuidv7()::text, '-', '') || ':' || repeat('a', 24)])), '42501');
  PERFORM pg_temp.same('no direct move to trash', pg_temp.refusal(format(
    'SELECT context.begin_mail_changes(%L, ''delete'', %L, %L, NULL, %L, 60)', box, chosen, keys, mails)), '42501');
  PERFORM pg_temp.console(alice);
  original := context.add_record('document', 'trash_alice', 'Ticket', p_key => keys[2]);
  PERFORM pg_temp.assistant(alice, 'app');
  EXECUTE ask INTO answer;
  question := answer.request_id;
  asking_agent := current_setting('myctx.agent_id');
  PERFORM pg_temp.same('a question', answer.status, 'pending');
  EXECUTE ask INTO answer;
  PERFORM pg_temp.same('same list, same question', answer.request_id::text, question::text);
  PERFORM pg_temp.same('no preview for an assistant', (SELECT count(*) FROM context.action_requests WHERE id = question)::text, '0');
  PERFORM pg_temp.same('generic poll does not answer', (SELECT status FROM context.request_result(question)), NULL);
  claim := format('SELECT context.claim_mail_delete(%L, %L, %L, ''{}'', 60)', question, chosen, mails);
  PERFORM pg_temp.same('no click by an assistant', pg_temp.refusal(claim), '42501');
  PERFORM pg_temp.assistant(alice, 'other');
  ASSERT NOT EXISTS (SELECT FROM context.mail_delete_answer(question)), 'another assistant saw the question';
  PERFORM pg_temp.console(bob);
  ASSERT NOT context.claim_mail_delete(question, chosen, mails, '{}', 60), 'another person allowed it';
  RESET ROLE;
  SELECT s.ticket INTO STRICT ticket FROM ingest.claim_sync(60, box) s;
  PERFORM ingest.release_sync(ticket, 300);
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(alice);
  ASSERT EXISTS (SELECT FROM context.action_requests WHERE id = question AND item_list = sealed), 'missing console preview';
  ASSERT context.answer_request(question, true) IS NULL, 'a generic click allowed it';
  PERFORM pg_temp.same('no empty selection', pg_temp.refusal(format(
    'SELECT context.claim_mail_delete(%L, ARRAY[NULL,NULL,NULL]::uuid[], ''{}'', ''{}'', 60)', question)), '22023');
  with_kept := format('SELECT context.claim_mail_delete(%L, ARRAY[NULL,uuidv7(),NULL], ARRAY[%L::bytea], ''{}'', 60)',
    question, sealed);
  PERFORM pg_temp.same('short list', pg_temp.refusal(format(
    'SELECT context.claim_mail_delete(%L, ARRAY[uuidv7()], ARRAY[%L::bytea], ''{}'', 60)', question, sealed)), '22023');
  PERFORM pg_temp.sensitive(original);
  PERFORM pg_temp.same('original became sensitive', pg_temp.attempt(with_kept), 'original_no_longer_available');
  RESET ROLE;
  INSERT INTO context.record_grants (user_id, agent_id, record_id, asked, level, granted_at, ends_at)
  SELECT alice, q.agent_id, original, 'read', 'read', now(), now() + interval '1 hour'
  FROM context.action_requests q WHERE q.id = question;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.same('an approval still holds', pg_temp.attempt(with_kept), 'allowed');
  RESET ROLE;
  UPDATE context.record_grants SET ends_at = now() - interval '1 minute' WHERE record_id = original;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.same('an approval ended', pg_temp.attempt(with_kept), 'original_no_longer_available');
  PERFORM pg_temp.sensitive(original, false);
  PERFORM context.move_to_trash(original, 3, 30);
  PERFORM pg_temp.same('original went to the trash', pg_temp.attempt(with_kept), 'original_no_longer_available');
  ASSERT EXISTS (SELECT FROM context.action_requests q WHERE q.id = question AND context.request_open(q)), 'lost the question';
  RESET ROLE;
  INSERT INTO ingest.mail_changes (id, connected_account_id, action, external_key, sealed, runs_until)
  VALUES (uuidv7(), box, 'archive', keys[1], sealed, now() + interval '1 minute');
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.same('a move is in progress', pg_temp.refusal(claim), '55P03');
  RESET ROLE;
  UPDATE ingest.mail_changes SET state = 'failed', runs_until = NULL WHERE connected_account_id = box;
  INSERT INTO ingest.mail_changes (id, connected_account_id, action, external_key, sealed, state) VALUES
    (archived[1], box, 'archive', keys[1], sealed, 'done'),
    (archived[2], box, 'archive', keys[3], sealed, 'done');
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.same('wrong mail in the archive', pg_temp.refusal(format(
    'SELECT context.claim_mail_delete(%L, %L, %L, ''{}'', 60, %L)',
    question, chosen, mails, ARRAY[archived[2], archived[1]])), '22023');
  ASSERT context.claim_mail_delete(question, chosen, mails, '{}', 60, archived), 'could not choose only available mails';
  ASSERT NOT context.claim_mail_delete(question, chosen, mails, '{}', 60), 'a second click worked';
  ASSERT context.answer_request(question, false) IS NULL, 'denied an action already started';
  ASSERT (SELECT count(*) FROM ingest.mail_changes WHERE state = 'unknown' AND action = 'delete') = 2, 'wrong number of changes';
  ASSERT NOT EXISTS (SELECT FROM ingest.mail_changes WHERE external_key = keys[2]), 'moved the mail that the person kept';
  ASSERT NOT EXISTS (SELECT FROM context.action_requests WHERE id = question), 'answered question still visible';
  ASSERT (SELECT count(*) FROM context.assistant_actions() a
    WHERE a.agent_id = asking_agent AND a.action = 'delete_mail' AND a.allowed AND a.reason = 'test') = 1, 'who asked and why';
  PERFORM pg_temp.assistant(alice, 'app');
  SELECT * INTO STRICT answer FROM context.mail_delete_answer(question);
  ASSERT answer.item_changes IS NOT DISTINCT FROM chosen, 'wrong order or lost kept mail';
  PERFORM context.end_mail_changes(ARRAY[first, last_mail], ARRAY['done', 'done'], mails);
  ASSERT NOT EXISTS (SELECT FROM ingest.mail_changes WHERE state = 'done' AND action = 'delete'), 'an assistant could finish the call';
  PERFORM pg_temp.console(alice);
  PERFORM context.end_mail_changes(ARRAY[first, last_mail], ARRAY['done', 'failed'], mails);
  PERFORM context.end_mail_changes(ARRAY[first, last_mail], ARRAY['failed', 'done'], mails);
  ASSERT (SELECT array_agg(c.id) FROM ingest.mail_changes c
    WHERE c.id = ANY(archived) AND NOT EXISTS (
      SELECT FROM ingest.mail_changes later WHERE later.undoes = c.id AND later.state = 'done')) = ARRAY[archived[2]],
    'only a successful deletion can retire an archive move';
  PERFORM pg_temp.assistant(alice, 'app');
  SELECT * INTO STRICT answer FROM context.mail_delete_answer(question);
  ASSERT answer.item_changes IS NOT DISTINCT FROM chosen, 'repeated poll changed the result';
  ASSERT (SELECT state = 'done' FROM ingest.mail_changes WHERE id = first), 'lost the first result';
  ASSERT (SELECT state = 'failed' FROM ingest.mail_changes WHERE id = last_mail), 'lost the last result';
  PERFORM pg_temp.assistant(alice, 'other');
  ASSERT NOT EXISTS (SELECT FROM context.mail_delete_answer(question)), 'another assistant saw the result';
  EXECUTE ask INTO answer;
  another := answer.request_id;
  PERFORM pg_temp.console(alice);
  ASSERT context.answer_request(another, false) IS NOT NULL, 'the owner could not say no';
  ASSERT NOT context.claim_mail_delete(another, chosen, mails, '{}', 60), 'a denial still allowed a move';
  PERFORM pg_temp.assistant(alice, 'other');
  denied_question := another;
  ASSERT (SELECT denied FROM context.mail_delete_answer(denied_question)), 'lost the denial';
  EXECUTE ask INTO answer;
  PERFORM pg_temp.same('cannot immediately ask again', answer.status, 'denied');

  PERFORM pg_temp.assistant(alice, 'app');
  EXECUTE ask INTO answer;
  another := answer.request_id;
  PERFORM pg_temp.console(alice);
  PERFORM context.set_account_access(box, 'deny');
  ASSERT NOT context.claim_mail_delete(another, chosen, mails, '{}', 60), 'a revoked account could still be used';
  PERFORM pg_temp.assistant(alice, 'app');
  ASSERT NOT EXISTS (SELECT FROM context.mail_delete_answer(question)), 'revoked access still gave a result';
  PERFORM pg_temp.console(alice);
  PERFORM context.set_account_access(box, 'allow');
  PERFORM pg_temp.assistant(alice, 'app');
  EXECUTE ask INTO answer;
  another := answer.request_id;
  RESET ROLE;
  UPDATE context.action_requests SET answer_until = now() - interval '1 minute' WHERE id = another;
  PERFORM context.purge_trash(10);
  ASSERT NOT EXISTS (SELECT FROM context.action_requests WHERE id = another), 'kept an expired list';
  SET LOCAL ROLE myctx_request;
  ASSERT NOT EXISTS (SELECT FROM context.mail_delete_answer(another)), 'expired question';
  EXECUTE ask INTO answer;
  another := answer.request_id;
  ASSERT EXISTS (SELECT FROM context.mail_delete_answer(question)), 'lost the answer before the pause';
  PERFORM pg_temp.assistant(alice, 'other');
  ASSERT (SELECT denied FROM context.mail_delete_answer(denied_question)), 'lost the denial before the pause';
  RESET ROLE;
  UPDATE ingest.connected_accounts SET enabled = false WHERE id = box;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(alice);
  ASSERT NOT context.claim_mail_delete(another, chosen, mails, '{}', 60), 'paused account';
  RESET ROLE;
  UPDATE ingest.connected_accounts SET enabled = true WHERE id = box RETURNING updated_at INTO revision;
  SET LOCAL ROLE myctx_request;
  ASSERT NOT context.claim_mail_delete(another, chosen, mails, '{}', 60), 'resuming revived an old request';
  PERFORM pg_temp.assistant(alice, 'app');
  ASSERT NOT EXISTS (SELECT FROM context.mail_delete_answer(question)), 'resuming exposed a previous result';
  PERFORM pg_temp.assistant(alice, 'other');
  ASSERT NOT EXISTS (SELECT FROM context.mail_delete_answer(denied_question)), 'resuming exposed a previous denial';
  PERFORM pg_temp.assistant(alice, 'app');
  SELECT * INTO STRICT answer FROM context.ask_mail_delete(box, revision, keys, 'test', uuidv7(), sealed, repeat('a', 64));
  another := answer.request_id;
  RESET ROLE;
  UPDATE ingest.connected_accounts SET login = decode('02' || repeat('11', 48), 'hex') WHERE id = box;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.same('the mailbox changed before asking', pg_temp.refusal(ask), 'P0002');
  PERFORM pg_temp.console(alice);
  ASSERT NOT context.claim_mail_delete(another, chosen, mails, '{}', 60), 'the mailbox changed before the click';
  RESET ROLE;
  DELETE FROM ingest.connected_accounts WHERE id = box;
  ASSERT NOT EXISTS (SELECT FROM context.action_requests WHERE id IN (question, another)), 'kept a list after deletion';
END;
$$;
ROLLBACK;
