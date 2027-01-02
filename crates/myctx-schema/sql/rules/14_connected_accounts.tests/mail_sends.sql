-- One explicit send click. These are synthetic sealed values and there is no transport.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('send_alice'), ('send_bob');

DO $$
DECLARE
  alice uuid := context.resolve_user_id('send_alice');
  bob uuid := context.resolve_user_id('send_bob');
  setup uuid := uuidv7();
  box uuid;
  revision timestamptz;
  mail bytea := decode('02' || repeat('11', 48), 'hex');
  shown bytea := decode('02' || repeat('22', 48), 'hex');
  question uuid;
  other uuid;
  change uuid := uuidv7();
  limited text;
  ask text;
  claim text;
  source_key text;
  original uuid;
  access_question uuid;
  reply uuid;
  answer record;
BEGIN
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login, assistant_access)
  VALUES (alice, 'Letters', 'imap', '{}', shown, 'allow') RETURNING id, updated_at INTO box, revision;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.assistant(alice, 'app');
  PERFORM context.check_mail_change(box);
  ask := format('SELECT * FROM context.ask_mail_send(%L, %L, %L, ''Lunch'', uuidv7(), %L)', box, revision, setup, mail);
  PERFORM pg_temp.same('off by default', pg_temp.refusal(ask), 'P0002');
  UPDATE ingest.connected_accounts SET mail_setup_id = setup WHERE id = box;
  ASSERT NOT FOUND, 'an assistant turned on sending';
  PERFORM pg_temp.console(alice);
  PERFORM set_config('myctx.caller', 'background', true), set_config('myctx.scopes', 'context:read,context:write', true);
  PERFORM pg_temp.same('sync cannot enable sending', pg_temp.refusal(format(
    'UPDATE ingest.connected_accounts SET mail_setup_id = %L WHERE id = %L', setup, box)), '42501');
  PERFORM set_config('myctx.caller', '', true);
  PERFORM pg_temp.console(alice);
  UPDATE ingest.connected_accounts SET mail_setup_id = setup WHERE id = box RETURNING updated_at INTO STRICT revision;
  ask := format('SELECT * FROM context.ask_mail_send(%L, %L, %L, ''Lunch'', uuidv7(), %L)', box, revision, setup, mail);
  PERFORM pg_temp.assistant(bob, 'app');
  PERFORM pg_temp.same('another owner', pg_temp.refusal(ask), '42501');
  PERFORM pg_temp.assistant(alice, 'external-as');
  PERFORM pg_temp.same('unknown app', pg_temp.refusal(ask), '42501');
  PERFORM pg_temp.assistant(alice, 'limited');
  limited := current_setting('myctx.agent_id');
  EXECUTE ask INTO answer;
  PERFORM pg_temp.console(alice);
  PERFORM context.set_agent_access(limited, (SELECT access_revision FROM context.agents WHERE agent_id = limited),
    true, 'edit', '{}', '{}');
  ASSERT NOT context.claim_mail_send(answer.request_id, setup, mail, change, shown, '{}', 60), 'new limit ignored';
  PERFORM pg_temp.assistant(alice, 'limited');
  PERFORM pg_temp.same('limited assistant', pg_temp.refusal(ask), '42501');
  PERFORM pg_temp.assistant(alice, 'app', 'context:read');
  PERFORM pg_temp.same('read only', pg_temp.refusal(ask), '42501');
  PERFORM pg_temp.assistant(alice, 'app');
  PERFORM pg_temp.same('no direct send', pg_temp.refusal(format(
    'SELECT context.begin_mail_changes(%L, ''send'', ARRAY[uuidv7()], NULL, NULL, ARRAY[%L::bytea], 60)', box, shown)), '42501');
  EXECUTE ask INTO answer;
  question := answer.request_id;
  ASSERT answer.status = 'pending', 'expected a question';
  EXECUTE ask INTO answer;
  other := answer.request_id;
  ASSERT other <> question, 'another mail got the first preview';
  ASSERT NOT EXISTS (SELECT FROM context.action_requests WHERE id = question), 'assistant saw the message';
  ASSERT NOT EXISTS (SELECT FROM context.mail_delete_answer(question)), 'send appeared as a deletion';
  claim := format('SELECT context.claim_mail_send(%L, %L, %L, %L, %L, ''{}'', 60)', question, setup, mail, change, shown);
  PERFORM pg_temp.same('assistant cannot click', pg_temp.refusal(claim), '42501');
  PERFORM pg_temp.assistant(alice, 'other');
  ASSERT NOT EXISTS (SELECT FROM context.mail_send_answer(question)), 'another assistant saw the question';
  PERFORM pg_temp.console(bob);
  ASSERT NOT context.claim_mail_send(question, setup, mail, change, shown, '{}', 60), 'wrong owner';
  PERFORM pg_temp.console(alice);
  ASSERT EXISTS (SELECT FROM context.action_requests WHERE id = question AND item_list = mail
    AND action = jsonb_build_object('do', 'send_mail', 'connected_account_id', box, 'setup_id', setup)), 'wrong preview';
  ASSERT context.answer_request(question, true) IS NULL, 'generic approval';
  ASSERT NOT context.claim_mail_delete(question, ARRAY[uuidv7()], ARRAY[shown], '{}', 60), 'click via trash';
  ASSERT NOT context.claim_mail_send(question, setup, shown, change, shown, '{}', 60), 'wrong preview';
  ASSERT NOT context.claim_mail_send(question, uuidv7(), mail, change, shown, '{}', 60), 'wrong outgoing setup';
  ASSERT NOT EXISTS (SELECT FROM ingest.mail_changes WHERE action = 'send'), 'sent before click';

  ASSERT context.claim_mail_send(question, setup, mail, change, shown, '{}', 60), 'owner could not send';
  ASSERT NOT context.claim_mail_send(question, setup, mail, uuidv7(), shown, '{}', 60), 'second click';
  ASSERT (SELECT count(*) FROM context.assistant_actions() WHERE action = 'send_mail') = 1, 'missing audit';
  ASSERT (SELECT sealed = shown AND state = 'unknown' FROM ingest.mail_changes WHERE id = change), 'wrong reservation';
  PERFORM pg_temp.assistant(alice, 'app');
  ASSERT NOT EXISTS (SELECT FROM context.request_result(question)), 'generic poll leaked the answer';
  ASSERT NOT context.end_mail_send(change, 'done'), 'assistant finalized a send';
  ASSERT (SELECT state = 'unknown' FROM context.mail_send_answer(question)), 'assistant changed result';
  ASSERT (SELECT running FROM context.mail_send_answer(question)), 'missing active attempt';
  RESET ROLE;
  UPDATE ingest.mail_changes SET runs_until = now() - interval '1 second' WHERE id = change;
  SET LOCAL ROLE myctx_request;
  ASSERT (SELECT state = 'unknown' AND NOT running FROM context.mail_send_answer(question)), 'lost delivery retried';
  PERFORM pg_temp.console(alice);
  PERFORM context.end_mail_changes(ARRAY[change], ARRAY['done'], ARRAY[mail]);
  ASSERT (SELECT sealed = shown AND state = 'unknown' FROM ingest.mail_changes WHERE id = change), 'generic result';
  ASSERT context.end_mail_send(change, 'done'), 'could not save the result';
  ASSERT NOT context.end_mail_send(change, 'failed'), 'second result';
  ASSERT (SELECT sealed = shown FROM ingest.mail_changes WHERE id = change), 'history changed';
  PERFORM pg_temp.assistant(alice, 'app');
  ASSERT (SELECT state = 'done' FROM context.mail_send_answer(question)), 'result changed';
  PERFORM pg_temp.console(alice);
  ASSERT context.answer_request(other, false) IS NOT NULL, 'denial failed';
  ASSERT NOT context.claim_mail_send(other, setup, mail, uuidv7(), shown, '{}', 60), 'denied mail sent';
  RESET ROLE;
  ASSERT NOT EXISTS (SELECT FROM context.action_requests WHERE id IN (question, other) AND item_list IS NOT NULL),
    'retained a message after the answer';
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.assistant(alice, 'app');
  ASSERT (SELECT denied FROM context.mail_send_answer(other)), 'missing denial';
  EXECUTE ask INTO answer;
  ASSERT answer.status = 'denied', 'no cooldown';
  PERFORM pg_temp.console(alice);
  source_key := 'email:' || replace(box::text, '-', '') || ':' || repeat('a', 24);
  original := context.add_record('document', 'send_alice', 'Ticket', p_key => source_key);
  PERFORM pg_temp.assistant(alice, 'other');
  EXECUTE ask INTO answer;
  reply := answer.request_id;
  claim := format('SELECT context.claim_mail_send(%L, %L, %L, uuidv7(), %L, ARRAY[%L], 60)',
    reply, setup, mail, shown, source_key);
  PERFORM pg_temp.console(alice);
  PERFORM pg_temp.sensitive(original);
  PERFORM pg_temp.same('sensitive reply', pg_temp.attempt(claim), 'original_no_longer_available');
  PERFORM pg_temp.assistant(alice, 'other');
  SELECT a.question_id INTO STRICT access_question FROM context.ask_access(ARRAY[original], NULL) a;
  PERFORM pg_temp.console(alice);
  PERFORM context.answer_question(access_question, ARRAY[original], '{read}', '{one_day}');
  ASSERT context.end_approvals(ARRAY(SELECT id FROM context.record_grants WHERE record_id = original)) = 1;
  PERFORM pg_temp.same('revoked grant', pg_temp.attempt(claim), 'original_no_longer_available');
  PERFORM pg_temp.sensitive(original, false);
  PERFORM context.move_to_trash(original, 3, 30);
  PERFORM pg_temp.same('deleted original', pg_temp.attempt(claim), 'original_no_longer_available');
  RESET ROLE;
  UPDATE context.action_requests SET answer_until = now() - interval '1 minute' WHERE id = reply;
  SET LOCAL ROLE myctx_request;
  ASSERT NOT context.claim_mail_send(reply, setup, mail, uuidv7(), shown, '{}', 60), 'expired question';
  PERFORM pg_temp.assistant(alice, 'other');
  EXECUTE ask INTO answer;
  other := answer.request_id;
  PERFORM pg_temp.console(alice);
  UPDATE ingest.connected_accounts SET mail_setup_id = NULL WHERE id = box;
  UPDATE ingest.connected_accounts SET mail_setup_id = setup WHERE id = box;
  ASSERT NOT context.claim_mail_send(other, setup, mail, uuidv7(), shown, '{}', 60), 'restored setup revived request';
  UPDATE ingest.connected_accounts SET mail_setup_id = NULL WHERE id = box;
  ASSERT NOT context.claim_mail_send(other, setup, mail, uuidv7(), shown, '{}', 60), 'setup removed';
  PERFORM context.check_mail_change(box);
  PERFORM context.set_account_access(box, 'deny');
  PERFORM pg_temp.assistant(alice, 'app');
  ASSERT NOT EXISTS (SELECT FROM context.mail_send_answer(question)), 'revoked access still saw a result';
END;
$$;
ROLLBACK;
