-- A file upload checks the actual version. A move to the trash needs the owner and an exact list.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/assistants.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('files_alice'), ('files_bob');

DO $$
DECLARE
  alice uuid := context.resolve_user_id('files_alice');
  bob uuid := context.resolve_user_id('files_bob');
  sealed bytea := pg_temp.seal('list');
  account uuid;
  revision timestamptz;
  doc uuid;
  file_id uuid;
  version uuid;
  upload uuid := uuidv7();
  first uuid := uuidv7();
  last_file uuid := uuidv7();
  selected uuid[] := ARRAY[first, NULL, last_file];
  keys text[];
  sending text;
  ask text;
  answer record;
  question uuid;
  finished uuid;
  claim text;
BEGIN
  INSERT INTO ingest.connected_accounts (
    owner_user_id, name, kind, config, login, assistant_access, account_changes_explained_at)
  VALUES (alice, 'Receipts', 'paperless', '{}', sealed, 'allow', NULL) RETURNING id, updated_at INTO account, revision;
  keys := ARRAY(SELECT 'paperless:' || replace(account::text, '-', '') || ':' || n FROM generate_series(1, 3) n);
  ask := format('SELECT * FROM context.ask_file_delete(%L, %L, %L, ''test'', uuidv7(), %L, repeat(''a'', 64))',
    account, revision, keys, sealed);
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(alice);
  doc := context.add_record('document', 'files_alice', 'Trip', p_key => keys[2]);
  file_id := pg_temp.file(doc, 'ticket.pdf', 'application/pdf', pg_temp.blob('ticket'));
  PERFORM pg_temp.mails(doc, keys[2]);
  SELECT v.id INTO STRICT version FROM context.record_versions v WHERE v.record_id = file_id AND v.replaced_at IS NULL;
  sending := format('SELECT context.begin_file_upload(%L, %L, %L, %L, uuidv7(), 60)', account, revision, file_id, version);
  PERFORM context.explain_mail_changes(account);
  PERFORM pg_temp.assistant(alice, 'app');
  PERFORM pg_temp.same('old page cannot enable uploads', pg_temp.attempt(sending), 'account_changes_not_explained');
  PERFORM pg_temp.same('old page cannot enable deletions', pg_temp.attempt(ask), 'account_changes_not_explained');
  PERFORM pg_temp.console(alice);
  PERFORM context.explain_account_changes(account);
  PERFORM pg_temp.assistant(bob, 'app');
  PERFORM pg_temp.same('somebody else', pg_temp.refusal(sending), 'P0002');
  PERFORM pg_temp.assistant(alice, 'app', 'context:read,context:write');
  PERFORM pg_temp.same('no vault read', pg_temp.attempt(sending), 'upload_original_changed');
  PERFORM pg_temp.assistant(alice, 'app', 'context:read,vault:read');
  PERFORM pg_temp.same('read only', pg_temp.attempt(ask), 'assistant_cannot_change_files');
  PERFORM pg_temp.assistant(alice, 'app');
  PERFORM pg_temp.same('version of another record', pg_temp.attempt(format(
    'SELECT context.begin_file_upload(%L, %L, %L, %L, uuidv7(), 60)', account, revision, doc, version)),
    'upload_original_changed');
  PERFORM context.begin_file_upload(account, revision, file_id, version, upload, 60);
  PERFORM pg_temp.same('same version is already being sent', pg_temp.refusal(sending), '55P03');
  ASSERT NOT EXISTS (SELECT FROM ingest.file_changes), 'assistant saw file changes';
  PERFORM pg_temp.assistant(alice, 'other');
  PERFORM context.end_file_changes(ARRAY[upload], ARRAY['failed']);
  PERFORM pg_temp.console(alice);
  ASSERT (SELECT state = 'unknown' FROM ingest.file_changes WHERE id = upload), 'somebody else finished an upload';
  PERFORM pg_temp.assistant(alice, 'app');
  PERFORM context.end_file_changes(ARRAY[upload], ARRAY['done']);
  PERFORM context.end_file_changes(ARRAY[upload], ARRAY['failed']);
  EXECUTE ask INTO answer;
  question := answer.request_id;
  PERFORM pg_temp.same('waiting for the owner', answer.status, 'pending');
  EXECUTE ask INTO answer;
  ASSERT answer.request_id = question, 'repeated the question';
  ASSERT NOT EXISTS (SELECT FROM context.mail_delete_answer(question)), 'mail poll opened a file question';
  claim := format('SELECT context.claim_file_delete(%L, %L, 60)', question, selected);
  PERFORM pg_temp.same('assistant click', pg_temp.refusal(claim), '42501');
  PERFORM pg_temp.console(bob);
  ASSERT NOT context.claim_file_delete(question, selected, 60), 'another person clicked';
  ASSERT NOT EXISTS (SELECT FROM ingest.file_changes), 'somebody else saw the history';
  PERFORM pg_temp.console(alice);
  ASSERT (SELECT state = 'done' AND version_id IS NULL FROM ingest.file_changes WHERE id = upload), 'lost upload result';
  ASSERT context.answer_request(question, true) IS NULL, 'generic approval';
  ASSERT NOT context.claim_mail_delete(question, selected, ARRAY[sealed, sealed], '{}', 60), 'mail click';
  PERFORM pg_temp.same('duplicate changes', pg_temp.refusal(format(
    'SELECT context.claim_file_delete(%L, %L, 60)', question, ARRAY[first, first, NULL])), '22023');
  PERFORM pg_temp.sensitive(file_id);
  PERFORM pg_temp.same('sensitive attachment', pg_temp.attempt(format(
    'SELECT context.claim_file_delete(%L, %L, 60)', question, ARRAY[NULL, first, NULL])), 'original_no_longer_available');
  ASSERT context.claim_file_delete(question, selected, 60), 'could not move the other two files';
  ASSERT NOT context.claim_file_delete(question, selected, 60), 'repeated click';
  ASSERT (SELECT count(*) FROM ingest.file_changes WHERE state = 'unknown') = 2, 'wrong selection';
  ASSERT (SELECT count(*) FROM context.assistant_actions() WHERE action = 'save_connected_file') = 1, 'upload log';
  ASSERT (SELECT count(*) FROM context.assistant_actions() WHERE action = 'delete_connected_file') = 1, 'trash log';
  PERFORM pg_temp.assistant(alice, 'app');
  PERFORM context.end_file_changes(ARRAY[first], ARRAY['failed']);
  SELECT * INTO STRICT answer FROM context.file_delete_answer(question);
  ASSERT answer.running, 'a live move looks lost';
  ASSERT answer.states IS NOT DISTINCT FROM ARRAY['unknown', NULL, 'unknown'], 'assistant finished a move';
  RESET ROLE;
  UPDATE ingest.file_changes SET runs_until = now() - interval '1 minute' WHERE runs_until IS NOT NULL;
  SET LOCAL ROLE myctx_request;
  SELECT * INTO STRICT answer FROM context.file_delete_answer(question);
  ASSERT NOT answer.running AND answer.states IS NOT DISTINCT FROM ARRAY['unknown', NULL, 'unknown'], 'lost response';
  PERFORM pg_temp.console(alice);
  PERFORM context.end_file_changes(ARRAY[first, last_file], ARRAY['done', 'failed']);
  PERFORM pg_temp.assistant(alice, 'app');
  SELECT * INTO STRICT answer FROM context.file_delete_answer(question);
  ASSERT answer.states IS NOT DISTINCT FROM ARRAY['done', NULL, 'failed'], 'item outcomes';
  finished := question;
  PERFORM pg_temp.assistant(alice, 'other');
  ASSERT NOT EXISTS (SELECT FROM context.file_delete_answer(question)), 'another assistant saw the results';
  EXECUTE ask INTO answer;
  question := answer.request_id;
  PERFORM pg_temp.console(alice);
  ASSERT context.answer_request(question, false) IS NOT NULL, 'could not deny';
  PERFORM pg_temp.assistant(alice, 'other');
  ASSERT (SELECT denied FROM context.file_delete_answer(question)), 'lost the denial';
  EXECUTE ask INTO answer;
  PERFORM pg_temp.same('asked again right away', answer.status, 'denied');
  RESET ROLE;
  UPDATE ingest.connected_accounts SET login = pg_temp.seal('new login') WHERE id = account RETURNING updated_at INTO revision;
  SET LOCAL ROLE myctx_request;
  ASSERT NOT EXISTS (SELECT FROM context.file_delete_answer(question)), 'new login exposed a previous denial';
  PERFORM pg_temp.assistant(alice, 'app');
  ASSERT NOT EXISTS (SELECT FROM context.file_delete_answer(finished)), 'new login exposed a previous result';
  SELECT * INTO STRICT answer FROM context.ask_file_delete(account, revision, keys, 'test', uuidv7(), sealed, repeat('a', 64));
  PERFORM pg_temp.same('new request under the current login', answer.status, 'pending');
  PERFORM pg_temp.console(alice);
  PERFORM context.set_account_access(account, 'deny');
  ASSERT NOT context.claim_file_delete(answer.request_id, selected, 60), 'accepted after revocation';
  RESET ROLE;
  DELETE FROM ingest.connected_accounts WHERE id = account;
  ASSERT NOT EXISTS (SELECT FROM ingest.file_changes), 'kept changes for a deleted account';
  ASSERT NOT EXISTS (SELECT FROM context.action_requests WHERE item_list IS NOT NULL), 'kept a file list';
END;
$$;
ROLLBACK;
