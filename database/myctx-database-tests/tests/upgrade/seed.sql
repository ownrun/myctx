-- A family before the upgrade to records. Everything goes through the rules of that time, so dates, log and
-- search data are real. Each paragraph is one request, so each has its own time. Words that somebody must not
-- see start with zq.
CREATE SCHEMA test;
GRANT USAGE ON SCHEMA test TO myctx_user, context;
ALTER DEFAULT PRIVILEGES IN SCHEMA test GRANT SELECT ON TABLES TO myctx_user;
CREATE FUNCTION test.d(n integer) RETURNS uuid LANGUAGE sql IMMUTABLE AS $$
  SELECT ('d0000000-0000-7000-8000-' || lpad(n::text, 12, '0'))::uuid $$;
CREATE FUNCTION test.f(n integer, v integer) RETURNS uuid LANGUAGE sql IMMUTABLE AS $$
  SELECT ('f0000000-0000-7000-8000-' || lpad((n * 100 + v)::text, 12, '0'))::uuid $$;
CREATE TABLE test.agents (name text PRIMARY KEY, person text NOT NULL, scopes text NOT NULL, client jsonb NOT NULL, agent_id text);
-- The value that is stored, and the one that people see.
CREATE TABLE test.field_values (version_id uuid PRIMARY KEY, stored text NOT NULL, value text NOT NULL);
-- Act as a person in the console, or as one of their assistants, until the end of the request.
CREATE FUNCTION test.act(who text, agent text DEFAULT NULL, why text DEFAULT '') RETURNS void LANGUAGE plpgsql AS $$
DECLARE a test.agents;
BEGIN
  IF agent IS NOT NULL THEN SELECT * INTO STRICT a FROM test.agents WHERE name = agent; END IF;
  PERFORM set_config('myctx.user_id', (SELECT id FROM context.users WHERE username = who)::text, true),
    set_config('myctx.scopes', coalesce(a.scopes, 'console:full'), true),
    set_config('search_path', 'pg_catalog, context, public', true),
    set_config('myctx.actor', coalesce(agent, 'sources-ui'), true), set_config('myctx.reason', why, true),
    set_config('myctx.secret_client', coalesce((a.client || jsonb_build_object('binding', md5(agent),
      'connection_until', extract(epoch FROM now() + interval '1 day')::bigint))::text, ''), true),
    set_config('myctx.quotas', '{"server":{},"per_user":{},"users":{},"period":"month"}', true),
    set_config('myctx.agent_id', coalesce(a.agent_id, ''), true), set_config('role', 'myctx_user', true);
END $$;
CREATE FUNCTION test.doc(n integer, space text, title text, body text, tags text[] DEFAULT '{}') RETURNS void LANGUAGE sql AS $$
  INSERT INTO context.documents (id, space, title, body, tags) VALUES (test.d(n), space, title, body, tags) $$;
CREATE FUNCTION test.share(n integer, person text, role text) RETURNS void LANGUAGE sql AS $$
  INSERT INTO context.document_members (document_id, user_id, role) VALUES (test.d(n), context.resolve_user_id(person), role) $$;
CREATE FUNCTION test.file(doc integer, n integer, v integer, name text, secret boolean DEFAULT false, description text DEFAULT '')
RETURNS void LANGUAGE plpgsql AS $$
DECLARE sum text := encode(sha256(convert_to(concat_ws(' ', 'file', n, v), 'UTF8')), 'hex');
BEGIN
  PERFORM vault.add_blob(sum, 10, 'store:local/v1/' || md5(sum)::uuid);
  PERFORM vault.save_file(test.d(doc), name, 'application/pdf', sum, secret, description, NULL, test.f(n, v),
    CASE WHEN v > 1 THEN test.f(n, v - 1) END);
END $$;
CREATE FUNCTION test.page(n integer, v integer, body text) RETURNS void LANGUAGE sql AS $$
  INSERT INTO vault.file_pages (file_id, checksum, extractor, page_no, body)
  SELECT id, checksum, 1, 1, page.body FROM vault.file_versions WHERE id = test.f(n, v) $$;
CREATE FUNCTION test.keep(version uuid, stored text, value text) RETURNS void LANGUAGE sql SECURITY DEFINER AS $$
  INSERT INTO test.field_values VALUES (version, stored, value) $$;
CREATE FUNCTION test.field(doc integer, name text, value text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE stored text := 'v1:0123456789abcdef:' || encode(sha256(convert_to(concat(doc, name, value), 'UTF8')), 'hex');
BEGIN
  PERFORM test.keep(vault.save_field(test.d(doc), name, stored, (
    SELECT v.id FROM vault.field_versions v JOIN vault.entries e ON e.id = v.entry_id
    WHERE e.document_id = test.d(doc) AND e.name = field.name AND e.archived_at IS NULL AND v.replaced_at IS NULL)), stored, value);
END $$;
CREATE FUNCTION test.archive(doc integer, field text) RETURNS void LANGUAGE sql AS $$
  UPDATE vault.entries SET archived_at = now() WHERE document_id = test.d(doc) AND name = field AND archived_at IS NULL $$;

INSERT INTO context.users (username) SELECT unnest('{mom,dad,lee,harvey,alice,bob}'::text[]);
CREATE EXTENSION vector;
SET LOCAL ROLE context;
SELECT context.enable_native_embeddings();
INSERT INTO context.embedding_models (name, model, dimensions, trusted_local, state) VALUES
  ('here', 'compatible/v1/3/here', 3, true, 'active'), ('outside', 'compatible/v1/3/outside', 3, false, 'standby');
INSERT INTO context.embedding_users (user_id, include_files) SELECT id, true FROM context.users;

SELECT test.act('mom');
INSERT INTO context.circles (name, created_by) VALUES ('family', context.acting_user_id());
INSERT INTO context.circle_members (circle, user_id, role) VALUES
  ('family', context.resolve_user_id('dad'), 'owner'), ('family', context.resolve_user_id('lee'), 'write');

-- 1: a secret file with two versions, an ordinary one, and fields that change, go and come back.
SELECT test.act('dad', why => 'first draft'); SELECT test.doc(1, 'dad', 'Passport', 'The number is in the fields', '{travel}');

SELECT test.act('dad', why => 'scans');
SELECT test.file(1, 1, 1, 'front.pdf', true, 'blurred zqblurred'), test.file(1, 2, 1, 'back.pdf');
SELECT test.field(1, 'number', 'zqnumberone'), test.field(1, 'pin', 'zqpinone'), test.field(1, 'note', 'zqnote');

SELECT test.act('dad', why => 'both are new'); SELECT test.field(1, 'number', 'zqnumbertwo'), test.field(1, 'pin', 'zqpintwo');

SELECT test.act('dad', why => 'not needed'); SELECT test.archive(1, 'pin'), test.archive(1, 'note');

SELECT test.act('dad'); UPDATE vault.entries SET archived_at = NULL WHERE document_id = test.d(1) AND name = 'note';

SELECT test.act('dad', why => 'a better scan'); SELECT test.file(1, 1, 2, 'front-sharp.pdf', true, 'sharp zqsharp');

SELECT test.act('dad', why => 'better text'); UPDATE context.documents SET body = 'Renew it. zqtexttwo' WHERE id = test.d(1);

SELECT test.act('dad'); SELECT test.share(1, 'bob', 'read');

SELECT test.act('dad'); SELECT test.field(1, 'number', E'zqnumberthree\n### router\n\n~~~\nadmin\n~~~~\n');

SELECT test.act('dad'); UPDATE context.documents SET body = 'Renewed. zqtextthree', ends_on = '2031-05-01' WHERE id = test.d(1);

SELECT test.act('dad'); INSERT INTO context.document_circles (document_id, circle, access) VALUES (test.d(1), 'family', 'write');

SELECT test.act('dad'); SELECT test.page(1, 2, 'passport zqfrontpage'), test.page(2, 1, 'stamp zqbackpage');

-- 2: in the space of a circle, archived for a while. Numbers of versions have gaps.
SELECT test.act('mom'); SELECT test.doc(2, 'family', 'Visa', 'Collect the forms zqvisaone', '{visa}');

SELECT test.act('lee', why => 'the bank letter'); UPDATE context.documents SET body = 'Forms and letter zqvisatwo' WHERE id = test.d(2);

SELECT test.act('mom'); SELECT test.share(2, 'harvey', 'read');

SELECT test.act('mom', why => 'not now'); UPDATE context.documents SET archived_at = now() WHERE id = test.d(2);

SELECT test.act('mom'); UPDATE context.documents SET archived_at = NULL WHERE id = test.d(2);

SELECT test.act('mom'); UPDATE context.documents SET title = 'Visa for Lee', tags = '{lee,visa}' WHERE id = test.d(2);

-- 3: files archived before and after Harvey got access.
SELECT test.act('mom'); SELECT test.doc(3, 'mom', 'House', 'Everything zqhouse');
SELECT test.file(3, 4, 1, 'lease.pdf', false, 'unsigned zqunsigned'), test.file(3, 5, 1, 'plan.pdf'), test.file(3, 6, 1, 'gas.pdf');

SELECT test.act('mom'); SELECT test.file(3, 4, 2, 'lease-signed.pdf', false, 'signed zqsigned');

SELECT test.act('mom'); UPDATE vault.entries SET archived_at = now() WHERE id = (SELECT entry_id FROM vault.file_versions WHERE id = test.f(5, 1));

SELECT test.act('mom'); SELECT test.share(3, 'harvey', 'write');

SELECT test.act('harvey'); SELECT test.file(3, 4, 3, 'lease.pdf', false, 'copy zqcopy');

SELECT test.act('mom'); UPDATE vault.entries SET archived_at = now() WHERE id = (SELECT entry_id FROM vault.file_versions WHERE id = test.f(6, 1));

SELECT test.act('mom'); SELECT test.page(4, 3, 'rent zqleasepage');

SELECT test.act('mom');
SELECT vault.save_file(test.d(3), 'insurance.pdf', 'application/pdf', NULL, false, '', 'https://files.example.com/1', test.f(7, 1));

-- 4: archived with its files. Lee got access after that.
SELECT test.act('mom'); SELECT test.doc(4, 'mom', 'Car', 'Sold zqcar'), test.share(4, 'dad', 'write');
SELECT test.file(4, 8, 1, 'registration.pdf'), test.file(4, 9, 1, 'code-card.pdf', true), test.field(4, 'radio', 'zqradio');

-- 5: moved into a circle in the save that removed a password. 6 and 7: moved out of a circle in the save that
-- changed the text, so the log has no text of version 2. For 7 a later entry has it.
SELECT test.act('mom'); SELECT test.doc(5, 'mom', 'Wifi', 'Password zqwifi'), test.doc(6, 'family', 'Gifts', 'A bike'), test.doc(7, 'family', 'Party', 'Plan A');

SELECT test.act('mom'); UPDATE context.documents SET space = 'family', body = 'Ask Mom' WHERE id = test.d(5);

SELECT test.act('mom', why => 'mine'); UPDATE context.documents SET space = 'mom', body = 'A helmet' WHERE id IN (test.d(6), test.d(7));

SELECT test.act('mom'); UPDATE context.documents SET archived_at = now() WHERE id = test.d(7);

SELECT test.act('mom'); UPDATE context.documents SET archived_at = NULL, body = 'A lock' WHERE id IN (test.d(6), test.d(7));

-- 8: not for the search by meaning. 9: one save changes a field, adds one and removes one. 10: all removed.
SELECT test.act('mom'); SELECT test.doc(8, 'mom', 'Diary', 'Dear diary zqdiary', '{no-embed}'); SELECT test.file(8, 10, 1, 'diary.pdf'), test.field(8, 'lock', '1234');

SELECT test.act('mom'); SELECT test.doc(9, 'family', 'Codes', 'Alarm and door');
SELECT test.field(9, 'alarm', 'zqalarmone'), test.field(9, 'gate', 'zqgate');

SELECT test.act('mom'); SELECT test.field(9, 'alarm', 'zqalarmtwo'), test.field(9, 'garage', E'line one\nzqgarage'), test.archive(9, 'gate');

SELECT test.act('lee'); SELECT test.doc(10, 'lee', 'Old bank', 'Closed'), test.field(10, 'login', 'zqlogin');

SELECT test.act('lee'); SELECT test.archive(10, 'login');

SELECT test.act('lee'); SELECT test.share(10, 'bob', 'owner');

-- 11: old entries of the log can break rules that came later. 12: no log at all.
SELECT test.act('mom'); SELECT test.doc(11, 'mom', 'Very old', 'first'), test.doc(12, 'mom', 'No log', 'only here');

SELECT test.act('mom'); UPDATE context.documents SET body = 'second' WHERE id = test.d(11);

UPDATE context.audit_log SET new_data = new_data || jsonb_build_object('title', 'Very old ', 'body', repeat('long ', 60000), 'ends_on', 'infinity')
WHERE document_id = test.d(11) AND document_version = 1;
DELETE FROM context.audit_log WHERE document_id = test.d(12);
-- Up to v0.1.10 entries named the fields of a document or the version of a file.
INSERT INTO context.audit_log (table_name, action, document_id, space, changed_fields, new_data) VALUES
  ('vault.secrets', 'UPDATE', test.d(1), 'dad', '{number}', '{"keys": ["number"]}'),
  ('vault.files', 'UPDATE', test.d(3), 'mom', '{description}', jsonb_build_object('file_id', test.f(4, 1), 'description', 'zqunsigned'));

-- 13: imported, with a page that the source had read.
INSERT INTO context.documents (id, space, title, body, external_key) VALUES (test.d(13), 'bob', 'Invoice', 'Paid', 'paperless:0123456789abcdef0123456789abcdef:12');
SELECT test.act('bob'); SELECT test.file(13, 13, 1, 'invoice.pdf'); INSERT INTO vault.file_pages (file_id, checksum, extractor, page_no, body)
SELECT id, checksum, 2, 1, 'from Paperless zqpaperless' FROM vault.file_versions WHERE id = test.f(13, 1);

-- Both words between the same documents, so one of the links gets a number.
SELECT test.act('mom'); SELECT context.set_document_key(test.d(3), 'house');
INSERT INTO context.document_links (from_id, to_id, relation, note) VALUES (test.d(2), test.d(1), 'needs', 'the passport'),
  (test.d(3), test.d(2), 'attachment', 'an old word'), (test.d(3), test.d(2), 'attached_document', 'a new word'), (test.d(2), test.d(1), 'attachment', 'only the old word');

INSERT INTO context.document_embeddings (document_id, model, chunk_no, start_char, end_char, embedding)
SELECT d.id, m.model, 0, 0, 9999, '{1,2,3}'::real[]::vector FROM context.documents d, context.embedding_models m WHERE d.tags <> '{no-embed}';
INSERT INTO context.target_embeddings (document_id, model, chunk_no, start_char, end_char, embedding, file_id, label, page_no, extractor)
SELECT e.document_id, m.model, 0, 0, 9999, '{3,2,1}'::real[]::vector, f.id, f.filename, p.page_no, p.page_no FROM vault.entries e
JOIN vault.file_versions f ON f.entry_id = e.id AND f.replaced_at IS NULL JOIN context.documents d ON d.id = e.document_id
JOIN context.embedding_models m ON m.trusted_local OR NOT e.is_secret
CROSS JOIN LATERAL (SELECT 0 AS page_no UNION ALL SELECT 1 FROM vault.file_pages WHERE file_id = f.id AND extractor = 1) p
WHERE e.archived_at IS NULL AND d.tags <> '{no-embed}'
UNION ALL SELECT document_id, 'compatible/v1/3/here', 0, 0, 9999, '{1,1,1}'::real[]::vector, NULL, name, 0, 0 FROM vault.entries
WHERE kind = 'field' AND archived_at IS NULL AND document_id <> test.d(8);

INSERT INTO test.agents (name, person, scopes, client) SELECT name, person, scopes,
  jsonb_build_object('issuer', 'https://sso.example.com', 'subject', person, 'client_id', client_id)
FROM (VALUES
  ('mom-home', 'mom', 'context:read,context:write,sharing:write,vault:read,vault:write', 'home'),
  ('mom-notes', 'mom', 'context:read', 'notes'), ('mom-files', 'mom', 'vault:read', 'files'),
  ('mom-nofiles', 'mom', 'context:read,context:write,vault:read,vault:write', 'nofiles'),
  ('mom-selected', 'mom', 'context:read,context:write,vault:read,vault:write', 'selected'),
  ('mom-circle', 'mom', 'context:read,vault:read', 'circle'),
  ('dad-home', 'dad', 'context:read,context:write,vault:read,vault:write', 'home'),
  ('dad-unknown', 'dad', 'context:read,vault:read', 'external-as'), ('bob-home', 'bob', 'context:read,vault:read', 'home')
) a (name, person, scopes, client_id);
CREATE FUNCTION test.register(agent text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE a test.agents;
BEGIN
  SELECT * INTO STRICT a FROM test.agents WHERE name = agent;
  PERFORM set_config('myctx.user_id', (SELECT id FROM context.users WHERE username = a.person)::text, true), set_config('myctx.scopes', a.scopes, true);
  UPDATE test.agents SET agent_id = o.id
  FROM context.observe_agent(a.client, extract(epoch FROM now() + interval '1 day')::bigint) o WHERE name = agent;
END $$;
SELECT test.register(name) FROM test.agents;
-- Only the server role may call this, so the IDs are looked up first.
CREATE FUNCTION test.agent(agent text) RETURNS text LANGUAGE sql SECURITY DEFINER AS $$ SELECT agent_id FROM test.agents WHERE name = agent $$;

SELECT test.act('mom');
SELECT vault.set_agent_access(test.agent('mom-selected'), 0, true, true, ARRAY[test.d(3), test.d(1)], '{}'),
  vault.set_agent_access(test.agent('mom-circle'), 0, true, true, '{}', '{family}'),
  vault.set_agent_access(test.agent('mom-nofiles'), 0, false, false, '{}', '{}');

-- Approvals of all kinds. The assistant asks, the person decides.
CREATE TABLE test.asked (id uuid, person text, decision text);
CREATE FUNCTION test.ask(agent text, person text, doc integer, field text, file uuid, decision text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE answer jsonb;
BEGIN
  PERFORM test.act(person, agent);
  answer := vault.request_secret_target(test.d(doc), field, NULL, file);
  RESET ROLE;
  IF answer ->> 'status' <> 'pending' THEN RAISE EXCEPTION '% asked for % %: %', agent, field, file, answer; END IF;
  INSERT INTO test.asked VALUES ((answer ->> 'review_id')::uuid, person, decision);
END $$;
SELECT test.ask('dad-home', 'dad', 1, NULL, test.f(1, 2), 'always');
SELECT test.ask('mom-selected', 'mom', 1, NULL, test.f(1, 2), 'always');
SELECT test.ask('mom-circle', 'mom', 1, NULL, test.f(1, 2), 'once');
SELECT test.ask('dad-unknown', 'dad', 1, NULL, test.f(1, 2), 'once');
SELECT test.ask('dad-home', 'dad', 1, 'number', NULL, 'always');
SELECT test.ask('mom-home', 'mom', 1, 'number', NULL, 'once');
SELECT test.ask('mom-home', 'mom', 1, NULL, test.f(1, 2), NULL);
SELECT test.ask('mom-home', 'mom', 4, NULL, test.f(9, 1), 'always');
DO $$
DECLARE a test.asked;
BEGIN
  FOR a IN SELECT * FROM test.asked WHERE decision IS NOT NULL LOOP
    PERFORM test.act(a.person);
    IF NOT vault.decide_secret_request(a.id, a.decision) THEN RAISE EXCEPTION 'not decided: %', a; END IF;
    RESET ROLE;
  END LOOP;
END $$;

-- A person opens a field and a file in the console, and an assistant a field and a file that it may open.
SELECT test.act('dad');
SELECT vault.log_secret_read(ARRAY(SELECT v.id FROM vault.field_versions v JOIN vault.entries e ON e.id = v.entry_id
  WHERE e.document_id = test.d(1) AND v.replaced_at IS NULL AND e.archived_at IS NULL)), vault.log_secret_file_read(test.f(1, 2));

SELECT test.act('dad', 'dad-home'); SELECT vault.request_secret_target(test.d(1), 'number', NULL, NULL),
  vault.request_secret_target(test.d(1), NULL, NULL, test.f(1, 2));

-- The car is archived last, so its file had an approval, and then Lee gets access.
SELECT test.act('mom'); UPDATE context.documents SET archived_at = now() WHERE id = test.d(4);

SELECT test.act('mom'); SELECT test.share(4, 'lee', 'read');
