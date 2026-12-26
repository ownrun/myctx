-- Both runners start psql in the directory containing the sample policy.
\set policy_pdf `base64 < home-policy.pdf`
SELECT set_config('demo.policy_pdf', :'policy_pdf', true) IS NOT NULL AS loaded \gset
INSERT INTO vault.blobs (sha256, size_bytes, data)
SELECT encode(sha256(pdf), 'hex'), octet_length(pdf), pdf
FROM decode(:'policy_pdf', 'base64') pdf;

INSERT INTO context.users (username, display_name, enabled) VALUES
  ('demo_mom', 'Mom', true),
  ('demo_dad', 'Dad', true),
  ('demo_harvey', 'Harvey', true),
  ('demo_gilbert', 'Gilbert', true),
  ('demo_lee', 'Lee', true);

DO $demo$
DECLARE
  mom uuid := context.resolve_user_id('demo_mom');
  dad uuid := context.resolve_user_id('demo_dad');
  harvey uuid := context.resolve_user_id('demo_harvey');
  gilbert uuid := context.resolve_user_id('demo_gilbert');
  lee uuid := context.resolve_user_id('demo_lee');
  filter_note uuid;
  policy uuid;
  policy_file uuid;
  ticket uuid;
  email uuid;
  answer text;
  revisions text[];
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id', mom::text, true);
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM set_config('myctx.actor', 'demo-client-a', true);

  -- 1. Two actors use the same account. The second searches without the part number.
  INSERT INTO context.documents (space, title, body)
  VALUES ('demo_mom', 'Kitchen filter test', 'The kitchen sink uses a Blue Creek BC-42 cartridge.')
  RETURNING id INTO filter_note;

  PERFORM set_config('myctx.actor', 'demo-client-b', true);
  SELECT i.body INTO STRICT answer
  FROM context.search('kitchen filter') s JOIN context.documents i ON i.id = s.id
  WHERE i.id = filter_note;
  RAISE NOTICE '1. Kitchen filter test -> %', answer;

  -- 2. Create the household first, then add the policy note.
  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES ('demo_home', 'Household', true);
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('demo_home', dad, 'owner');
  INSERT INTO context.documents (space, title, body)
  VALUES ('demo_home', 'Home insurance', 'Example Mutual. Renewal is October 1.')
  RETURNING id INTO policy;

  SET LOCAL ROLE myctx_user;
  INSERT INTO vault.files (document_id, filename, mime_type, checksum)
  VALUES (policy, 'home-policy.pdf', 'application/pdf',
    encode(sha256(decode(current_setting('demo.policy_pdf'), 'base64')), 'hex'))
  RETURNING id INTO policy_file;

  PERFORM set_config('myctx.user_id', dad::text, true);
  IF NOT EXISTS (SELECT FROM vault.files f JOIN vault.blobs b ON b.sha256 = f.blob_sha256
                 WHERE f.id = policy_file AND substring(b.data FOR 5) = convert_to('%PDF-', 'UTF8')) THEN
    RAISE EXCEPTION 'Dad cannot read the policy PDF';
  END IF;
  PERFORM set_config('myctx.user_id', lee::text, true);
  IF EXISTS (SELECT FROM vault.files WHERE id = policy_file) THEN
    RAISE EXCEPTION 'Lee can read the household PDF';
  END IF;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id', dad::text, true);
  SELECT body INTO STRICT answer FROM context.documents WHERE id = policy;
  IF EXISTS (SELECT FROM context.documents WHERE id = filter_note) THEN
    RAISE EXCEPTION 'Dad can see the private filter note';
  END IF;
  RAISE NOTICE '2. Dad can read the PDF. Lee cannot. Home insurance -> % No private filter note.', answer;

  -- 3. Harvey can trace the decision. Lee joins after the final edit.
  PERFORM set_config('myctx.user_id', harvey::text, true);
  INSERT INTO context.circles (name, description) VALUES ('demo_billing', 'Billing');
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('demo_billing', gilbert, 'write');
  INSERT INTO context.documents (space, title, body)
  VALUES ('demo_billing', 'EXP-42', 'Rename id to invoice_id.')
  RETURNING id INTO ticket;
  INSERT INTO context.documents (space, title, body)
  VALUES ('demo_harvey', 'Customer email', 'Can we test the next export?')
  RETURNING id INTO email;
  INSERT INTO context.document_links (from_id, to_id, relation)
  VALUES (email, ticket, 'evidence_for');

  PERFORM set_config('myctx.user_id', gilbert::text, true);
  UPDATE context.documents SET body = 'The old importer needs id.'
  WHERE id = ticket AND version = 1;

  PERFORM set_config('myctx.user_id', harvey::text, true);
  UPDATE context.documents SET body = 'Keep both until EXP-57 ships.'
  WHERE id = ticket AND version = 2;
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('demo_billing', lee, 'read');

  SELECT array_agg(body ORDER BY version) INTO revisions
  FROM context.document_versions WHERE document_id = ticket;
  IF revisions IS DISTINCT FROM ARRAY[
    'Rename id to invoice_id.', 'The old importer needs id.', 'Keep both until EXP-57 ships.'
  ] THEN
    RAISE EXCEPTION 'Unexpected EXP-42 history for Harvey: %', revisions;
  END IF;

  PERFORM set_config('myctx.user_id', lee::text, true);
  SELECT body INTO STRICT answer FROM context.documents WHERE id = ticket;
  IF answer IS DISTINCT FROM revisions[3] THEN
    RAISE EXCEPTION 'Lee cannot read the current EXP-42 decision';
  END IF;
  IF EXISTS (SELECT FROM context.document_versions WHERE document_id = ticket) THEN
    RAISE EXCEPTION 'Lee can see EXP-42 history from before joining Billing';
  END IF;
  IF EXISTS (SELECT FROM context.documents WHERE id = email)
     OR EXISTS (SELECT FROM context.document_links WHERE to_id = ticket) THEN
    RAISE EXCEPTION 'Lee can see private evidence';
  END IF;
  RAISE NOTICE '3. Lee sees EXP-42 -> % No earlier drafts, customer email or link.', answer;

  -- 4. A translated alias works without a provider and follows record access.
  PERFORM set_config('myctx.user_id', mom::text, true);
  IF EXISTS (SELECT FROM context.search('滤芯') WHERE id = filter_note) THEN
    RAISE EXCEPTION 'Unexpected match before adding the alias';
  END IF;
  UPDATE context.documents SET search_aliases = ARRAY['滤芯'] WHERE id = filter_note;
  SELECT title INTO STRICT answer FROM context.search('滤芯') WHERE id = filter_note;
  PERFORM set_config('myctx.user_id', dad::text, true);
  IF EXISTS (SELECT FROM context.search('滤芯') WHERE id = filter_note) THEN
    RAISE EXCEPTION 'Dad found a private record through its alias';
  END IF;
  RAISE NOTICE '4. Mom finds % by its Chinese alias. Dad gets no match.', answer;
END
$demo$;
