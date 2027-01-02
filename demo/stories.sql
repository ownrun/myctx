-- preview/run.sh starts psql in the directory containing the sample policy.
\set policy_pdf `base64 < home-policy.pdf`
SELECT set_config('demo.policy_pdf', :'policy_pdf', true) IS NOT NULL AS loaded \gset
INSERT INTO context.blobs (sha256, size_bytes, data)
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
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id', mom::text, true);
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM set_config('myctx.actor', 'demo-client-a', true);

  -- 1. Two actors use the same account. The second searches without the part number.
  filter_note := context.add_record('document', 'demo_mom', 'Kitchen filter test',
    'The kitchen sink uses a Blue Creek BC-42 cartridge.');

  PERFORM set_config('myctx.actor', 'demo-client-b', true);
  SELECT i.body INTO STRICT answer
  FROM context.search('kitchen filter') s JOIN context.active_documents i ON i.id = s.id
  WHERE i.id = filter_note;
  RAISE NOTICE '1. Kitchen filter test -> %', answer;

  -- 2. Create the household first, then add the policy note.
  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES ('demo_home', 'Household', true);
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('demo_home', dad, 'owner');
  policy := context.add_record('document', 'demo_home', 'Home insurance', 'Example Mutual. Renewal is October 1.');
  policy_file := context.add_record('file', 'demo_home', 'home-policy.pdf', p_mime => 'application/pdf',
    p_checksum => encode(sha256(decode(current_setting('demo.policy_pdf'), 'base64')), 'hex'), p_attach_to => policy);

  PERFORM set_config('myctx.user_id', dad::text, true);
  IF NOT EXISTS (SELECT FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum
                 WHERE f.record_id = policy_file AND substring(b.data FOR 5) = convert_to('%PDF-', 'UTF8')) THEN
    RAISE EXCEPTION 'Dad cannot read the policy PDF';
  END IF;
  PERFORM set_config('myctx.user_id', lee::text, true);
  IF EXISTS (SELECT FROM context.records WHERE id = policy_file) THEN
    RAISE EXCEPTION 'Lee can find the household PDF';
  END IF;
  PERFORM set_config('myctx.user_id', dad::text, true);
  SELECT body INTO STRICT answer FROM context.record_texts WHERE record_id = policy;
  IF EXISTS (SELECT FROM context.records WHERE id = filter_note) THEN
    RAISE EXCEPTION 'Dad can see the private filter note';
  END IF;
  RAISE NOTICE '2. Dad can read the PDF. Lee cannot. Home insurance -> % No private filter note.', answer;

  -- 3. Harvey can trace the decision. Lee joins after the final edit.
  PERFORM set_config('myctx.user_id', harvey::text, true);
  INSERT INTO context.circles (name, description) VALUES ('demo_billing', 'Billing');
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('demo_billing', gilbert, 'write');
  ticket := context.add_record('document', 'demo_billing', 'EXP-42', 'Rename id to invoice_id.');
  email := context.add_record('document', 'demo_harvey', 'Customer email', 'Can we test the next export?');
  INSERT INTO context.record_links (from_id, to_id, relation)
  VALUES (email, ticket, 'evidence_for');

  PERFORM set_config('myctx.user_id', gilbert::text, true);
  PERFORM context.save_record(ticket, 1, NULL, NULL, p_body => 'The old importer needs id.');

  PERFORM set_config('myctx.user_id', harvey::text, true);
  PERFORM context.save_record(ticket, 2, NULL, NULL, p_body => 'Keep both until EXP-57 ships.');
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('demo_billing', lee, 'read');

  SELECT array_agg(body ORDER BY version) INTO revisions
  FROM context.record_versions WHERE record_id = ticket;
  IF revisions IS DISTINCT FROM ARRAY[
    'Rename id to invoice_id.', 'The old importer needs id.', 'Keep both until EXP-57 ships.'
  ] THEN
    RAISE EXCEPTION 'Unexpected EXP-42 history for Harvey: %', revisions;
  END IF;

  PERFORM set_config('myctx.user_id', lee::text, true);
  SELECT body INTO STRICT answer FROM context.record_texts WHERE record_id = ticket;
  IF answer IS DISTINCT FROM revisions[3] THEN
    RAISE EXCEPTION 'Lee cannot read the current EXP-42 decision';
  END IF;
  IF EXISTS (SELECT FROM context.record_versions WHERE record_id = ticket AND replaced_at IS NOT NULL) THEN
    RAISE EXCEPTION 'Lee can see EXP-42 history from before joining Billing';
  END IF;
  IF EXISTS (SELECT FROM context.records WHERE id = email)
     OR EXISTS (SELECT FROM context.record_links WHERE to_id = ticket) THEN
    RAISE EXCEPTION 'Lee can see private evidence';
  END IF;
  RAISE NOTICE '3. Lee sees EXP-42 -> % No earlier drafts, customer email or link.', answer;

  -- 4. A translated alias works without a provider and follows record access.
  PERFORM set_config('myctx.user_id', mom::text, true);
  IF EXISTS (SELECT FROM context.search('滤芯') WHERE id = filter_note) THEN
    RAISE EXCEPTION 'Unexpected match before adding the alias';
  END IF;
  PERFORM context.save_record(filter_note, 1, NULL, NULL, p_aliases => ARRAY['滤芯']);
  SELECT title INTO STRICT answer FROM context.search('滤芯') WHERE id = filter_note;
  PERFORM set_config('myctx.user_id', dad::text, true);
  IF EXISTS (SELECT FROM context.search('滤芯') WHERE id = filter_note) THEN
    RAISE EXCEPTION 'Dad found a private record through its alias';
  END IF;
  RAISE NOTICE '4. Mom finds % by its Chinese alias. Dad gets no match.', answer;
END
$demo$;
