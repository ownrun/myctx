-- What the assistants of a person did: one entry for each call, and only for that person in the console.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('aa_mom'), ('aa_dad'), ('aa_lee');

CREATE FUNCTION pg_temp.why(p_reason text) RETURNS void
LANGUAGE sql AS $$ SELECT set_config('myctx.reason', p_reason, true) $$;
CREATE FUNCTION pg_temp.titles(p_records jsonb) RETURNS text
LANGUAGE sql AS $$
  SELECT string_agg(concat_ws(' v', coalesce(r ->> 'title', '?'), r ->> 'version') || CASE WHEN (r ->> 'in_trash')::boolean THEN ' (trash)' ELSE '' END, ', ')
  FROM jsonb_array_elements(p_records) r
$$;
-- The latest entries in one line each.
CREATE FUNCTION pg_temp.list(
  p_limit integer DEFAULT 1, p_agent text DEFAULT null, p_access_only boolean DEFAULT false
) RETURNS text
LANGUAGE sql AS $$
  SELECT string_agg(concat_ws(' | ', agent_name, action, pg_temp.titles(records), 'circle ' || circle, 'member ' || member,
    relation || ' ' || pg_temp.titles(jsonb_build_array(other)), 'was ' || was, 'became ' || became, changed::text,
    (SELECT string_agg(concat_ws(' ', 'then', e ->> 'action', pg_temp.titles(e -> 'records'), e ->> 'member', e ->> 'circle', e ->> 'became',
      (e ->> 'relation') || ' ' || pg_temp.titles(jsonb_build_array(e -> 'other'))), ' | ')
      FROM jsonb_array_elements(effects) e),
    'why ' || reason, CASE WHEN allowed THEN 'allowed' END), E'\n')
  FROM context.assistant_actions(p_agent, p_access_only, p_limit => p_limit)
$$;
-- The records of the latest entry that can come back with one click.
CREATE FUNCTION pg_temp.can_come_back() RETURNS text
LANGUAGE sql AS $$
  SELECT string_agg(r.title || CASE r.revision WHEN (x ->> 'restore_revision')::integer THEN '' ELSE ' of an older revision' END, ', ' ORDER BY r.title)
  FROM context.assistant_actions(p_limit => 1) a, jsonb_array_elements(a.records) x
  JOIN context.records r ON r.id = (x ->> 'id')::uuid
  WHERE x ->> 'restore_revision' IS NOT NULL
$$;
-- The assistant asks, and the person allows or denies it.
CREATE FUNCTION pg_temp.click(
  p_user uuid, p_action jsonb, p_records uuid[], p_circle text DEFAULT null, p_allow boolean DEFAULT true
) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
  asked uuid;
BEGIN
  PERFORM pg_temp.assistant(p_user, 'bot');
  SELECT request_id INTO STRICT asked FROM context.ask_action(p_action || jsonb_build_object('ids', p_records), p_records, p_circle, 'To help');
  PERFORM pg_temp.console(p_user);
  PERFORM pg_temp.same('the person answers', (context.answer_request(asked, p_allow) IS NOT NULL)::text, 'true');
END;
$$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('aa_mom');
  dad uuid := context.resolve_user_id('aa_dad');
  doc uuid; visa uuid; scan uuid; dads uuid; bank uuid; menu uuid; bill uuid; soup uuid; hidden uuid;
  bot text;
  last_call uuid;
  n bigint;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(dad);
  dads := context.add_record('document', 'aa_dad', 'Tickets');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (dads, mom, 'write');
  PERFORM pg_temp.console(mom);
  INSERT INTO context.circles (name) VALUES ('aa_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('aa_home', dad, 'owner');
  doc := context.add_record('document', 'aa_mom', 'Plan', 'Day 1');
  PERFORM pg_temp.same('what the person did', pg_temp.list(), NULL);

  -- Records.
  PERFORM pg_temp.assistant(mom, 'bot'), pg_temp.why('For the trip');
  bot := current_setting('myctx.agent_id');
  visa := context.add_record('document', 'aa_mom', 'Visa');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('create', pg_temp.list(), 'bot | create | Visa | became aa_mom | why For the trip');
  PERFORM pg_temp.assistant(mom, 'bot'), pg_temp.why('');
  scan := context.add_record('document', 'aa_home', 'Scan');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('create in a circle', pg_temp.list(5, p_access_only => true), 'bot | create | Scan | became aa_home');
  PERFORM pg_temp.assistant(mom, 'bot'), pg_temp.why('New dates');
  PERFORM pg_temp.save(doc, 'Travel plan', 'Day 2');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('update', pg_temp.list(), 'bot | update | Travel plan | {body,title} | why New dates');
  PERFORM pg_temp.assistant(mom, 'bot'), pg_temp.why('It was wrong');
  PERFORM context.restore_version(doc, 2, v.version_id) FROM context.earlier_version(doc, 1) v;
  -- An edit of another record in the same transaction is an edit.
  PERFORM pg_temp.save(visa, p_prefix => 'Trips');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('restore_version', pg_temp.list(), 'bot | restore_version | Plan | then update Visa | why It was wrong');
  PERFORM pg_temp.assistant(mom, 'bot'), pg_temp.why('');
  PERFORM pg_temp.save(visa, p_tags => '{trip}', p_prefix => 'Travel');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('tags and prefix', pg_temp.list(), 'bot | update | Visa | {prefix,tags}');
  -- No entry for what is not in the list.
  PERFORM pg_temp.assistant(mom, 'bot');
  PERFORM pg_temp.save(visa, p_aliases => '{passport}');
  RESET ROLE;
  UPDATE context.records SET external_key = 'email:' || repeat('0', 32) || ':1' WHERE id = visa;
  PERFORM context.log_change(visa, 'READ', '{}');
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('aliases, key and read', pg_temp.list(), 'bot | update | Visa | {prefix,tags}');

  -- Several records in one call, and what can come back.
  PERFORM pg_temp.assistant(mom, 'bot'), pg_temp.why('Old');
  UPDATE context.records SET archived_at = now() WHERE id IN (doc, visa);
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('archive', (SELECT concat_ws(' ', action, jsonb_array_length(records), reason) FROM context.assistant_actions(p_limit => 1)), 'archive 2 Old');
  PERFORM pg_temp.same('both can come back', pg_temp.can_come_back(), 'Plan, Visa');
  UPDATE context.records SET archived_at = NULL WHERE id = doc;
  PERFORM pg_temp.same('one is back already', pg_temp.can_come_back(), 'Visa');
  UPDATE context.records SET archived_at = NULL WHERE id = visa;
  UPDATE context.records SET archived_at = now() WHERE id = visa;
  PERFORM pg_temp.same('the person archived the other one again', pg_temp.can_come_back(), NULL);
  PERFORM pg_temp.assistant(mom, 'bot'), pg_temp.why('');
  UPDATE context.records SET archived_at = NULL WHERE id = visa;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('restore', pg_temp.list(p_access_only => true), 'bot | restore | Visa');

  -- Sharing.
  PERFORM pg_temp.assistant(mom, 'bot'), pg_temp.why('He asked');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (doc, dad, 'read'), (visa, dad, 'read');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('share', pg_temp.list(p_access_only => true), 'bot | share | Plan, Visa | member aa_dad | became read | why He asked');
  PERFORM pg_temp.assistant(mom, 'bot'), pg_temp.why('');
  UPDATE context.record_members SET role = 'write' WHERE record_id = doc AND user_id = dad;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('set_role', pg_temp.list(p_access_only => true), 'bot | set_role | Plan | member aa_dad | was read | became write');
  PERFORM pg_temp.assistant(mom, 'bot');
  DELETE FROM context.record_members WHERE record_id = doc AND user_id = dad;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('unshare', pg_temp.list(p_access_only => true), 'bot | unshare | Plan | member aa_dad | was write');
  PERFORM pg_temp.assistant(mom, 'bot');
  UPDATE context.records SET space = 'aa_mom' WHERE id = scan;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('move', pg_temp.list(p_access_only => true), 'bot | move | Scan | was aa_home | became aa_mom');
  PERFORM pg_temp.assistant(mom, 'bot');
  INSERT INTO context.record_circles (record_id, circle, access) VALUES (scan, 'aa_home', 'read');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('share with a circle', pg_temp.list(p_access_only => true), 'bot | share | Scan | circle aa_home | became read');
  PERFORM pg_temp.assistant(mom, 'bot');
  PERFORM pg_temp.sensitive(visa);
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('mark_sensitive', pg_temp.list(p_access_only => true), 'bot | mark_sensitive | Visa');

  -- Links. The filter for access leaves them out.
  PERFORM pg_temp.assistant(mom, 'bot');
  INSERT INTO context.record_links (from_id, to_id, relation, note) VALUES (doc, scan, 'needs', 'zqnote');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('link', pg_temp.list(), 'bot | link | Plan | needs Scan');
  PERFORM pg_temp.same('link and access', pg_temp.list(p_access_only => true), 'bot | mark_sensitive | Visa');
  PERFORM pg_temp.assistant(mom, 'bot');
  UPDATE context.record_links SET note = 'zqother' WHERE from_id = doc;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('the note of a link', pg_temp.list(), 'bot | link | Plan | needs Scan | {note}');
  PERFORM pg_temp.assistant(mom, 'bot');
  DELETE FROM context.record_links WHERE from_id = doc;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('unlink', pg_temp.list(), 'bot | unlink | Plan | needs Scan');

  -- Circles.
  PERFORM pg_temp.assistant(mom, 'bot');
  INSERT INTO context.circles (name) VALUES ('aa_trip');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('a new circle', pg_temp.list(p_access_only => true), 'bot | create | circle aa_trip');
  PERFORM pg_temp.assistant(mom, 'bot');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('aa_trip', dad, 'read');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('add_member', pg_temp.list(p_access_only => true), 'bot | add_member | circle aa_trip | member aa_dad | became read');
  PERFORM pg_temp.assistant(mom, 'bot');
  UPDATE context.circle_members SET role = 'write' WHERE circle = 'aa_trip' AND user_id = dad;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('circle role', pg_temp.list(p_access_only => true), 'bot | set_role | circle aa_trip | member aa_dad | was read | became write');
  PERFORM pg_temp.assistant(mom, 'bot');
  UPDATE context.circles SET description = 'The trip' WHERE name = 'aa_trip';
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('circle update', pg_temp.list(p_access_only => true), 'bot | update | circle aa_trip | {description}');
  PERFORM pg_temp.assistant(mom, 'bot');
  UPDATE context.circles SET archived_at = now() WHERE name = 'aa_trip';
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('circle archive', pg_temp.list(p_access_only => true), 'bot | archive | circle aa_trip');

  -- A click: the entry names the assistant that asked, and the change keeps the rights of the person.
  UPDATE context.circles SET auto_co_own = true WHERE name = 'aa_home';
  PERFORM pg_temp.click(mom, '{"do":"move","space":"aa_home"}', ARRAY[doc], 'aa_home');
  UPDATE context.records SET space = 'aa_home' WHERE id = doc;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('a click', pg_temp.list(p_access_only => true),
    'bot | move | Plan | was aa_mom | became aa_home | then share Plan aa_dad owner | why To help | allowed');
  menu := context.add_record('document', 'aa_mom', 'Menu');
  PERFORM pg_temp.click(mom, '{"do":"share"}', ARRAY[menu], 'aa_home');
  INSERT INTO context.record_circles (record_id, circle, access) VALUES (menu, 'aa_home', 'write');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('new owners', pg_temp.list(p_access_only => true),
    'bot | share | Menu | circle aa_home | became write | then share Menu aa_dad owner | why To help | allowed');
  -- What came with a new record: its link and its circle.
  PERFORM pg_temp.assistant(mom, 'bot'), pg_temp.why('');
  bill := context.add_record('document', 'aa_mom', 'Bill');
  INSERT INTO context.record_links (from_id, to_id, relation) VALUES (menu, bill, 'needs');
  INSERT INTO context.record_circles (record_id, circle, access) VALUES (bill, 'aa_home', 'read');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('a new record with a link', pg_temp.list(),
    'bot | create | Bill | became aa_mom | then link Menu needs Bill | then share Bill aa_home read');
  -- One earlier version. The record itself is not in the trash.
  PERFORM pg_temp.save(menu, p_body => 'Soup');
  PERFORM pg_temp.click(mom, '{"do":"delete"}', ARRAY[menu]);
  PERFORM context.move_to_trash(menu, r.revision, 30, v.version_id) FROM context.records r, context.earlier_version(menu, 1) v WHERE r.id = menu;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('an earlier version', pg_temp.list(), 'bot | delete | Menu v1 (trash) | why To help | allowed');
  PERFORM context.restore_from_trash(menu, t.version_id) FROM context.my_trash() t WHERE t.record_id = menu;
  PERFORM pg_temp.same('the version is back', pg_temp.list(), 'bot | delete | Menu v1 | why To help | allowed');
  -- An owner who comes back does not see the versions from before in the trash.
  soup := context.add_record('document', 'aa_mom', 'Soup', 'Salt');
  PERFORM pg_temp.save(soup, p_body => 'More salt');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (soup, dad, 'owner');
  PERFORM pg_temp.click(mom, '{"do":"delete"}', ARRAY[soup]);
  PERFORM context.move_to_trash(soup, r.revision, 30, v.version_id) FROM context.records r, context.earlier_version(soup, 1) v WHERE r.id = soup;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('a version that she sees', pg_temp.list(), 'bot | delete | Soup v1 (trash) | why To help | allowed');
  DELETE FROM context.record_members WHERE record_id = soup AND user_id = mom;
  PERFORM pg_temp.console(dad);
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (soup, mom, 'owner');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('a new owner', pg_temp.list(), 'bot | delete | Soup v1 | why To help | allowed');
  -- The record in the trash says nothing about the version.
  PERFORM context.move_to_trash(soup, revision, 30) FROM context.records WHERE id = soup;
  PERFORM pg_temp.same('the whole record', pg_temp.list(), 'bot | delete | Soup v1 | why To help | allowed');
  PERFORM context.restore_from_trash(soup);
  -- Dad deleted a file before Lee joined, so Lee never saw it. It moves to Dad's space when he goes.
  PERFORM pg_temp.console(dad);
  INSERT INTO context.circles (name) VALUES ('aa_club');
  hidden := context.add_record('file', 'aa_club', 'old-photo.jpg', p_mime => 'image/jpeg', p_uri => 'https://files.example.com/photo');
  PERFORM context.move_to_trash(hidden, revision, 30) FROM context.records WHERE id = hidden;
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('aa_club', context.resolve_user_id('aa_lee'), 'owner');
  UPDATE context.circle_members SET role = 'write' WHERE circle = 'aa_club' AND user_id = dad;
  PERFORM pg_temp.console(context.resolve_user_id('aa_lee'));
  PERFORM pg_temp.same('Lee cannot find it', context.my_record_access(hidden)::text, '0');
  PERFORM pg_temp.click(context.resolve_user_id('aa_lee'), '{"do":"remove_member","circle":"aa_club"}', '{}', 'aa_club');
  DELETE FROM context.circle_members WHERE circle = 'aa_club' AND user_id = dad;
  PERFORM pg_temp.console(context.resolve_user_id('aa_lee'));
  PERFORM pg_temp.same('what Lee never saw', pg_temp.list(), 'bot | remove_member | circle aa_club | member aa_dad | was write | why To help | allowed');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.click(mom, '{"do":"delete"}', ARRAY[scan]);
  PERFORM context.move_to_trash(scan, revision, 30) FROM context.records WHERE id = scan;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('delete', pg_temp.list(), 'bot | delete | Scan (trash) | why To help | allowed');
  PERFORM pg_temp.click(mom, '{"do":"leave_circle","circle":"aa_home"}', '{}', 'aa_home');
  DELETE FROM context.circle_members WHERE circle = 'aa_home' AND user_id = mom;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('leave', pg_temp.list(p_access_only => true), 'bot | leave | circle aa_home | member aa_mom | was owner | then unshare Scan (trash), Bill aa_home | why To help | allowed');
  -- What the person does after that is their own, also in the transaction of a no.
  bank := context.add_record('document', 'aa_mom', 'Bank');
  PERFORM pg_temp.click(mom, '{"do":"delete"}', ARRAY[bank], p_allow => false);
  PERFORM pg_temp.save(bank, p_tags => '{money}');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('after the click', pg_temp.list(p_agent => bot), 'bot | leave | circle aa_home | member aa_mom | was owner | then unshare Scan (trash), Bill aa_home | why To help | allowed');

  -- Only this person, only in the console, and nobody learns that there is something.
  PERFORM pg_temp.assistant(mom, 'other'), pg_temp.why('');
  PERFORM pg_temp.save(bank, 'Bank account');
  PERFORM pg_temp.assistant(dad, 'dads');
  PERFORM pg_temp.save(doc, 'Plan of Dad');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('one assistant', pg_temp.list(p_agent => bot), 'bot | leave | circle aa_home | member aa_mom | was owner | then unshare Scan (trash), Bill aa_home | why To help | allowed');
  PERFORM pg_temp.same('all of her assistants', pg_temp.list(), 'other | update | Bank account | {title}');
  PERFORM pg_temp.assistant(mom, 'bot');
  PERFORM pg_temp.same('the assistant itself', pg_temp.list(100), NULL);
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_temp.same('the assistant with all scopes', pg_temp.list(100), NULL);
  PERFORM pg_temp.console(mom), set_config('myctx.scopes', 'context:read', true), set_config('myctx.caller', 'background', true);
  PERFORM pg_temp.same('a worker with fewer rights', pg_temp.list(100), NULL);
  PERFORM set_config('myctx.caller', '', true), pg_temp.console(context.resolve_user_id('aa_lee'));
  PERFORM pg_temp.same('somebody else', pg_temp.list(100, bot), NULL);
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('a joint owner', pg_temp.list(100), 'dads | update | Plan of Dad | {title}');
  PERFORM pg_temp.same('a joint owner asks the table for ' || col, pg_temp.refusal(format('SELECT %s FROM context.audit_log', col)), '42501')
    FROM unnest(ARRAY['agent_id', 'call_id', 'call_action', 'allowed', '*']) col;

  -- Pages follow each other.
  PERFORM pg_temp.console(mom);
  SELECT count(*) INTO n FROM context.assistant_actions(p_limit => 100);
  SELECT call_id INTO last_call FROM context.assistant_actions(p_limit => 5) ORDER BY call_id LIMIT 1;
  PERFORM pg_temp.same('the next page', (SELECT count(*)::text FROM context.assistant_actions(p_before => last_call, p_limit => 100)), (n - 5)::text);

  -- The entry stays when the person loses the record, but not the title.
  PERFORM pg_temp.assistant(mom, 'bot');
  PERFORM pg_temp.save(dads, p_body => 'Row 7');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('before', pg_temp.list(), 'bot | update | Tickets | {body}');
  PERFORM pg_temp.assistant(mom, 'bot');
  hidden := context.add_record('document', 'aa_mom', 'Packing list');
  INSERT INTO context.record_links (from_id, to_id, relation) VALUES (hidden, dads, 'needs');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('linked to it', pg_temp.list(), 'bot | create | Packing list | became aa_mom | then link Packing list needs Tickets');
  PERFORM pg_temp.console(dad);
  DELETE FROM context.record_members WHERE record_id = dads AND user_id = mom;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('lost', pg_temp.list(2), E'bot | create | Packing list | became aa_mom\nbot | update | ? | {body}');

  -- An assistant that the person has forgotten has no name.
  RESET ROLE;
  DELETE FROM context.agents WHERE user_id = mom AND default_name = 'other';
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.same('forgotten', (SELECT string_agg(coalesce(agent_name, '-'), ' ') FROM context.assistant_actions(p_limit => 3)), 'bot bot -');

  -- The log has no text, and a record that is removed for good leaves no entry.
  RESET ROLE;
  PERFORM pg_temp.same('words', (SELECT string_agg(l::text, ' ') FROM context.audit_log l WHERE l::text ~ 'zq|Day 2|Row 7'), NULL);
  PERFORM pg_temp.same('an entry about it', (SELECT (count(*) > 0)::text FROM context.audit_log WHERE record_id = scan AND call_id IS NOT NULL), 'true');
  UPDATE context.records SET purge_at = clock_timestamp() - interval '1 second' WHERE id = scan;
  PERFORM set_config('myctx.user_id', '', true), set_config('myctx.scopes', '', true);
  SET LOCAL ROLE myctx_owner;
  PERFORM context.purge_trash();
  RESET ROLE;
  PERFORM pg_temp.same('entries about it', (SELECT count(*)::text FROM context.audit_log WHERE record_id = scan AND call_id IS NOT NULL), '0');
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('gone from the list', (SELECT count(*)::text FROM context.assistant_actions(p_limit => 100) WHERE action = 'delete' AND records::text LIKE '%' || scan || '%'), '0');
  RESET ROLE;
END $$;

-- The change counts more than its entry: a wrong value never stops it. And no assistant can pass it on to another one.
DO $$
DECLARE
  mom uuid := context.resolve_user_id('aa_mom');
  doc uuid;
  other text := repeat('b', 64);
  got text;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  doc := context.add_record('document', 'aa_mom', 'List');
  FOREACH got IN ARRAY ARRAY['x', repeat('B', 64), other] LOOP
    PERFORM pg_temp.console(mom), set_config('myctx.asked_by', got, true), set_config('myctx.call', 'x', true);
    PERFORM pg_temp.save(doc, 'List ' || left(got, 1));
  END LOOP;
  RESET ROLE;
  SELECT string_agg(concat_ws(' ', left(agent_id, 1), call_action, allowed, call_id IS NOT NULL), ', ' ORDER BY id) INTO got
    FROM context.audit_log WHERE record_id = doc AND action = 'UPDATE';
  PERFORM pg_temp.same('who asked', got, 'f, f, b update t t');
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.assistant(mom, 'bot'), set_config('myctx.asked_by', other, true), set_config('myctx.call', 'x', true);
  PERFORM pg_temp.save(doc, 'List of the assistant');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('itself, and no click', pg_temp.list(), 'bot | update | List of the assistant | {title}');
  -- An unknown assistant may change nothing, so write an entry without a change.
  RESET ROLE;
  PERFORM set_config('myctx.agent_id', 'x', true), context.log_change(doc, 'UPDATE', '{title}');
  PERFORM pg_temp.same('no right assistant', (SELECT concat(agent_id, call_id, call_action, allowed) FROM context.audit_log ORDER BY id DESC LIMIT 1), '');
END $$;
ROLLBACK;
