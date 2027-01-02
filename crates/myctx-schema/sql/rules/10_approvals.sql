-- How an assistant asks for records, what the person answers, how an approved record is read, what ends an
-- approval, and who opened a sensitive record.

-- Whether a row no longer counts: an open question that nobody answered, a denial after its day, or an
-- approval whose time is over.
CREATE FUNCTION context.grant_ended(g context.record_grants) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(CASE WHEN g.level IS NULL THEN g.answer_until ELSE g.ends_at END <= clock_timestamp(), false)
$$;
GRANT EXECUTE ON FUNCTION context.grant_ended(context.record_grants) TO myctx_request;

-- Never the title, the words of the assistant or the token.
CREATE FUNCTION context._log_approval(g context.record_grants, p_event text, p_actor text) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO mcp.auth_audit_log (occurred_at, user_id, action, actor, details)
  SELECT clock_timestamp(), g.user_id, 'approval.' || p_event, p_actor, jsonb_strip_nulls(jsonb_build_object(
    'record_id', g.record_id, 'question_id', g.question_id, 'level', coalesce(g.level, g.asked), 'ends_at', g.ends_at,
    'agent_id', a.agent_id, 'issuer', a.issuer, 'client_id', a.client_id))
  FROM context.agents a WHERE a.user_id = g.user_id AND a.agent_id = g.agent_id
$$;

-- The first record stands for all of them in the list of the person. Never the words of the assistant.
CREATE FUNCTION context._log_request(q context.action_requests, p_event text, p_actor text) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO mcp.auth_audit_log (occurred_at, user_id, action, actor, details)
  SELECT clock_timestamp(), q.user_id, 'request.' || p_event, p_actor, jsonb_strip_nulls(jsonb_build_object(
    'request_id', q.id, 'do', q.action ->> 'do', 'record_id', q.records[1], 'records', cardinality(q.records),
    'version', q.action -> 'version', 'circle', q.circle,
    -- Which connected account, and of a secret in a password manager which one it was, but not what the person calls it.
    'connected_account_id', q.action -> 'connected_account_id', 'item_id', q.action -> 'item_id', 'key', q.action -> 'key',
    'agent_id', a.agent_id, 'issuer', a.issuer, 'client_id', a.client_id))
  FROM context.agents a WHERE a.user_id = q.user_id AND a.agent_id = q.agent_id
$$;

-- The username in an action. A space can be one too, and no person has the name of a circle.
CREATE FUNCTION context._named_person(p_action jsonb) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(p_action ->> 'member', p_action #>> '{with,member,0}', p_action #>> '{with,member}', p_action ->> 'space')
$$;

-- The same action with another name for the person, or with null.
CREATE FUNCTION context._name_person(p_action jsonb, p_name jsonb) RETURNS jsonb
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT jsonb_set(p_action, CASE WHEN p_action ? 'member' THEN '{member}'::text[] WHEN p_action ? 'space' THEN '{space}'
    WHEN jsonb_typeof(p_action #> '{with,member}') = 'array' THEN '{with,member,0}' ELSE '{with,member}' END, p_name, false)
$$;

-- What the assistant asked for, with the name that the person has now.
CREATE FUNCTION context.request_action(q context.action_requests) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN q.person IS NULL THEN q.action
    ELSE context._name_person(q.action, to_jsonb(context.person_name(q.person))) END
$$;

-- Whether the person can still answer it. Making a record ordinary cannot be undone for whoever reads it then, so it
-- must be the record that the assistant asked about, and the person must still own it. This has only the rights of the
-- caller, because anybody can call it with a row that they made up. For a real one everybody gets the same answer.
CREATE FUNCTION context.request_open(q context.action_requests) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT num_nonnulls(q.denied_at, q.done_at) = 0 AND q.answer_until > clock_timestamp() AND EXISTS (
    SELECT FROM context.agents a
    WHERE a.user_id = q.user_id AND a.agent_id = q.agent_id AND a.access_revision = q.access_revision)
    AND (q.item_list IS NULL OR EXISTS (
      SELECT FROM ingest.connected_accounts c WHERE c.id = (q.action ->> 'connected_account_id')::uuid
        AND c.owner_user_id = q.user_id AND c.enabled AND q.account_revision >= c.requests_since
        AND (q.action ->> 'do' <> 'send_mail' OR c.mail_setup_id = (q.action ->> 'setup_id')::uuid)))
    AND (q.action ->> 'do' NOT IN ('mark_ordinary', 'delete') OR NOT EXISTS (
      SELECT FROM unnest(q.records, q.revisions) x (id, revision) WHERE NOT EXISTS (
        SELECT FROM context.records r JOIN context.record_members m ON m.record_id = r.id
        WHERE r.id = x.id AND r.revision = x.revision AND r.deleted_at IS NULL AND m.user_id = q.user_id AND m.role = 'owner')))
$$;

-- Whether the person allowed the assistant to get this secret of a password manager, and it did not get it yet. Any
-- change of what the assistant may do ends that, and so does deleting the connected account. It has only the rights of
-- the caller, like request_open.
CREATE FUNCTION context.password_allowed(q context.action_requests) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT q.action ->> 'do' = 'show_password' AND q.done_at IS NOT NULL AND q.answer_until > clock_timestamp() AND EXISTS (
    SELECT FROM context.agents a
    WHERE a.user_id = q.user_id AND a.agent_id = q.agent_id AND a.access_revision = q.access_revision)
    AND EXISTS (SELECT FROM ingest.connected_accounts p WHERE p.id::text = q.action ->> 'connected_account_id')
$$;

-- Whether 5 links of an assistant wait for the person, no matter if for an approval or a click.
CREATE FUNCTION context._too_many_wait(p_agent text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT 5 <= (SELECT count(*) FROM context.action_requests q
      WHERE q.user_id = context.acting_user_id() AND q.agent_id = p_agent AND context.request_open(q))
    + (SELECT count(DISTINCT g.question_id) FROM context.record_grants g
      WHERE g.user_id = context.acting_user_id() AND g.agent_id = p_agent
        AND num_nonnulls(g.level, g.denied_at) = 0 AND NOT context.grant_ended(g))
$$;

-- Until when an assistant cannot ask for anything, because the person denied 5 of its requests in a day.
CREATE FUNCTION context.agent_paused_until(a context.agents) RETURNS timestamptz
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN a.denials[1] > a.denials[5] - interval '1 day' AND a.denials[5] > clock_timestamp() - interval '1 day'
    THEN a.denials[5] + interval '1 day' END
$$;

-- Until when an assistant cannot ask about any of these records, or about this circle, no matter if for an approval or
-- a click. With neither it is about requests of the same kind, for the same connected account or item of a password
-- manager. NULL if it can ask.
CREATE FUNCTION context._denied_until(p_agent text, p_records uuid[], p_circle text, p_action jsonb) RETURNS timestamptz
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT max(d.until) FROM (
    SELECT g.answer_until FROM context.record_grants g
      WHERE g.user_id = context.acting_user_id() AND g.agent_id = p_agent AND g.denied_at IS NOT NULL AND g.record_id = ANY(p_records)
    UNION ALL
    SELECT q.answer_until FROM context.action_requests q
      WHERE q.user_id = context.acting_user_id() AND q.agent_id = p_agent AND q.denied_at IS NOT NULL
        AND (q.records && p_records OR q.circle = p_circle
          OR cardinality(p_records) = 0 AND p_circle IS NULL AND q.action ->> 'do' = p_action ->> 'do'
            AND q.action ->> 'connected_account_id' IS NOT DISTINCT FROM p_action ->> 'connected_account_id'
            AND q.action ->> 'item_id' IS NOT DISTINCT FROM p_action ->> 'item_id')
    UNION ALL
    SELECT context.agent_paused_until(a) FROM context.agents a
      WHERE a.user_id = context.acting_user_id() AND a.agent_id = p_agent
  ) d (until) WHERE d.until > clock_timestamp()
$$;

-- Remember the last 5 denials. A page with several records is one, and only if the person allowed nothing on it. During
-- a pause this counts nothing, because a later denial would push out the first one and end the pause early.
CREATE FUNCTION context._count_denial(p_agent text) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  UPDATE context.agents a SET denials = (a.denials || clock_timestamp())[greatest(cardinality(a.denials) - 3, 1):]
  WHERE a.user_id = context.acting_user_id() AND a.agent_id = p_agent AND context.agent_paused_until(a) IS NULL
$$;

-- What the calling assistant learns when it asks for a record: ask means that it can.
CREATE FUNCTION context._ask_status(p_record uuid, p_level text, p_agent text, p_binding text) RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE
    WHEN context.my_record_access(x.id) < 1 THEN 'not_found'
    WHEN p_level = 'edit' AND r.archived_at IS NOT NULL THEN 'archived'
    WHEN context.may_edit(x.id) OR p_level = 'read' AND (context.may_read(x.id) OR context.my_grant(x.id) IS NOT NULL)
      THEN 'approved'
    -- No approval can give more than the sign-in and the person have.
    WHEN p_level = 'edit' AND context.my_record_access(x.id) < 2 OR NOT context.has_scope(
      CASE r.kind WHEN 'file' THEN 'vault:' ELSE 'context:' END || CASE p_level WHEN 'edit' THEN 'write' ELSE 'read' END)
      THEN 'not_allowed'
    -- Apps that cannot be identified share their denials, or a new token would be a way around them.
    WHEN context._denied_until(p_agent, ARRAY[x.id], NULL, NULL) IS NOT NULL THEN 'denied'
    WHEN bool_or(g.binding IS NOT DISTINCT FROM p_binding AND (g.asked = 'edit' OR g.asked = p_level)) THEN 'pending'
    ELSE 'ask' END
  FROM (SELECT p_record AS id) x LEFT JOIN context.records r ON r.id = x.id
  LEFT JOIN context.record_grants g ON g.record_id = x.id AND g.user_id = context.acting_user_id() AND g.agent_id = p_agent
    AND num_nonnulls(g.level, g.denied_at) = 0 AND NOT context.grant_ended(g)
  GROUP BY x.id, r.id
$$;

-- An assistant asks for up to 20 records. The answer has one row for each:
--   approved: it can go on. ends_at is empty if there is no end.
--   pending: the person can answer the question question_id until ends_at.
--   denied: it cannot ask again before ends_at.
--   not_allowed: the sign-in or the person has too few rights for this level.
--   archived: nobody can edit it before a restore. It can ask to read it.
--   not_found: also if the record exists but the person or the assistant cannot see it.
--   rate_limited: it asked too often, or 5 of its links wait for an answer.
CREATE FUNCTION context.ask_access(p_read uuid[], p_edit uuid[], p_why text DEFAULT null) RETURNS TABLE (
  record_id uuid, status text, level text, ends_at timestamp with time zone, question_id uuid
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
  uid uuid := context._acting_enabled_user_id();
  aid text := nullif(current_setting('myctx.agent_id', true), '');
  client jsonb := nullif(current_setting('myctx.secret_client', true), '')::jsonb;
  -- Only for an app that cannot be identified.
  token text;
  ids uuid[];
  levels text[];
  open_ids uuid[];
  open_levels text[];
  is_new boolean;
  question uuid := gen_random_uuid();
BEGIN
  SELECT CASE a.client_id WHEN 'external-as' THEN coalesce(client ->> 'binding', '') END INTO token
    FROM context.agents a WHERE a.user_id = uid AND a.agent_id = aid;
  IF NOT FOUND OR token = '' THEN
    RAISE EXCEPTION 'Only an assistant can ask for a record' USING ERRCODE = '42501';
  END IF;
  SELECT array_agg(w.id ORDER BY w.id), array_agg(CASE WHEN w.id = ANY(p_edit) THEN 'edit' ELSE 'read' END ORDER BY w.id)
    INTO ids, levels FROM (SELECT DISTINCT unnest(p_read || p_edit) AS id) w;
  IF coalesce(cardinality(ids), 0) NOT BETWEEN 1 AND 20 THEN
    RAISE EXCEPTION 'Ask for 1 to 20 records' USING ERRCODE = '22023';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  DELETE FROM context.record_grants WHERE id IN (
    SELECT g.id FROM context.record_grants g WHERE g.user_id = uid AND context.grant_ended(g) FOR UPDATE SKIP LOCKED);

  -- The same question stays. If it asks for something more, a new one takes over what is still open, so
  -- that there is one link. A question never grows, because the person may be looking at it.
  SELECT array_agg(w.id ORDER BY w.id), array_agg(w.level ORDER BY w.id), bool_or(w.status = 'ask') OR count(DISTINCT g.question_id) > 1
    INTO open_ids, open_levels, is_new
    FROM (SELECT x.id, x.level, context._ask_status(x.id, x.level, aid, token) AS status FROM unnest(ids, levels) x (id, level)) w
    LEFT JOIN context.record_grants g ON g.record_id = w.id AND g.user_id = uid AND g.agent_id = aid
      AND g.level IS NULL AND g.binding IS NOT DISTINCT FROM token
    WHERE w.status IN ('ask', 'pending');
  IF is_new AND NOT context._too_many_wait(aid) AND (
    SELECT count(DISTINCT l.details ->> 'question_id') FROM mcp.auth_audit_log l
    WHERE l.user_id = uid AND l.action = 'approval.ask' AND l.details ->> 'agent_id' = aid
      AND l.occurred_at > clock_timestamp() - interval '10 minutes') < 20
  THEN
    -- In the order in which everything else locks them.
    PERFORM FROM context.record_grants g WHERE g.user_id = uid AND g.agent_id = aid AND g.record_id = ANY(open_ids)
      AND g.level IS NULL AND g.binding IS NOT DISTINCT FROM token ORDER BY g.id FOR UPDATE;
    INSERT INTO context.record_grants (question_id, user_id, agent_id, record_id, asked, why, binding, reported_name)
      SELECT question, uid, aid, w.id, w.level, nullif(btrim(p_why), ''), token, (
        SELECT h.reported_name FROM context.agent_hints h
        WHERE h.user_id = uid AND h.agent_id = context.secret_agent_id(uid, client) AND h.binding = client ->> 'binding'
          AND h.seen_at > now() - interval '1 day')
      FROM unnest(open_ids, open_levels) w (id, level)
      ON CONFLICT (user_id, agent_id, record_id, coalesce(binding, ''), (level IS NULL)) DO UPDATE SET
        question_id = excluded.question_id, asked = excluded.asked, why = excluded.why, denied_at = NULL,
        reported_name = excluded.reported_name, asked_at = excluded.asked_at, answer_until = excluded.answer_until;
    PERFORM context._log_approval(g, 'ask', 'mcp') FROM context.record_grants g WHERE g.question_id = question;
  END IF;

  RETURN QUERY
    SELECT w.id, CASE w.status WHEN 'ask' THEN 'rate_limited' ELSE w.status END, w.level,
      CASE w.status WHEN 'approved' THEN g.ends_at WHEN 'denied' THEN context._denied_until(aid, ARRAY[w.id], NULL, NULL)
        ELSE g.answer_until END,
      CASE w.status WHEN 'pending' THEN g.question_id END
    FROM (SELECT x.id, x.level, context._ask_status(x.id, x.level, aid, token) AS status FROM unnest(ids, levels) x (id, level)) w
    LEFT JOIN LATERAL (
      SELECT * FROM context.record_grants x
      WHERE x.record_id = w.id AND x.user_id = uid AND x.agent_id = aid AND NOT context.grant_ended(x)
        AND CASE w.status
          WHEN 'approved' THEN x.level IS NOT NULL AND x.binding IS NOT DISTINCT FROM token
          WHEN 'pending' THEN x.level IS NULL AND x.binding IS NOT DISTINCT FROM token END
      ORDER BY x.answer_until DESC LIMIT 1
    ) g ON true
    ORDER BY w.id;
END;
$$;

-- The person answers a question once. The lists name each record to allow, its level read or edit, and for
-- how long: ten_minutes, one_day or until_ended. Every other record of the question is denied for one day.
-- Returns the records that were allowed, or NULL if there is no such open question. A record that the
-- person or the assistant lost in the meantime, or that one of the two can no longer edit when the person allows
-- that, is not among them.
CREATE FUNCTION context.answer_question(
  p_question uuid, p_records uuid[] DEFAULT '{}', p_levels text[] DEFAULT '{}', p_times text[] DEFAULT '{}'
) RETURNS uuid[]
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  aid text;
  ids uuid[];
BEGIN
  IF NOT context.is_console() THEN
    RAISE EXCEPTION 'Only a person in the console can answer' USING ERRCODE = '42501';
  END IF;
  -- unnest fills a shorter list with NULL.
  IF EXISTS (
    SELECT FROM unnest(p_records, p_levels, p_times) a (id, level, lasts) GROUP BY a.id
    HAVING count(*) > 1 OR a.id IS NULL OR NOT coalesce(
      bool_and(a.level IN ('read', 'edit') AND a.lasts IN ('ten_minutes', 'one_day', 'until_ended')), false)
  ) THEN
    RAISE EXCEPTION 'Each record needs one level and one time' USING ERRCODE = '22023';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  SELECT array_agg(g.record_id), min(g.agent_id) INTO ids, aid FROM context.record_grants g
    WHERE g.question_id = p_question AND g.user_id = uid AND num_nonnulls(g.level, g.denied_at) = 0 AND NOT context.grant_ended(g);
  IF ids IS NULL THEN RETURN NULL; END IF;
  IF array_remove(p_times, 'ten_minutes') <> '{}'
     AND EXISTS (SELECT FROM context.agents WHERE user_id = uid AND agent_id = aid AND client_id = 'external-as') THEN
    RAISE EXCEPTION 'An app that cannot be identified gets only 10 minutes' USING ERRCODE = '22023';
  END IF;

  -- Wait for everyone who takes one of these records away from the person, and make them wait. Leaving or
  -- archiving a circle locks the circle, everything else locks the record. The next statement sees what they did.
  PERFORM FROM context.circles c WHERE c.name IN (
    SELECT l.circle FROM context.record_circles l JOIN context.circle_members m ON m.circle = l.circle AND m.user_id = uid
    WHERE l.record_id = ANY(ids)) ORDER BY c.name FOR SHARE;
  PERFORM FROM context.records r WHERE r.id = ANY(ids) ORDER BY r.id FOR SHARE;
  ids := ARRAY(SELECT r.id FROM unnest(p_records, p_levels) a (id, level) JOIN context.records r ON r.id = a.id
    WHERE r.id = ANY(ids) AND context.agent_allows_record(uid, aid, r.id)
      AND context.my_record_access(r.id) >= CASE a.level WHEN 'edit' THEN 2 ELSE 1 END
      -- Without a valid token nobody knows the rights of the next one.
      AND (a.level = 'read' OR coalesce((
        SELECT bool_or(CASE r.kind WHEN 'file' THEN 'vault:write' ELSE 'context:write' END = ANY(s.scopes))
        FROM context.agent_scopes s WHERE s.user_id = uid AND s.agent_id = aid AND s.expires_at > now()), true)));
  -- The new answer replaces an approval that the assistant has already.
  DELETE FROM context.record_grants old USING context.record_grants g
    WHERE g.question_id = p_question AND g.user_id = uid AND g.level IS NULL AND g.record_id = ANY(ids)
      AND old.user_id = uid AND old.agent_id = g.agent_id AND old.record_id = g.record_id AND old.level IS NOT NULL
      AND old.binding IS NOT DISTINCT FROM g.binding;
  UPDATE context.record_grants g SET
    level = x.level,
    granted_at = CASE WHEN x.level IS NOT NULL THEN clock_timestamp() END,
    ends_at = clock_timestamp() + CASE x.lasts WHEN 'ten_minutes' THEN interval '10 minutes' WHEN 'one_day' THEN interval '1 day' END,
    denied_at = CASE WHEN x.level IS NULL THEN clock_timestamp() END,
    answer_until = CASE WHEN x.level IS NULL THEN clock_timestamp() + interval '1 day' ELSE g.answer_until END
  FROM context.record_grants q
  LEFT JOIN unnest(p_records, p_levels, p_times) x (id, level, lasts) ON x.id = q.record_id AND x.id = ANY(ids)
  WHERE q.id = g.id AND g.question_id = p_question AND g.user_id = uid;
  PERFORM context._log_approval(g, CASE WHEN g.level IS NULL THEN 'deny' ELSE 'allow' END, 'console')
    FROM context.record_grants g WHERE g.question_id = p_question AND g.user_id = uid;
  IF p_records = '{}' THEN PERFORM context._count_denial(aid); END IF;
  RETURN ARRAY(SELECT g.record_id FROM context.record_grants g
    WHERE g.question_id = p_question AND g.user_id = uid AND g.level IS NOT NULL ORDER BY 1);
END;
$$;

-- Whether two requests are the same. The order of the records does not count.
CREATE FUNCTION context._same_request(a jsonb, b jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT a - 'ids' = b - 'ids' AND coalesce(a -> 'ids', '[]') @> coalesce(b -> 'ids', '[]')
    AND coalesce(b -> 'ids', '[]') @> coalesce(a -> 'ids', '[]')
$$;

-- An assistant asks the person to let the server do something that it may not do itself. The server tries the change as
-- the person first and undoes it, so the person is asked only for what can work. To know whether it has to, it first
-- calls this without p_create.
--   new: nobody asked yet, and nothing is saved. Only without p_create.
--   pending: the person can answer the request request_id until ends_at.
--   denied: it cannot ask about one of these records, or this circle, before ends_at. See context._denied_until.
--   rate_limited: 5 other links wait for an answer.
--   link: an app that cannot be identified never gets this. The person does it on the page, and nothing is saved.
CREATE FUNCTION context._ask_action(
  p_action jsonb, p_records uuid[], p_circle text, p_why text, p_create boolean,
  p_id uuid, p_list bytea, p_revision timestamptz
) RETURNS TABLE (
  status text, ends_at timestamp with time zone, request_id uuid
)
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  client jsonb := nullif(current_setting('myctx.secret_client', true), '')::jsonb;
  what text := p_action ->> 'do';
  about_itself boolean := what = 'set_assistant_access';
  agent context.agents;
  request context.action_requests;
  denied timestamptz;
  named uuid;
BEGIN
  -- First, so that the settings are still true when the request is saved.
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  SELECT a.* INTO agent FROM context.agents a
    WHERE a.user_id = uid AND a.agent_id = nullif(current_setting('myctx.agent_id', true), '');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Only an assistant can ask for a change' USING ERRCODE = '42501';
  END IF;
  -- What the assistant may never ask for, whoever it is: more than its scopes, level and selection allow with something
  -- ordinary. IF ends at the first THEN outside of parentheses.
  IF what IN ('delete_mail', 'delete_connected_file', 'send_mail') THEN
    IF p_list IS NULL OR p_id IS NULL OR context.my_level('document') < 3
      OR NOT context.may_use_account((p_action ->> 'connected_account_id')::uuid) THEN
      RAISE EXCEPTION 'This assistant cannot ask for this account change' USING ERRCODE = '42501';
    END IF;
    PERFORM FROM ingest.connected_accounts c WHERE c.id = (p_action ->> 'connected_account_id')::uuid
      AND c.enabled AND c.account_changes_explained_at IS NOT NULL
      AND CASE WHEN what IN ('delete_mail', 'send_mail') THEN c.kind = 'imap' AND c.changes_explained_at IS NOT NULL
        ELSE c.kind = 'paperless' END
      AND (what <> 'send_mail' OR c.mail_setup_id = (p_action ->> 'setup_id')::uuid)
      AND p_revision BETWEEN c.requests_since AND c.updated_at
    FOR NO KEY UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'connected account changed' USING ERRCODE = 'P0002'; END IF;
  END IF;
  IF (CASE WHEN what IN ('delete_mail', 'delete_connected_file', 'send_mail') THEN false
      WHEN what = 'show_password' THEN NOT context.may_use_account((p_action ->> 'connected_account_id')::uuid)
      -- Not for one that is set to Deny, and it needs no question for one that it can use.
      WHEN what = 'use_account' THEN context.my_account_access((p_action ->> 'connected_account_id')::uuid) IS DISTINCT FROM 'ask'
        OR p_action ->> 'assistant' IS DISTINCT FROM agent.agent_id
      WHEN about_itself THEN
        NOT (context.has_scope('context:read') OR context.has_scope('vault:read'))
        OR p_action ->> 'assistant' IS DISTINCT FROM agent.agent_id
      ELSE context.agent_level() < 3
        OR NOT context.has_scope('sharing:write') AND what NOT IN ('mark_ordinary', 'delete')
        -- Leaving a circle opens nothing, and with records each of them counts below.
        OR p_circle IS NOT NULL AND cardinality(p_records) = 0 AND what <> 'leave_circle'
          AND NOT context.may_open_circles() END)
     OR EXISTS (SELECT FROM unnest(p_records) x (id) LEFT JOIN context.records r ON r.id = x.id
       WHERE context.my_record_access(x.id) < 1 OR context.my_level(r.kind) < 3) THEN
    RAISE EXCEPTION 'This assistant cannot ask for this change' USING ERRCODE = '42501', DETAIL = 'assistant_cannot_ask';
  END IF;
  -- Apps that cannot be identified share one entry, so nobody knows which one would get this. An ordinary record even
  -- stays open to all of them.
  IF agent.client_id = 'external-as' AND (about_itself OR what = 'mark_ordinary') THEN
    RETURN QUERY SELECT 'link', NULL::timestamptz, NULL::uuid;
    RETURN;
  END IF;

  DELETE FROM context.action_requests q WHERE q.user_id = uid AND q.answer_until <= clock_timestamp();
  denied := context._denied_until(agent.agent_id, p_records, p_circle, p_action);
  IF denied IS NOT NULL THEN
    RETURN QUERY SELECT 'denied', denied, NULL::uuid;
    RETURN;
  END IF;
  SELECT q.* INTO request FROM context.action_requests q
    WHERE q.user_id = uid AND q.agent_id = agent.agent_id AND context.request_open(q)
      -- No message details in a send action. Two messages must never share one approval.
      AND what <> 'send_mail' AND context._same_request(context.request_action(q), p_action);
  IF NOT FOUND THEN
    IF context._too_many_wait(agent.agent_id) THEN
      RETURN QUERY SELECT 'rate_limited', NULL::timestamptz, NULL::uuid;
      RETURN;
    END IF;
    IF NOT p_create THEN
      RETURN QUERY SELECT 'new', NULL::timestamptz, NULL::uuid;
      RETURN;
    END IF;
    SELECT u.id INTO named FROM context.users u WHERE u.username = context._named_person(p_action);
    -- A name without an account could belong to somebody else tomorrow.
    IF named IS NULL AND context._named_person(p_action) IS NOT NULL
       AND NOT EXISTS (SELECT FROM context.circles c WHERE c.name = p_action ->> 'space') THEN
      RAISE EXCEPTION 'Nobody has this name' USING ERRCODE = '23514', DETAIL = 'member_not_found';
    END IF;
    INSERT INTO context.action_requests (
      id, item_list, account_revision, user_id, agent_id, access_revision, action, person,
      records, revisions, circle, why, reported_name)
      VALUES (coalesce(p_id, gen_random_uuid()), p_list, p_revision, uid, agent.agent_id, agent.access_revision,
        CASE WHEN named IS NULL THEN p_action ELSE context._name_person(p_action, 'null') END, named, p_records,
        ARRAY(SELECT r.revision FROM unnest(p_records) WITH ORDINALITY x (id, position)
          LEFT JOIN context.records r ON r.id = x.id ORDER BY x.position),
        p_circle, nullif(btrim(p_why), ''), (
        SELECT h.reported_name FROM context.agent_hints h
        WHERE h.user_id = uid AND h.agent_id = context.secret_agent_id(uid, client) AND h.binding = client ->> 'binding'
          AND h.seen_at > now() - interval '1 day'))
      RETURNING * INTO request;
    PERFORM context._log_request(request, 'ask', 'mcp');
  END IF;
  RETURN QUERY SELECT 'pending', request.answer_until, request.id;
END;
$$;

CREATE FUNCTION context.ask_action(
  p_action jsonb, p_records uuid[], p_circle text, p_why text, p_create boolean DEFAULT true
) RETURNS TABLE (status text, ends_at timestamptz, request_id uuid)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT * FROM context._ask_action(p_action, p_records, p_circle, p_why, p_create, NULL, NULL, NULL)
$$;

-- The person answers a request once. Returns the change that the server makes now, in the same transaction, or
-- NULL if there is no such open request. The history says who asked for the change. The assistant can get the result
-- for a day.
CREATE FUNCTION context._answer_request(p_request uuid, p_allow boolean, p_kind text) RETURNS jsonb
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  request context.action_requests;
BEGIN
  IF NOT context.is_console() THEN
    RAISE EXCEPTION 'Only a person in the console can answer' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  -- The server finds the person of the request by name. Renaming them waits, so that nobody else gets the name now.
  PERFORM FROM context.users u WHERE u.id = (
    SELECT q.person FROM context.action_requests q WHERE q.id = p_request AND q.user_id = uid) FOR KEY SHARE;
  -- Editing and sharing these waits, so what the next statement and the person see is still true when they change.
  PERFORM context.lock_to_delete(q.records) FROM context.action_requests q
  WHERE p_allow AND q.id = p_request AND q.user_id = uid AND q.action ->> 'do' = 'delete';
  PERFORM FROM context.records r WHERE p_allow AND r.id = ANY(ARRAY(
    SELECT unnest(q.records) FROM context.action_requests q
    WHERE q.id = p_request AND q.user_id = uid AND q.action ->> 'do' = 'mark_ordinary')) ORDER BY r.id FOR UPDATE;
  UPDATE context.action_requests q SET
    item_list = CASE WHEN q.action ->> 'do' <> 'send_mail' THEN q.item_list END,
    done_at = CASE WHEN p_allow THEN clock_timestamp() END,
    denied_at = CASE WHEN NOT p_allow THEN clock_timestamp() END,
    answer_until = clock_timestamp() + interval '1 day'
  WHERE q.id = p_request AND q.user_id = uid
    AND (NOT p_allow OR CASE WHEN q.item_list IS NULL THEN p_kind IS NULL ELSE q.action ->> 'do' = p_kind END)
    AND (context.request_open(q) OR NOT p_allow AND context.password_allowed(q))
  RETURNING * INTO request;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF NOT p_allow THEN
    PERFORM context._count_denial(request.agent_id);
    DELETE FROM ingest.password_sign_ins s WHERE s.request_id = request.id;
  END IF;
  PERFORM context._log_request(request, CASE WHEN p_allow THEN 'allow' ELSE 'deny' END, 'console');
  -- For the log only. As its own agent_id, the change would have the rights of the assistant and not of the person.
  IF p_allow THEN PERFORM set_config('myctx.asked_by', request.agent_id, true); END IF;
  PERFORM set_config('myctx.reason', (
    SELECT btrim(left(concat_ws(': ', 'Asked by ' || coalesce(a.default_name, 'an unidentified app'), request.why), 500))
    FROM context.agents a WHERE a.user_id = uid AND a.agent_id = request.agent_id), true);
  RETURN context.request_action(request);
END;
$$;

-- Denial works for every action. Only the matching operation may claim a sealed list.
CREATE FUNCTION context.answer_request(p_request uuid, p_allow boolean) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context._answer_request(p_request, p_allow, NULL)
$$;

-- Keep the result of a change that the person just allowed, in the same transaction. It holds only IDs and revisions.
-- The titles come with the question for the result, because the assistant can have lost a record by then.
CREATE FUNCTION context.finish_request(
  p_request uuid, p_unchanged uuid[], p_files_left_out uuid[], p_purge_at timestamptz DEFAULT null,
  p_kept uuid[] DEFAULT '{}', p_files_stuck uuid[] DEFAULT '{}'
) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  UPDATE context.action_requests q SET unchanged = p_unchanged, files_left_out = p_files_left_out, purge_at = p_purge_at,
    kept = p_kept, files_stuck = p_files_stuck,
    revisions = ARRAY(SELECT r.revision FROM unnest(q.records) WITH ORDINALITY x (id, position)
      LEFT JOIN context.records r ON r.id = x.id ORDER BY x.position)
  WHERE q.id = p_request AND q.user_id = context._acting_enabled_user_id() AND context.is_console()
    AND q.done_at >= transaction_timestamp()
$$;

-- What became of a request, only for the assistant that asked, also after its limits changed. Everybody else gets no
-- row, and so does the assistant if the request ended or never existed, or if its sign-in cannot find what the request
-- is about: a token for files learns nothing about documents. It changes nothing.
--   pending: the person can answer until ends_at.
--   denied: it cannot ask about the same before ends_at.
--   done: the person allowed it. A record that the assistant cannot find any more has only its ID. For a secret of a
--     password manager it means that the assistant can get it once, after the person approved on the phone too.
CREATE FUNCTION context.request_result(p_request uuid) RETURNS TABLE (
  status text, ends_at timestamp with time zone, records jsonb, files_left_out jsonb, purge_at timestamptz, kept uuid[]
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN q.denied_at IS NOT NULL THEN 'denied' WHEN q.done_at IS NOT NULL THEN 'done' ELSE 'pending' END,
    q.answer_until,
    (SELECT coalesce(jsonb_agg(CASE WHEN r.id IS NULL THEN jsonb_build_object('id', x.id) ELSE jsonb_build_object(
        'id', r.id, 'kind', r.kind, 'title', r.title, 'revision', x.revision, 'changed', r.id <> ALL(q.unchanged)) END
        ORDER BY x.position), '[]')
      FROM unnest(q.records, q.revisions) WITH ORDINALITY x (id, revision, position)
      LEFT JOIN context.records r ON r.id = x.id AND context.my_record_access(r.id) >= 1),
    (SELECT coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object('id', r.id, 'title', r.title,
        'sensitive', r.sensitive, 'archived_at', r.archived_at,
        'cannot_change', CASE WHEN r.id = ANY(q.files_stuck) THEN true END))
        ORDER BY lower(r.title), r.id), '[]')
      FROM context.records r WHERE r.id = ANY(q.files_left_out) AND context.my_record_access(r.id) >= 1), q.purge_at,
    ARRAY(SELECT k.id FROM unnest(q.kept) WITH ORDINALITY k (id, position)
      WHERE context.my_record_access(k.id) >= 1 ORDER BY k.position)
  FROM context.action_requests q
  WHERE q.id = p_request AND q.user_id = context._acting_enabled_user_id() AND q.item_list IS NULL
    AND q.action ->> 'do' <> 'send_mail'
    AND q.agent_id = nullif(current_setting('myctx.agent_id', true), '') AND q.answer_until > clock_timestamp()
    AND (context.has_scope('context:read') OR context.has_scope('vault:read') AND q.circle IS NULL)
    AND NOT EXISTS (SELECT FROM context.records r WHERE r.id = ANY(q.records)
      AND NOT context.has_scope(CASE r.kind WHEN 'file' THEN 'vault:read' ELSE 'context:read' END))
    AND (q.denied_at IS NOT NULL OR context.request_open(q) OR context.password_allowed(q)
      OR q.done_at IS NOT NULL AND q.action ->> 'do' <> 'show_password')
$$;

-- End approvals and open questions. A denial stays, unless the person ends it.
CREATE FUNCTION context.end_grants(p_ids uuid[], p_actor text DEFAULT 'system') RETURNS integer
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  locked uuid[] := ARRAY(SELECT g.id FROM context.record_grants g
    WHERE g.id = ANY(p_ids) AND (g.denied_at IS NULL OR p_actor = 'console') ORDER BY g.id FOR UPDATE);
BEGIN
  PERFORM context._log_approval(g, CASE WHEN g.denied_at IS NULL THEN 'end' ELSE 'ask_again' END, p_actor)
    FROM context.record_grants g WHERE g.id = ANY(locked) AND NOT context.grant_ended(g);
  DELETE FROM context.record_grants WHERE id = ANY(locked);
  RETURN cardinality(locked);
END;
$$;

-- Lock the records of an owner that one transaction changes, and then all their approvals. The owner of p_circle can
-- take any record out of it that they can find, so those count too. Whoever has a record directly can give that up,
-- which ends only their own approvals. The triggers below end the approvals record by record, but everybody else locks
-- them by ID. Without this, each could wait for the other.
CREATE FUNCTION context.lock_approvals(p_records uuid[], p_circle text DEFAULT null) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  own uuid[] := ARRAY(SELECT x.id FROM unnest(p_records) x (id) WHERE context.my_record_access(x.id) = 3
    OR context.my_circle_access(p_circle) = 3 AND context.may_share(x.id)
      AND EXISTS (SELECT FROM context.record_circles l WHERE l.record_id = x.id AND l.circle = p_circle));
  me uuid := context.acting_user_id();
  mine uuid[] := ARRAY(SELECT m.record_id FROM context.record_members m
    WHERE m.record_id = ANY(p_records) AND m.user_id = me AND context.may_share(m.record_id));
BEGIN
  PERFORM FROM context.records WHERE id = ANY(own || mine) ORDER BY id FOR UPDATE;
  PERFORM FROM context.record_grants WHERE record_id = ANY(own) OR record_id = ANY(mine) AND user_id = me
    ORDER BY id FOR UPDATE;
END;
$$;

-- The person ends approvals. Returns how many there were. To deny an open question, answer it.
CREATE FUNCTION context.end_approvals(p_ids uuid[]) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT context.is_console() THEN
    RAISE EXCEPTION 'Only a person in the console can end an approval' USING ERRCODE = '42501';
  END IF;
  -- An answer replaces approvals, so do not run at the same time.
  PERFORM pg_advisory_xact_lock(hashtextextended(context.acting_user_id()::text, 507));
  RETURN context.end_grants(ARRAY(SELECT g.id FROM context.record_grants g
    WHERE g.id = ANY(p_ids) AND g.user_id = context.acting_user_id() AND g.level IS NOT NULL), 'console');
END;
$$;

-- The person lets an assistant ask again: all its denials end, and its pause. Returns how many denials there were.
CREATE FUNCTION context.end_denials(p_agent text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  ended integer;
BEGIN
  IF NOT context.is_console() THEN
    RAISE EXCEPTION 'Only a person in the console can end a denial' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  UPDATE context.agents SET denials = '{}' WHERE user_id = uid AND agent_id = p_agent;
  ended := context.end_grants(ARRAY(SELECT g.id FROM context.record_grants g
    WHERE g.user_id = uid AND g.agent_id = p_agent AND g.denied_at IS NOT NULL AND NOT context.grant_ended(g)), 'console');
  PERFORM context._log_request(q, 'ask_again', 'console') FROM context.action_requests q
    WHERE q.user_id = uid AND q.agent_id = p_agent AND q.denied_at IS NOT NULL AND q.answer_until > clock_timestamp();
  WITH gone AS (
    DELETE FROM context.action_requests q WHERE q.user_id = uid AND q.agent_id = p_agent AND q.denied_at IS NOT NULL
      AND q.answer_until > clock_timestamp() RETURNING q.id)
  SELECT ended + count(*) INTO ended FROM gone;
  RETURN ended;
END;
$$;

-- An assistant reads one version of a record with an approval: the text of a document, or the contents and
-- description of a file. p_id is the record, and without p_version it gives the current one. With p_is_version, p_id
-- is the version, because an old file and its first version can have the same ID. Nothing comes back without an
-- approval in force, and each read is logged. A program loads one file in many requests, so the same version of a
-- file is one entry in 10 minutes.
-- Call it after a save or lock_to_edit in the same transaction, not before, because it locks the approval.
CREATE FUNCTION context.read_approved(
  p_id uuid, p_version integer DEFAULT null, p_is_version boolean DEFAULT false
) RETURNS TABLE (
  record_id uuid,
  version_id uuid,
  version integer,
  title text,
  body text,
  sealed bytea,
  tags text[],
  starts_on timestamp with time zone,
  ends_on timestamp with time zone,
  mime_type text,
  external_uri text,
  size_bytes bigint,
  checksum text,
  uri text,
  data bytea,
  changed_at timestamp with time zone,
  changed_by text,
  actor_app text,
  change_reason text,
  replaced_at timestamp with time zone
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
  rec uuid := CASE WHEN p_is_version THEN (SELECT v.record_id FROM context.record_versions v WHERE v.id = p_id) ELSE p_id END;
  aid text := nullif(current_setting('myctx.agent_id', true), '');
  found_id uuid;
BEGIN
  SELECT v.id INTO found_id FROM context.record_versions v
    WHERE v.record_id = rec AND v.purge_at IS NULL
      AND (v.replaced_at IS NULL OR v.replaced_at > context.my_record_added_at(rec))
      AND CASE WHEN p_is_version THEN v.id = p_id WHEN p_version IS NOT NULL THEN v.version = p_version ELSE v.replaced_at IS NULL END;
  IF NOT FOUND THEN RETURN; END IF;
  -- If the approval ends at this moment, this waits and then finds nothing.
  UPDATE context.record_grants g SET last_read_at = clock_timestamp()
    WHERE g.record_id = rec AND g.user_id = context.acting_user_id() AND g.agent_id = aid AND g.level IS NOT NULL
      AND (g.binding IS NULL OR g.binding = nullif(current_setting('myctx.secret_client', true), '')::jsonb ->> 'binding')
      AND context.my_grant(rec) IS NOT NULL;
  IF NOT FOUND THEN RETURN; END IF;
  IF NOT EXISTS (
    SELECT FROM context.audit_log l JOIN context.records r ON r.id = l.record_id
    WHERE l.record_id = rec AND r.kind = 'file' AND l.changed_at > clock_timestamp() - interval '10 minutes' AND l.action = 'READ'
      AND l.changed_by = context.acting_user_id() AND l.version_id = found_id AND l.new_data ->> 'agent_id' = aid
  ) THEN
    PERFORM context.log_change(rec, 'READ', '{}', found_id, NULL, jsonb_build_object('agent_id', aid));
  END IF;
  RETURN QUERY
    SELECT v.record_id, v.id, v.version,
      -- A file has one name and description for all versions, and a version only those of its day.
      CASE WHEN v.replaced_at IS NULL THEN r.title::text ELSE v.title END,
      CASE WHEN v.replaced_at IS NULL THEN t.body::text ELSE v.body END,
      CASE WHEN v.replaced_at IS NULL THEN t.sealed::bytea ELSE v.sealed::bytea END,
      v.tags, v.starts_on, v.ends_on, v.mime_type::text, v.external_uri, v.size_bytes, v.checksum::text, b.uri, b.data,
      v.created_at, context.person_name(v.created_by), v.actor_app, v.change_reason::text, v.replaced_at
    FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
    JOIN context.record_texts t ON t.record_id = v.record_id LEFT JOIN context.blobs b ON b.sha256 = v.checksum
    WHERE v.id = found_id;
END;
$$;

-- The versions that an approval of the calling assistant opens, the newest first, without their texts. They are the
-- same ones as in read_approved. Whoever reads the record without an approval has record_history for that.
CREATE FUNCTION context.approved_history(p_record uuid, p_limit integer) RETURNS TABLE (
  version_id uuid,
  kind text,
  version integer,
  changed_at timestamp with time zone,
  changed_by text,
  actor_app text,
  change_reason text,
  changed_fields text[],
  title text,
  tags text[],
  starts_on timestamp with time zone,
  ends_on timestamp with time zone,
  mime_type text,
  external_uri text,
  size_bytes bigint,
  checksum text,
  body_chars integer
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT h.version_id, h.kind, h.version, h.changed_at, h.changed_by, h.actor_app, h.change_reason, h.changed_fields,
    h.title, h.tags, h.starts_on, h.ends_on, h.mime_type, h.external_uri, h.size_bytes, h.checksum, char_length(h.body)
  FROM context.record_history h
  WHERE h.record_id = p_record AND context.my_grant(p_record) IS NOT NULL AND NOT context.may_read(p_record)
    AND (h.replaced_at IS NULL OR h.replaced_at > (SELECT context.my_record_added_at(p_record)))
  ORDER BY h.version DESC LIMIT p_limit
$$;

-- The console calls this when a person opens a version of a record. Only sensitive ones are logged. A viewer
-- loads one file with many requests, so those of 10 minutes count as one.
CREATE FUNCTION context.log_opened(p_version uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  doc context.records;
BEGIN
  -- The rule for reading record_versions does not apply here, so ask the same.
  SELECT r.* INTO doc FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
    WHERE v.id = p_version AND context.is_console() AND context.may_read(r.id)
      AND (v.replaced_at IS NULL OR v.replaced_at > context.my_record_added_at(r.id))
      AND (v.purge_at IS NULL OR v.purge_at > clock_timestamp() AND context.my_record_access(r.id) = 3);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'permission denied: cannot open this version' USING ERRCODE = '42501';
  ELSIF NOT doc.sensitive THEN
    RETURN;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat(uid, p_version), 508));
  IF NOT EXISTS (
    SELECT FROM context.audit_log l
    WHERE l.record_id = doc.id AND l.changed_at > clock_timestamp() - interval '10 minutes' AND l.action = 'READ'
      AND l.changed_by = uid AND l.version_id = p_version AND NOT coalesce(l.new_data ? 'agent_id', false)
  ) THEN
    PERFORM context.log_change(doc.id, 'READ', '{}', p_version);
  END IF;
END;
$$;

-- Who opened a sensitive record, for its owners in the console. agent_id is empty for a person in the
-- console, and for an app that cannot be identified. The name that a person gave their assistant stays private.
CREATE FUNCTION context.record_reads(p_record uuid) RETURNS TABLE (
  read_at timestamp with time zone, person text, version integer, actor_app text, agent_id text, agent_name text
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT l.changed_at, context.person_name(l.changed_by), v.version, l.actor_app,
    CASE WHEN a.client_id IS DISTINCT FROM 'external-as' THEN l.new_data ->> 'agent_id' END, a.default_name
  FROM context.audit_log l LEFT JOIN context.record_versions v ON v.id = l.version_id
  LEFT JOIN context.agents a ON a.user_id = l.changed_by AND a.agent_id = l.new_data ->> 'agent_id'
  WHERE (SELECT context.is_console() AND context.my_record_access(p_record) = 3)
    AND l.record_id = p_record AND l.action = 'READ' AND l.changed_at >= (SELECT context.my_record_added_at(p_record))
  ORDER BY l.changed_at DESC, l.id DESC LIMIT 50
$$;
-- What an import read from a file, with an approval. Like the pages themselves only for the current version. This is
-- for ordinary files above the level of the assistant, because a sensitive file has no pages.
CREATE FUNCTION context.read_approved_pages(p_version uuid) RETURNS text
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT string_agg(p.body, E'\n\n' ORDER BY p.page_no)
  FROM context.read_approved(p_version, p_is_version => true) a JOIN context.record_pages p ON p.version_id = a.version_id
  WHERE a.replaced_at IS NULL
$$;
GRANT EXECUTE ON FUNCTION context.ask_access(uuid[], uuid[], text),
context.answer_question(uuid, uuid[], text[], text[]),
context.ask_action(jsonb, uuid[], text, text, boolean),
context.request_open(context.action_requests), context.password_allowed(context.action_requests),
context.request_action(context.action_requests),
context.agent_paused_until(context.agents),
context.answer_request(uuid, boolean),
context.finish_request(uuid, uuid[], uuid[], timestamptz, uuid[], uuid[]), context.request_result(uuid),
context.end_approvals(uuid[]), context.end_denials(text), context.lock_approvals(uuid[], text),
context.read_approved(uuid, integer, boolean), context.read_approved_pages(uuid),
context.approved_history(uuid, integer),
context.log_opened(uuid), context.record_reads(uuid) TO myctx_request;

-- context.record_grants
GRANT SELECT ON context.record_grants TO myctx_request;
CREATE POLICY own ON context.record_grants FOR SELECT
USING ((SELECT context.is_console()) AND user_id = context.acting_user_id() AND NOT context.grant_ended(record_grants));

-- context.action_requests
GRANT SELECT ON context.action_requests TO myctx_request;
-- Those that the person can answer, and those that they denied.
CREATE POLICY own ON context.action_requests FOR SELECT
USING (
  (SELECT context.is_console()) AND user_id = context.acting_user_id()
  AND (
    context.request_open(action_requests) OR context.password_allowed(action_requests)
    OR denied_at IS NOT null AND answer_until > clock_timestamp()
  )
);

-- mcp.approval_binding_key
GRANT SELECT ON mcp.approval_binding_key TO myctx_runtime;

-- mcp.approval_audit_corrections
GRANT SELECT ON mcp.approval_audit_corrections TO myctx_runtime;

-- End the approvals of everyone who lost a record, or whose assistant did. Someone who lost only one of
-- several ways to it keeps them.
CREATE FUNCTION context.retire_record_access() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  rec uuid;
  member uuid;
  group_name text;
  grants uuid[];
BEGIN
  CASE TG_TABLE_NAME
    WHEN 'record_members' THEN rec := OLD.record_id; member := OLD.user_id;
    WHEN 'record_circles' THEN rec := OLD.record_id;
    WHEN 'circle_members' THEN group_name := OLD.circle; member := OLD.user_id;
    WHEN 'circles' THEN group_name := OLD.name;
  END CASE;
  -- The circle or the record is locked already, by the change itself or by a trigger of 03 or 05, and
  -- answer_question waits for that. The records of a large circle are not locked.
  -- Lock the approvals before the check. If two sessions each take one way away, the second one then sees it.
  grants := ARRAY(SELECT g.id FROM context.record_grants g
    WHERE (g.record_id = rec OR EXISTS (
        SELECT FROM context.record_circles l WHERE l.record_id = g.record_id AND l.circle = group_name))
      AND (member IS NULL OR g.user_id = member) ORDER BY g.id FOR UPDATE);
  PERFORM context.end_grants(ARRAY(
    SELECT g.id FROM context.record_grants g WHERE g.id = ANY(grants)
      AND (context._account_record_access(g.record_id, g.user_id) < 1
        OR NOT context.agent_allows_record(g.user_id, g.agent_id, g.record_id))));
  RETURN NULL;
END;
$$;
-- Triggers run by name. These come after the one of 05 that locks the record.
CREATE TRIGGER trg_retire_record_access AFTER DELETE OR UPDATE OF record_id, user_id ON context.record_members
FOR EACH ROW EXECUTE FUNCTION context.retire_record_access();
CREATE TRIGGER trg_retire_record_access AFTER DELETE OR UPDATE OF record_id, circle ON context.record_circles
FOR EACH ROW EXECUTE FUNCTION context.retire_record_access();
CREATE TRIGGER trg_retire_record_access AFTER DELETE OR UPDATE OF circle, user_id ON context.circle_members
FOR EACH ROW EXECUTE FUNCTION context.retire_record_access();
CREATE TRIGGER trg_retire_record_access AFTER UPDATE OF archived_at ON context.circles
FOR EACH ROW
WHEN (old.archived_at IS null AND new.archived_at IS NOT null)
EXECUTE FUNCTION context.retire_record_access();

-- They also end when the record goes to the trash, and when an ordinary record becomes sensitive.
CREATE FUNCTION context.retire_changed_access() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.end_grants(ARRAY(SELECT id FROM context.record_grants WHERE record_id = NEW.id));
  RETURN NULL;
END;
$$;
CREATE TRIGGER retire_changed_access AFTER UPDATE ON context.records
FOR EACH ROW
WHEN (old.deleted_at IS null AND new.deleted_at IS NOT null OR new.sensitive AND NOT old.sensitive)
EXECUTE FUNCTION context.retire_changed_access();
