-- Only the owner of a connected account can use it, and the assistants that the owner lets use it.

-- The connected accounts of the person for the calling assistant, also those that it cannot use, so that it can tell
-- the person where an answer may be. Nothing from inside: no server, login or state.
CREATE FUNCTION context.my_accounts() RETURNS TABLE (id uuid, name text, kind text, access text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT c.id, c.name, c.kind, context.my_account_access(c.id) FROM ingest.connected_accounts c
  WHERE c.owner_user_id = context.acting_user_id() AND context.is_assistant() AND context.may_see_accounts()
  ORDER BY lower(c.name)
$$;
GRANT EXECUTE ON FUNCTION context.my_accounts() TO myctx_request;

-- End the requests about a connected account that its new setting does not allow any more: a question to use it, and a
-- secret that the person allowed but the assistant did not get yet. A denial stays, and so does the result of an
-- answer.
CREATE FUNCTION context._end_account_requests(uid uuid, account uuid) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  DELETE FROM context.action_requests q
  WHERE q.user_id = uid AND q.action ->> 'connected_account_id' = account::text AND q.denied_at IS NULL
    AND CASE q.action ->> 'do'
      WHEN 'use_account' THEN q.done_at IS NULL AND context._account_access(uid, q.agent_id, account) IS DISTINCT FROM 'ask'
      WHEN 'delete_connected_file' THEN q.done_at IS NULL
        AND context._account_access(uid, q.agent_id, account) IS DISTINCT FROM 'allow'
      WHEN 'send_mail' THEN q.done_at IS NULL
        AND context._account_access(uid, q.agent_id, account) IS DISTINCT FROM 'allow'
      WHEN 'delete_mail' THEN q.done_at IS NULL
        AND context._account_access(uid, q.agent_id, account) IS DISTINCT FROM 'allow'
      WHEN 'show_password' THEN context._account_access(uid, q.agent_id, account) IS DISTINCT FROM 'allow' END
$$;

-- Requests and settings are changed under this lock. A deletion waits for it before it locks an account, or it and an
-- answer could wait for each other.
CREATE FUNCTION context.lock_to_delete_account() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(context.acting_user_id()::text,507));
  RETURN NULL;
END;
$$;
CREATE TRIGGER lock_to_delete_account BEFORE DELETE ON ingest.connected_accounts
FOR EACH STATEMENT EXECUTE FUNCTION context.lock_to_delete_account();

-- Without the connected account there is nothing to allow any more.
CREATE FUNCTION context.end_requests_of_deleted_account() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  DELETE FROM context.action_requests q WHERE (q.item_list IS NOT NULL OR q.action ->> 'do' = 'send_mail')
    AND q.user_id = OLD.owner_user_id AND q.action ->> 'connected_account_id' = OLD.id::text;
  PERFORM context._end_account_requests(OLD.owner_user_id,OLD.id);
  RETURN NULL;
END;
$$;
CREATE TRIGGER end_requests_of_deleted_account AFTER DELETE ON ingest.connected_accounts
FOR EACH ROW EXECUTE FUNCTION context.end_requests_of_deleted_account();

-- The person sets what assistants may do with a connected account. It does not change those with a setting of
-- their own.
CREATE FUNCTION context.set_account_access(account uuid, p_access text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid uuid := context._acting_enabled_user_id();
BEGIN
  IF NOT context.is_console() OR p_access IS NULL THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  -- Nothing to do, and nothing for the log.
  IF EXISTS (SELECT FROM ingest.connected_accounts WHERE id = account AND owner_user_id = uid AND assistant_access = p_access)
    THEN RETURN true; END IF;
  UPDATE ingest.connected_accounts SET assistant_access = p_access WHERE id = account AND owner_user_id = uid;
  IF NOT FOUND THEN RETURN false; END IF;
  PERFORM context._end_account_requests(uid,account);
  INSERT INTO mcp.auth_audit_log(occurred_at,user_id,action,actor,details)
    VALUES(clock_timestamp(),uid,'account.access','console',jsonb_build_object('connected_account_id',account,'access',p_access));
  RETURN true;
END;
$$;
GRANT EXECUTE ON FUNCTION context.set_account_access(uuid, text) TO myctx_request;

-- The person sets it for one assistant, or with NULL lets the setting of the account count again. An app that cannot be
-- identified gets none.
CREATE FUNCTION context.set_agent_account(aid text, account uuid, p_access text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid uuid := context._acting_enabled_user_id();
BEGIN
  IF NOT context.is_console() THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  IF NOT EXISTS (SELECT FROM ingest.connected_accounts WHERE id = account AND owner_user_id = uid)
     OR NOT EXISTS (SELECT FROM context.agents WHERE user_id = uid AND agent_id = aid AND client_id IS DISTINCT FROM 'external-as')
     THEN RETURN false; END IF;
  IF p_access IS NULL THEN
    DELETE FROM context.agent_accounts WHERE user_id = uid AND agent_id = aid AND connected_account_id = account;
  ELSE
    INSERT INTO context.agent_accounts VALUES(uid,aid,account,p_access)
      ON CONFLICT (user_id,agent_id,connected_account_id) DO UPDATE SET access = excluded.access;
  END IF;
  PERFORM context._end_account_requests(uid,account);
  INSERT INTO mcp.auth_audit_log(occurred_at,user_id,action,actor,details)
    VALUES(clock_timestamp(),uid,'agent.account','console',
      jsonb_build_object('agent_id',aid,'connected_account_id',account,'access',p_access));
  RETURN true;
END;
$$;
GRANT EXECUTE ON FUNCTION context.set_agent_account(text, uuid, text) TO myctx_request;

-- context.agent_accounts
GRANT SELECT ON context.agent_accounts TO myctx_request;
CREATE POLICY console_read ON context.agent_accounts FOR SELECT
USING ((SELECT context.is_console()) AND user_id = context.acting_user_id());

-- Whether the connected account did not change since the sync began, and the sync is still at this place, or at none.
CREATE FUNCTION context.lock_sync_connected_account(
  src uuid, revision timestamp with time zone, sync_part text, known_place jsonb
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM FROM ingest.connected_accounts s WHERE s.id=src AND s.enabled AND s.updated_at=revision
        AND s.owner_user_id=context._acting_enabled_user_id()
        AND current_setting('myctx.actor',true)='email-sync' AND NOT context.is_assistant()
        AND context.has_scope('context:write')
        FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    RETURN (SELECT p.place FROM ingest.sync_places p WHERE p.connected_account_id=src AND p.part=sync_part)
        IS NOT DISTINCT FROM known_place;
END;
$$;
GRANT EXECUTE ON FUNCTION context.lock_sync_connected_account(uuid, timestamp with time zone, text, jsonb)
TO myctx_request;

-- The sensitive records of the caller that came from one of these mails, scans or conversations and, with p_files, the
-- sensitive files that came with them or are on such a record.
CREATE FUNCTION context._sensitive_with_keys(p_keys text[], p_files boolean) RETURNS SETOF context.records
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT s.* FROM context.records s
  WHERE s.id IN (
      SELECT i.record_id FROM context.record_imports i WHERE i.external_key = ANY(p_keys)
      UNION ALL
      SELECT l.to_id FROM context.record_imports i JOIN context.record_links l ON l.from_id = i.record_id
      WHERE p_files AND l.relation = 'attachment' AND i.external_key = ANY(p_keys))
    AND s.sensitive AND (p_files OR s.kind = 'document')
    AND context._account_record_access(s.id, context._acting_enabled_user_id()) >= 1
$$;

-- Which of these import keys belong to something in the trash, until the clean-up removes it. A person sees such a mail
-- or document as dismissed. An assistant must not learn that it was there, so the server hides it. If the person
-- imported it again, only a sensitive one still counts, and so does the key of a conversation, because it can get new
-- replies. A document from Paperless counts too while only its file is in the trash, because the file is what
-- Paperless has.
CREATE FUNCTION context.deleted_imports(p_keys text[]) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH known AS (
    SELECT r.kind, r.sensitive, r.created_at, r.deleted_at, i.external_key
    FROM context.record_imports i JOIN context.records r ON r.id = i.record_id
    WHERE i.external_key = ANY(p_keys) AND context.may_use_account(context._account_of_key(i.external_key))
      AND (r.kind = 'document' OR i.external_key LIKE 'paperless:%')
      AND context._account_record_access(r.id, context._acting_enabled_user_id()) >= 1)
  SELECT DISTINCT k.external_key FROM known k
  WHERE k.deleted_at IS NOT NULL AND (k.sensitive OR k.external_key NOT LIKE 'thread:%' AND NOT EXISTS (
    SELECT FROM known other WHERE other.external_key = k.external_key AND other.deleted_at IS NULL
      -- The document that a deleted file was on is not a new import.
      AND (other.kind = k.kind OR other.kind = 'document' AND other.created_at > k.deleted_at)))
$$;
GRANT EXECUTE ON FUNCTION context.deleted_imports(text[]) TO myctx_request;

-- Whether a mail was imported or dismissed before, alone or as part of a conversation. The background sync asks this,
-- also about the trash, so that it does not bring back what a person deleted. An import that a person asks for may do
-- that. The keys of the conversations that the mail names count only for sensitive ones, so that no ordinary copy of a
-- new reply appears beside them.
CREATE FUNCTION context.mail_is_known(p_keys text[]) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT NOT context.is_assistant() AND context.may_see_accounts() AND (EXISTS (
    SELECT FROM context.record_imports i JOIN context.records r ON r.id = i.record_id
    WHERE i.external_key = ANY(p_keys) AND i.external_key LIKE 'email:%' AND r.kind = 'document'
      AND context._account_record_access(r.id, context._acting_enabled_user_id()) >= 1)
    OR EXISTS (
      SELECT FROM ingest.email_triage t WHERE t.external_key = ANY(p_keys) AND t.owner_user_id = context._acting_enabled_user_id())
    OR EXISTS (SELECT FROM context._sensitive_with_keys(p_keys, true)))
$$;
GRANT EXECUTE ON FUNCTION context.mail_is_known(text[]) TO myctx_request;

-- Which of these imports are saved as sensitive records, also ones that the assistant cannot find. It needs an
-- approval for them before it gets the original from the mailbox or from Paperless, with p_files also for the
-- files. Nobody can approve one in the trash, so there the server says that the original does not exist. After its last
-- day in the trash it no longer counts. p_checked is a record that the assistant adds replies to. It was checked before
-- and keeps its files, also deleted ones, so neither counts.
CREATE FUNCTION context.sensitive_imports(p_keys text[], p_files boolean, p_checked uuid DEFAULT null)
RETURNS TABLE (record_id uuid, deleted boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT s.id, s.deleted_at IS NOT NULL FROM context._sensitive_with_keys(
    ARRAY(SELECT k.key FROM unnest(p_keys) k (key) WHERE context.may_use_account(context._account_of_key(k.key))), p_files) s
  WHERE context.is_assistant() AND (s.purge_at IS NULL OR s.purge_at > clock_timestamp())
    AND s.id IS DISTINCT FROM p_checked AND NOT EXISTS (
      SELECT FROM context.record_links l WHERE l.from_id = p_checked AND l.to_id = s.id AND l.relation = 'attachment')
  ORDER BY s.id
$$;
GRANT EXECUTE ON FUNCTION context.sensitive_imports(text[], boolean, uuid) TO myctx_request;

-- The server has to find a connected account before it knows the person. It gets no names, settings or passwords.
CREATE FUNCTION ingest.connected_accounts_to_sync() RETURNS TABLE (connected_account_id uuid, owner_user_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT s.id, s.owner_user_id
  FROM ingest.connected_accounts s JOIN context.users u ON u.id = s.owner_user_id AND u.enabled
  WHERE s.enabled
  ORDER BY s.next_sync_at NULLS FIRST, s.created_at;
$$;
GRANT EXECUTE ON FUNCTION ingest.connected_accounts_to_sync() TO myctx_runtime;

-- The right to sync this connected account, or without p_account the next one whose turn it is. No row if somebody
-- else has it or nothing is due. It is for longer than a sync may take, so it only runs out if nobody gave it back.
-- It changes the revision, which each save of a sync compares, so a worker that lost its claim saves nothing.
CREATE FUNCTION ingest.claim_sync(p_seconds integer, p_account uuid DEFAULT null)
RETURNS TABLE (ticket uuid, connected_account_id uuid, owner_user_id uuid, revision timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH claimed AS (
    INSERT INTO ingest.sync_claims AS c (connected_account_id, ticket, expires_at)
    SELECT s.id, gen_random_uuid(), clock_timestamp() + make_interval(secs => p_seconds)
    FROM ingest.connected_accounts s JOIN context.users u ON u.id = s.owner_user_id AND u.enabled
    WHERE CASE WHEN p_account IS NOT NULL THEN s.id = p_account ELSE
        s.enabled AND NOT s.login_refused AND s.kind = 'imap' AND coalesce(s.config->>'sync_mode', 'auto') <> 'manual'
        AND (s.next_sync_at IS NULL OR s.next_sync_at <= now()) END
      AND NOT EXISTS (
        SELECT FROM ingest.sync_claims o WHERE o.connected_account_id = s.id AND o.expires_at > clock_timestamp())
    ORDER BY s.next_sync_at NULLS FIRST, s.created_at LIMIT 1
    FOR NO KEY UPDATE OF s SKIP LOCKED
    -- Somebody else was faster.
    ON CONFLICT (connected_account_id) DO UPDATE SET ticket = excluded.ticket, expires_at = excluded.expires_at
      WHERE c.expires_at <= clock_timestamp()
    RETURNING c.ticket, c.connected_account_id
  )
  UPDATE ingest.connected_accounts s SET updated_at = clock_timestamp()
  FROM claimed c WHERE s.id = c.connected_account_id
  RETURNING c.ticket, s.id, s.owner_user_id, s.updated_at;
$$;
GRANT EXECUTE ON FUNCTION ingest.claim_sync(integer, uuid) TO myctx_runtime;

-- With p_again_in, the next turn of the connected account is only after so many seconds.
CREATE FUNCTION ingest.release_sync(p_ticket uuid, p_again_in integer DEFAULT null) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  UPDATE ingest.connected_accounts SET next_sync_at = clock_timestamp() + make_interval(secs => p_again_in)
  WHERE p_again_in IS NOT NULL
    AND id = (SELECT connected_account_id FROM ingest.sync_claims WHERE ticket = p_ticket);
  DELETE FROM ingest.sync_claims WHERE ticket = p_ticket;
$$;
GRANT EXECUTE ON FUNCTION ingest.release_sync(uuid, integer) TO myctx_runtime;

-- What an assistant filled in for a new connected account. The person finishes it in the console.
CREATE FUNCTION context.issue_setup_draft(token_hash bytea, details jsonb) RETURNS timestamp with time zone
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := context.acting_person();
    issued timestamptz;
    until_at timestamptz;
BEGIN
    -- Issuance and the audit entry run as one request. The caller cannot choose an owner.
    IF uid IS NULL OR NOT context.has_scope('context:write') OR NOT context.may_see_accounts()
       OR NOT (context.is_console() OR context.is_assistant()) THEN
        RAISE EXCEPTION 'Cannot create a setup link' USING ERRCODE = '42501';
    END IF;
    IF jsonb_typeof(details) IS DISTINCT FROM 'object' OR details->>'kind' = 'bitwarden'
       OR (details ? 'connected_account_id' AND (
           details - 'connected_account_id' <> '{}'::jsonb OR NOT EXISTS (
             SELECT FROM ingest.connected_accounts c
             WHERE c.id = (details->>'connected_account_id')::uuid AND c.owner_user_id = uid
               AND c.kind <> 'bitwarden' AND context.may_use_account(c.id)))) THEN
        RAISE EXCEPTION 'Cannot use these settings for a setup link' USING ERRCODE = '42501';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('myctx:drafts:'||uid,0));
    PERFORM pg_advisory_xact_lock(hashtextextended('myctx:drafts:capacity',0));
    issued := clock_timestamp();
    IF (SELECT count(*) FROM mcp.setup_drafts WHERE expires_at>issued AND owner_id=uid)>=20
       OR (SELECT count(*) FROM mcp.setup_drafts WHERE expires_at>issued)>=200 THEN
        DELETE FROM mcp.setup_drafts WHERE digest=(
            SELECT digest FROM mcp.setup_drafts WHERE owner_id=uid AND expires_at>issued
            ORDER BY issued_at,digest LIMIT 1 FOR UPDATE);
        IF NOT FOUND THEN RETURN NULL; END IF;
    END IF;
    until_at := issued+interval '15 minutes';
    INSERT INTO mcp.setup_drafts VALUES(token_hash,uid,details,issued,until_at);
    RETURN until_at;
END;
$$;
GRANT EXECUTE ON FUNCTION context.issue_setup_draft(bytea, jsonb) TO myctx_request;

CREATE FUNCTION mcp.take_setup_draft(token_hash bytea, uid uuid) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM mcp.setup_drafts WHERE digest=token_hash AND owner_id=uid
        AND expires_at>clock_timestamp() RETURNING payload
$$;
GRANT EXECUTE ON FUNCTION mcp.take_setup_draft(bytea, uuid) TO myctx_runtime;

-- Setup drafts that nobody opened, and requests to a phone whose time is over.
CREATE FUNCTION ingest.prune_expired() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM mcp.setup_drafts WHERE digest IN (SELECT digest FROM mcp.setup_drafts
        WHERE expires_at<=statement_timestamp() ORDER BY expires_at LIMIT 1000 FOR UPDATE SKIP LOCKED);
    -- Few, because a person clicks for each.
    DELETE FROM ingest.password_sign_ins WHERE ends_at<=statement_timestamp();
$$;
GRANT EXECUTE ON FUNCTION ingest.prune_expired() TO myctx_runtime;

-- ingest.connected_accounts
GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.connected_accounts TO myctx_request;
-- An assistant only reads them. The person adds, changes and deletes them in the console.
-- Of one that it may not use it does not even see the row, only what context.my_accounts returns. The other tables
-- follow this one.
CREATE POLICY may_use ON ingest.connected_accounts AS RESTRICTIVE
USING (context.is_console() OR context.may_use_account(id));
CREATE POLICY own_read ON ingest.connected_accounts FOR SELECT
USING (owner_user_id = context.acting_user_id());
CREATE POLICY own_insert ON ingest.connected_accounts FOR INSERT
WITH CHECK (owner_user_id = context.acting_user_id() AND context.is_console());
-- The sync of the server writes when it ran, also if an assistant started it.
CREATE POLICY own_update ON ingest.connected_accounts FOR UPDATE
USING (
  owner_user_id = context.acting_user_id() AND NOT context.is_assistant() AND context.has_scope('context:write')
);
CREATE POLICY own_delete ON ingest.connected_accounts FOR DELETE
USING (owner_user_id = context.acting_user_id() AND context.is_console());

-- ingest.sync_places
GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.sync_places TO myctx_request;
-- The subquery follows the rules of ingest.connected_accounts.
CREATE POLICY own_connected_account ON ingest.sync_places
USING (
  NOT context.is_assistant() AND context.has_scope('context:write')
  AND EXISTS (
    SELECT FROM ingest.connected_accounts s
    WHERE s.id = sync_places.connected_account_id
  )
);

-- ingest.password_lists
GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.password_lists TO myctx_request;
CREATE POLICY own_connected_account ON ingest.password_lists
USING (
  context.is_console() AND EXISTS (
    SELECT FROM ingest.connected_accounts s
    WHERE s.id = password_lists.connected_account_id
  )
);

-- An assistant that finds the connected account reads its list too, but not during a pause. It never sees the request
-- to the phone.
CREATE POLICY assistant_read ON ingest.password_lists FOR SELECT
USING (
  EXISTS (
    SELECT FROM ingest.connected_accounts s
    WHERE s.id = password_lists.connected_account_id AND s.enabled
  )
);

-- ingest.password_sign_ins
GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.password_sign_ins TO myctx_request;
CREATE POLICY own_connected_account ON ingest.password_sign_ins
USING (
  context.is_console() AND EXISTS (
    SELECT FROM ingest.connected_accounts s
    WHERE s.id = password_sign_ins.connected_account_id
  )
)
WITH CHECK (
  context.is_console() AND EXISTS (
    SELECT FROM ingest.connected_accounts s
    WHERE s.id = password_sign_ins.connected_account_id
  )
  AND (request_id IS null OR EXISTS (
    SELECT FROM context.action_requests q
    WHERE
      q.id = password_sign_ins.request_id
      AND q.action ->> 'connected_account_id' = password_sign_ins.connected_account_id::text
      AND context.password_allowed(q)
  ))
);

-- When the other server can be asked again if the person answered. NULL if nobody asked it yet. Vaultwarden allows an
-- address 50 requests at once and then one a minute (`unauthenticated_ratelimit_*` in its `src/config.rs`). Every 4
-- seconds in the first of the 15 minutes and every 20 seconds after it are about 57. It allows about 65 in that time.
CREATE FUNCTION ingest.next_phone_poll(s ingest.password_sign_ins) RETURNS timestamptz
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT s.polled_at
    + CASE WHEN s.ends_at > now() + interval '14 minutes' THEN interval '4 seconds' ELSE interval '20 seconds' END
$$;
CREATE FUNCTION ingest.may_poll_phone(s ingest.password_sign_ins) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT s.ends_at > now() AND coalesce(ingest.next_phone_poll(s) <= now(), true)
$$;
GRANT EXECUTE ON FUNCTION ingest.next_phone_poll(ingest.password_sign_ins),
ingest.may_poll_phone(ingest.password_sign_ins) TO myctx_request;

-- The request of the calling assistant for one secret, if the person allowed it and nobody got the secret yet.
CREATE FUNCTION context._my_password_request(p_request uuid) RETURNS SETOF context.action_requests
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT q.* FROM context.action_requests q
  WHERE q.id = p_request AND q.user_id = context._acting_enabled_user_id()
    AND q.agent_id = nullif(current_setting('myctx.agent_id', true), '')
    AND context.may_use_account((q.action ->> 'connected_account_id')::uuid) AND context.password_allowed(q)
$$;

-- Where the assistant that asked for a secret looks for the answer of the phone. No row if that is over.
--   action: which secret it is.
--   sign_in: what the other server needs. Missing if it was asked a moment ago, or if nobody can answer.
--   again_in: after how many seconds it can be asked again. Missing if nobody can answer on the phone any more. Then
--     the console has to ask the phone again.
CREATE FUNCTION context.poll_password_request(p_request uuid) RETURNS TABLE (
  action jsonb, sign_in bytea, again_in integer
)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH mine AS (SELECT * FROM context._my_password_request(p_request)), due AS (
    UPDATE ingest.password_sign_ins s SET polled_at = now() FROM mine m
    WHERE s.request_id = m.id AND ingest.may_poll_phone(s)
    RETURNING s.sign_in)
  SELECT m.action, (SELECT d.sign_in FROM due d),
    (SELECT greatest(ceil(extract(EPOCH FROM ingest.next_phone_poll(s) - now())), 1)::integer
      FROM ingest.password_sign_ins s WHERE s.request_id = m.id AND s.ends_at > now())
  FROM mine m
$$;

-- What the phone answered to this sign-in. Only one call gets true, so whoever gets it for approved reads the secret,
-- and nobody can read it again. No change of what the assistant may do runs at the same time.
--   approved: the request ends, and the log says which secret the assistant may read. If the time of the sign-in is
--     over, only that ends, and the caller gets false. The other server would not open anything for it.
--   denied: as if the person had denied it in the console.
--   gone: the console can ask the phone again.
CREATE FUNCTION context.end_password_sign_in(p_request uuid, p_sign_in bytea, p_answer text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  request context.action_requests;
  in_time boolean;
BEGIN
  IF p_answer NOT IN ('approved', 'denied', 'gone') THEN
    RAISE EXCEPTION 'Unknown answer' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(context._acting_enabled_user_id()::text, 507));
  SELECT * INTO request FROM context._my_password_request(p_request);
  DELETE FROM ingest.password_sign_ins s WHERE s.request_id = request.id AND s.sign_in = p_sign_in
  RETURNING s.ends_at > clock_timestamp() INTO in_time;
  IF NOT FOUND OR p_answer = 'approved' AND NOT in_time THEN RETURN false; END IF;
  IF p_answer = 'approved' THEN
    PERFORM context._log_request(request, 'use', 'mcp');
    DELETE FROM context.action_requests q WHERE q.id = request.id;
  ELSIF p_answer = 'denied' THEN
    UPDATE context.action_requests q SET done_at = NULL, denied_at = clock_timestamp(),
      answer_until = clock_timestamp() + interval '1 day' WHERE q.id = request.id;
    PERFORM context._count_denial(request.agent_id), context._log_request(request, 'deny', 'phone');
  END IF;
  RETURN true;
END;
$$;
GRANT EXECUTE ON FUNCTION context.poll_password_request(uuid),
context.end_password_sign_in(uuid, bytea, text) TO myctx_request;

-- ingest.mail_changes
GRANT SELECT ON ingest.mail_changes TO myctx_request;
-- The subquery follows the rules of ingest.connected_accounts.
CREATE POLICY own_connected_account ON ingest.mail_changes FOR SELECT
USING (EXISTS (
  SELECT FROM ingest.connected_accounts s
  WHERE s.id = mail_changes.connected_account_id
));

-- The person has seen on the page of the account that assistants can also change mails.
CREATE FUNCTION context.explain_mail_changes(account uuid) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  UPDATE ingest.connected_accounts SET changes_explained_at = now()
  WHERE id = account AND owner_user_id = context._acting_enabled_user_id() AND context.is_console()
    AND changes_explained_at IS NULL
$$;

-- Only the new page explains moving items to the trash. A click in an older client cannot grant this.
CREATE FUNCTION context.explain_account_changes(account uuid) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  UPDATE ingest.connected_accounts SET changes_explained_at = coalesce(changes_explained_at, now()),
    account_changes_explained_at = coalesce(account_changes_explained_at, now())
  WHERE id = account AND owner_user_id = context._acting_enabled_user_id() AND context.is_console()
    AND (changes_explained_at IS NULL OR account_changes_explained_at IS NULL)
$$;

-- Refuse somebody who may not change mails in this account now, or if it is paused. An assistant needs the level Edit
-- and may do it only after the person knows about it. A worker of the server never does it.
CREATE FUNCTION context.check_mail_change(account uuid) RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT (context.is_console() OR context.is_assistant()) OR context.may_use_account(account) IS NOT TRUE
    OR NOT EXISTS (SELECT FROM ingest.connected_accounts c WHERE c.id = account AND c.enabled) THEN
    RAISE EXCEPTION 'connected account not found' USING ERRCODE = 'P0002';
  ELSIF context.my_level('document') < 3 THEN
    RAISE EXCEPTION 'permission denied: this assistant cannot change mails'
      USING ERRCODE = '42501', DETAIL = 'assistant_cannot_change_mail';
  ELSIF context.is_assistant()
    AND EXISTS (SELECT FROM ingest.connected_accounts c WHERE c.id = account AND c.changes_explained_at IS NULL) THEN
    RAISE EXCEPTION 'permission denied: the person does not know yet that assistants can change mails'
      USING ERRCODE = '42501', DETAIL = 'mail_changes_not_explained';
  END IF;
END;
$$;

-- The assistant checks this before looking in the mailbox. A previous notice covered only archive and drafts.
CREATE FUNCTION context.check_mail_delete(account uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.check_mail_change(account);
  IF NOT EXISTS (SELECT FROM ingest.connected_accounts c WHERE c.id = account AND c.kind = 'imap') THEN
    RAISE EXCEPTION 'mailbox not found' USING ERRCODE = 'P0002';
  ELSIF EXISTS (SELECT FROM ingest.connected_accounts c WHERE c.id = account AND c.account_changes_explained_at IS NULL) THEN
    RAISE EXCEPTION 'new account changes not explained' USING ERRCODE = '42501', DETAIL = 'account_changes_not_explained';
  END IF;
END;
$$;

-- Save what the server is about to do, before it asks the mail server. One entry in the log is for the whole call.
CREATE FUNCTION context._begin_mail_changes(
  account uuid, p_action text, p_ids uuid[], p_keys text[], p_undoes uuid[], p_sealed bytea[], p_seconds integer
) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  call uuid;
BEGIN
  PERFORM context.check_mail_change(account);
  -- Two calls at once could copy the same mail twice.
  PERFORM FROM ingest.connected_accounts c WHERE c.id = account FOR NO KEY UPDATE;
  IF EXISTS (
    SELECT FROM ingest.mail_changes m
    WHERE m.connected_account_id = account AND m.external_key = ANY(p_keys) AND m.runs_until > clock_timestamp()) THEN
    RAISE EXCEPTION 'another call moves one of these mails now' USING ERRCODE = '55P03';
  END IF;
  IF context.is_assistant() OR p_action IN ('delete', 'send') THEN
    INSERT INTO context.audit_log (table_name, action, space, changed_by, actor_app, change_reason, new_data)
    SELECT 'ingest.mail_changes', 'INSERT', context.acting_user(), context.acting_person(), context.acting_app(),
      nullif(btrim(current_setting('myctx.reason', true)), ''), jsonb_build_object('action', p_action, 'account', c.name)
    FROM ingest.connected_accounts c WHERE c.id = account
    RETURNING call_id INTO call;
  END IF;
  INSERT INTO ingest.mail_changes (id, connected_account_id, call_id, action, external_key, undoes, sealed, runs_until)
  SELECT m.id, account, call, p_action, m.key, m.undoes, m.sealed, clock_timestamp() + make_interval(secs => p_seconds)
  FROM unnest(p_ids, p_keys, p_undoes, p_sealed) m (id, key, undoes, sealed);
END;
$$;

-- Only the sealed snapshot reaches PostgreSQL. Each readable key is an opaque reference from this mailbox.
CREATE FUNCTION context.ask_mail_delete(
  account uuid, revision timestamptz, p_keys text[], p_why text, p_id uuid, p_list bytea, p_digest text
) RETURNS TABLE (status text, ends_at timestamptz, request_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT context.is_assistant() OR account IS NULL OR p_digest IS NULL OR nullif(btrim(p_why), '') IS NULL
    OR coalesce(cardinality(p_keys), 0) NOT BETWEEN 1 AND 100 OR EXISTS (
      SELECT FROM unnest(p_keys) k (key) WHERE context._account_of_key(k.key) IS DISTINCT FROM account
        OR k.key !~ '^email:[0-9a-f]{32}:[0-9a-f]{24}$') THEN
    RAISE EXCEPTION 'invalid mailbox request' USING ERRCODE = '42501';
  END IF;
  PERFORM context.check_mail_delete(account);
  RETURN QUERY SELECT * FROM context._ask_action(
    jsonb_build_object('do', 'delete_mail', 'connected_account_id', account,
      'keys', p_keys, 'digest', p_digest::context.sha256_hex),
    '{}', NULL, p_why, true, p_id, p_list, revision);
END;
$$;

-- Archive, move back or save a draft. Nobody may bypass the list and click to put mail in the trash.
CREATE FUNCTION context.begin_mail_changes(
  account uuid, p_action text, p_ids uuid[], p_keys text[], p_undoes uuid[], p_sealed bytea[], p_seconds integer
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF p_action IN ('delete', 'send') THEN
    RAISE EXCEPTION 'only the person can allow this change' USING ERRCODE = '42501', DETAIL = 'person_required';
  END IF;
  PERFORM context._begin_mail_changes(account, p_action, p_ids, p_keys, p_undoes, p_sealed, p_seconds);
END;
$$;

-- The person claims one immutable list. A null ID stands for an item that stays.
CREATE FUNCTION context._claim_items(p_request uuid, p_kind text, p_ids uuid[], p_saved_keys text[])
RETURNS TABLE (account uuid, ids uuid[], keys text[])
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  action jsonb;
  asking_agent text;
BEGIN
  action := context._answer_request(p_request, true, p_kind);
  IF action IS NULL THEN RETURN; END IF;
  account := (action ->> 'connected_account_id')::uuid;
  SELECT q.agent_id INTO asking_agent FROM context.action_requests q
  JOIN context.agents a USING (user_id, agent_id)
  JOIN ingest.connected_accounts c ON c.id = account AND c.owner_user_id = q.user_id
  WHERE q.id = p_request AND c.enabled AND q.account_revision >= c.requests_since
    AND c.account_changes_explained_at IS NOT NULL
    AND (p_kind <> 'send_mail' OR c.mail_setup_id = (q.action ->> 'setup_id')::uuid)
    AND CASE WHEN p_kind IN ('delete_mail', 'send_mail') THEN c.kind = 'imap' AND c.changes_explained_at IS NOT NULL
      ELSE c.kind = 'paperless' END
    AND a.access_revision = q.access_revision
    AND a.level = 'edit' AND NOT a.selected_only AND a.client_id <> 'external-as'
    AND context._account_access(q.user_id, q.agent_id, account) = 'allow'
  FOR NO KEY UPDATE OF c;
  IF NOT FOUND THEN RAISE EXCEPTION 'connected account no longer available' USING ERRCODE = 'P0002'; END IF;
  IF p_kind = 'send_mail' THEN
    -- A single message. There are no original keys in the public action.
    ids := p_ids;
    keys := '{}';
  ELSE
    IF cardinality(p_ids) IS DISTINCT FROM jsonb_array_length(action -> 'keys')
      OR array_ndims(p_ids) <> 1 OR array_lower(p_ids, 1) <> 1 THEN
      RAISE EXCEPTION 'invalid selection of items' USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(x.id ORDER BY x.n), array_agg(action -> 'keys' ->> (x.n::integer - 1) ORDER BY x.n)
    INTO ids, keys FROM unnest(p_ids) WITH ORDINALITY x (id, n) WHERE x.id IS NOT NULL;
    IF ids IS NULL OR cardinality(ids) <> (SELECT count(DISTINCT id) FROM unnest(ids) x (id)) THEN
      RAISE EXCEPTION 'choose items from the list' USING ERRCODE = '22023';
    END IF;
  END IF;
  -- Recheck the copies that the requesting assistant had to be allowed to open before asking.
  IF EXISTS (SELECT FROM context.deleted_imports(keys || p_saved_keys)) OR EXISTS (
    SELECT FROM context._sensitive_with_keys(keys || p_saved_keys, p_kind = 'delete_connected_file') r
    WHERE (r.purge_at IS NULL OR r.purge_at > clock_timestamp()) AND NOT EXISTS (
      SELECT FROM context.record_grants g WHERE g.record_id = r.id AND g.agent_id = asking_agent
        AND g.user_id = context.acting_user_id() AND g.level IS NOT NULL
        AND (p_kind <> 'send_mail' OR g.binding IS NULL) AND NOT context.grant_ended(g))) THEN
    RAISE EXCEPTION 'the assistant cannot open the original any more'
      USING ERRCODE = '42501', DETAIL = 'original_no_longer_available';
  END IF;
  UPDATE context.action_requests SET item_changes = p_ids WHERE id = p_request;
  RETURN NEXT;
END;
$$;

-- The sealed rows correspond to the selected mails in list order.
CREATE FUNCTION context.claim_mail_delete(
  p_request uuid, p_ids uuid[], p_sealed bytea[], p_saved_keys text[], p_seconds integer, p_undoes uuid[] DEFAULT null
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  account uuid;
  ids uuid[];
  keys text[];
BEGIN
  SELECT * INTO account, ids, keys FROM context._claim_items(p_request, 'delete_mail', p_ids, p_saved_keys);
  IF NOT FOUND THEN RETURN false; END IF;
  IF cardinality(ids) IS DISTINCT FROM cardinality(p_sealed) OR array_position(p_sealed, NULL) IS NOT NULL THEN
    RAISE EXCEPTION 'the list of mails has changed' USING ERRCODE = '22023';
  END IF;
  IF p_undoes IS NOT NULL AND (cardinality(p_undoes) <> cardinality(ids) OR EXISTS (
    SELECT FROM unnest(p_undoes, keys) x (id, key) WHERE x.id IS NOT NULL AND NOT EXISTS (
      SELECT FROM ingest.mail_changes m WHERE m.id = x.id AND m.action = 'archive'
        AND m.connected_account_id = account AND m.external_key = x.key))) THEN
    RAISE EXCEPTION 'invalid archive reference' USING ERRCODE = '22023';
  END IF;
  PERFORM context._begin_mail_changes(account, 'delete', ids, keys, p_undoes, p_sealed, p_seconds);
  RETURN true;
END;
$$;

-- Even a finished result can identify an item. Only the assistant that asked can read an answer, with the
-- same access and the same connected account settings. A sync alone leaves the answer available.
CREATE FUNCTION context._item_answer(p_request uuid, p_kind text) RETURNS TABLE (
  id uuid, connected_account_id uuid, ends_at timestamptz, denied boolean, item_list bytea, item_changes uuid[]
)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT q.id, c.id, q.answer_until, q.denied_at IS NOT NULL, q.item_list::bytea, q.item_changes
  FROM context.action_requests q JOIN context.agents a USING (user_id, agent_id)
  JOIN ingest.connected_accounts c ON c.id = (q.action ->> 'connected_account_id')::uuid AND c.owner_user_id = q.user_id
  WHERE q.id = p_request AND q.user_id = context._acting_enabled_user_id() AND (q.item_list IS NOT NULL OR p_kind = 'send_mail')
    AND q.action ->> 'do' = p_kind AND q.account_revision >= c.requests_since
    AND q.agent_id = nullif(current_setting('myctx.agent_id', true), '') AND a.access_revision = q.access_revision
    AND q.answer_until > clock_timestamp()
    AND (q.item_changes IS NOT NULL OR q.denied_at IS NOT NULL OR context.request_open(q))
    AND context.is_assistant() AND context.my_level('document') = 3 AND context.may_use_account(c.id)
    AND c.enabled AND c.account_changes_explained_at IS NOT NULL
    AND CASE WHEN p_kind IN ('delete_mail', 'send_mail') THEN c.kind = 'imap' AND c.changes_explained_at IS NOT NULL
      ELSE c.kind = 'paperless' END
$$;

CREATE FUNCTION context.mail_delete_answer(p_request uuid) RETURNS TABLE (
  id uuid, connected_account_id uuid, ends_at timestamptz, denied boolean, item_list bytea, item_changes uuid[]
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT * FROM context._item_answer(p_request, 'delete_mail')
$$;
GRANT EXECUTE ON FUNCTION context.ask_mail_delete(uuid, timestamptz, text[], text, uuid, bytea, text),
context.claim_mail_delete(uuid, uuid[], bytea[], text[], integer, uuid[]),
context.mail_delete_answer(uuid) TO myctx_request;

-- The outgoing setup is separate from the login used for reading. No setup means no question.
CREATE FUNCTION context.ask_mail_send(
  account uuid, revision timestamptz, setup uuid, p_why text, p_id uuid, p_mail bytea
) RETURNS TABLE (status text, ends_at timestamptz, request_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT context.is_assistant() OR account IS NULL OR setup IS NULL OR nullif(btrim(p_why), '') IS NULL THEN
    RAISE EXCEPTION 'invalid mailbox request' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY SELECT * FROM context._ask_action(
    jsonb_build_object('do', 'send_mail', 'connected_account_id', account, 'setup_id', setup),
    '{}', NULL, p_why, true, p_id, p_mail, revision);
END;
$$;

-- Match the sealed message the owner saw. The answer discards it, leaving only the sealed history
-- entry and its result. A lost connection after commit leaves an unknown result and no second claim.
CREATE FUNCTION context.claim_mail_send(
  p_request uuid, setup uuid, p_mail bytea, p_id uuid, p_shown bytea, p_saved_keys text[], p_seconds integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  account uuid;
BEGIN
  IF NOT context.is_console() THEN
    RAISE EXCEPTION 'only a person in the console can answer' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(context._acting_enabled_user_id()::text, 507));
  IF NOT EXISTS (SELECT FROM context.action_requests q
      WHERE q.id = p_request AND q.user_id = context.acting_user_id() AND q.action ->> 'do' = 'send_mail'
        AND (q.action ->> 'setup_id')::uuid = setup AND q.item_list = p_mail AND context.request_open(q)
      FOR NO KEY UPDATE) THEN
    RETURN false;
  END IF;
  SELECT chosen.account INTO account FROM context._claim_items(
    p_request, 'send_mail', ARRAY[p_id], p_saved_keys) chosen;
  IF NOT FOUND THEN RETURN false; END IF;
  IF p_id IS NULL OR p_shown IS NULL OR p_saved_keys IS NULL OR p_seconds IS NULL OR p_seconds < 1
    OR EXISTS (SELECT FROM unnest(p_saved_keys) k (key) WHERE context._account_of_key(k.key) IS DISTINCT FROM account) THEN
    RAISE EXCEPTION 'invalid mail change' USING ERRCODE = '22023';
  END IF;
  PERFORM context._begin_mail_changes(account, 'send', ARRAY[p_id], NULL, NULL, ARRAY[p_shown], p_seconds);
  RETURN true;
END;
$$;

-- Only status, never the message or a way to start another delivery.
CREATE FUNCTION context.mail_send_answer(p_request uuid) RETURNS TABLE (
  ends_at timestamptz, denied boolean, state text, running boolean
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT q.ends_at, q.denied, m.state::text, coalesce(m.runs_until > clock_timestamp(), false)
  FROM context._item_answer(p_request, 'send_mail') q
  LEFT JOIN ingest.mail_changes m ON m.id = q.item_changes[1] AND m.connected_account_id = q.connected_account_id
    AND m.action = 'send'
  WHERE q.item_changes IS NULL OR m.id IS NOT NULL
$$;
-- Never replace the history of a send. A definite answer, or uncertainty, closes the only attempt.
CREATE FUNCTION context.end_mail_send(p_id uuid, p_state text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH finished AS (
    UPDATE ingest.mail_changes m SET state = p_state, runs_until = NULL
    FROM ingest.connected_accounts c
    WHERE m.id = p_id AND m.action = 'send' AND m.runs_until IS NOT NULL AND m.state = 'unknown'
      AND m.connected_account_id = c.id AND c.owner_user_id = context.acting_user_id() AND context.is_console()
    RETURNING m.id
  ) SELECT EXISTS (SELECT FROM finished)
$$;
GRANT EXECUTE ON FUNCTION context.end_mail_send(uuid, text),
context.ask_mail_send(uuid, timestamptz, uuid, text, uuid, bytea),
context.claim_mail_send(uuid, uuid, bytea, uuid, bytea, text[], integer),
context.mail_send_answer(uuid) TO myctx_request;

-- Save the results. This counts also if the person has just taken the account away from the assistant, because it
-- happened. A result never changes again.
CREATE FUNCTION context.end_mail_changes(p_ids uuid[], p_states text[], p_sealed bytea[]) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  UPDATE ingest.mail_changes m SET state = r.state, sealed = r.sealed, runs_until = NULL
  FROM unnest(p_ids, p_states, p_sealed) r (id, state, sealed), ingest.connected_accounts c
  WHERE m.id = r.id AND m.runs_until IS NOT NULL AND c.id = m.connected_account_id
    AND c.owner_user_id = context.acting_user_id() AND m.action <> 'send'
    AND (m.action <> 'delete' OR context.is_console())
$$;
GRANT EXECUTE ON FUNCTION context.explain_mail_changes(uuid),
context.explain_account_changes(uuid),
context.check_mail_delete(uuid),
context.check_mail_change(uuid),
context.begin_mail_changes(uuid, text, uuid[], text[], uuid[], bytea[], integer),
context.end_mail_changes(uuid[], text[], bytea[]) TO myctx_request;

-- Only the console reads the history. An assistant sees just the answer to its own question.
GRANT SELECT ON ingest.file_changes TO myctx_request;
CREATE POLICY own_connected_account ON ingest.file_changes FOR SELECT
USING (context.is_console() AND EXISTS (
  SELECT FROM ingest.connected_accounts c
  WHERE c.id = file_changes.connected_account_id
));

CREATE FUNCTION context.check_file_change(account uuid) RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT context.is_assistant() OR NOT context.may_use_account(account) OR NOT EXISTS (
    SELECT FROM ingest.connected_accounts c WHERE c.id = account AND c.kind = 'paperless' AND c.enabled) THEN
    RAISE EXCEPTION 'connected account not found' USING ERRCODE = 'P0002';
  ELSIF context.my_level('document') < 3 THEN
    RAISE EXCEPTION 'permission denied: this assistant cannot change files'
      USING ERRCODE = '42501', DETAIL = 'assistant_cannot_change_files';
  ELSIF EXISTS (SELECT FROM ingest.connected_accounts c WHERE c.id = account AND c.account_changes_explained_at IS NULL) THEN
    RAISE EXCEPTION 'new account changes not explained' USING ERRCODE = '42501', DETAIL = 'account_changes_not_explained';
  END IF;
END;
$$;

-- One entry in the log per call. Only the connected account name appears there.
CREATE FUNCTION context._log_files(account uuid, p_action text) RETURNS uuid
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO context.audit_log (table_name, action, space, changed_by, actor_app, change_reason, new_data)
  SELECT 'ingest.file_changes', 'INSERT', context.acting_user(), context.acting_person(), context.acting_app(),
    nullif(btrim(current_setting('myctx.reason', true)), ''), jsonb_build_object('action', p_action, 'account', c.name)
  FROM ingest.connected_accounts c WHERE c.id = account
  RETURNING call_id
$$;

-- The server has read the original. Check again under lock before sending this exact version out.
CREATE FUNCTION context.begin_file_upload(
  account uuid, revision timestamptz, p_record uuid, p_version uuid, p_id uuid, p_seconds integer
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  call uuid;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(context.acting_user_id()::text, 507));
  PERFORM context.check_file_change(account);
  PERFORM FROM context.records r WHERE r.id = p_record AND r.deleted_at IS NULL FOR SHARE;
  IF NOT FOUND OR NOT EXISTS (
    SELECT FROM context.record_versions v WHERE v.record_id = p_record AND v.id = p_version AND v.replaced_at IS NULL
      AND (context.may_read(p_record) OR context.my_grant(p_record) IS NOT NULL)) THEN
    RAISE EXCEPTION 'the assistant cannot open the original any more'
      USING ERRCODE = '42501', DETAIL = 'upload_original_changed';
  END IF;
  PERFORM FROM ingest.connected_accounts c WHERE c.id = account AND c.enabled AND c.kind = 'paperless'
    AND c.owner_user_id = context.acting_user_id() AND c.account_changes_explained_at IS NOT NULL
    AND revision BETWEEN c.requests_since AND c.updated_at FOR NO KEY UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'connected account changed' USING ERRCODE = 'P0002'; END IF;
  IF EXISTS (SELECT FROM ingest.file_changes f WHERE f.connected_account_id = account AND f.version_id = p_version
    AND f.runs_until > clock_timestamp()) THEN
    RAISE EXCEPTION 'another call uploads this version now' USING ERRCODE = '55P03';
  END IF;
  call := context._log_files(account, 'save_connected_file');
  INSERT INTO ingest.file_changes (id, connected_account_id, call_id, version_id, agent_id, runs_until)
  VALUES (p_id, account, call, p_version, current_setting('myctx.agent_id'), clock_timestamp() + make_interval(secs => p_seconds));
END;
$$;

CREATE FUNCTION context.ask_file_delete(
  account uuid, revision timestamptz, p_keys text[], p_why text, p_id uuid, p_list bytea, p_digest text
) RETURNS TABLE (status text, ends_at timestamptz, request_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF account IS NULL OR p_digest IS NULL OR nullif(btrim(p_why), '') IS NULL
    OR coalesce(cardinality(p_keys), 0) NOT BETWEEN 1 AND 100
    OR cardinality(p_keys) <> (SELECT count(DISTINCT k) FROM unnest(p_keys) k)
    OR EXISTS (SELECT FROM unnest(p_keys) k WHERE context._account_of_key(k) IS DISTINCT FROM account
      OR k !~ '^paperless:[0-9a-f]{32}:[1-9][0-9]*$') THEN
    RAISE EXCEPTION 'invalid file request' USING ERRCODE = '42501';
  END IF;
  PERFORM context.check_file_change(account);
  RETURN QUERY SELECT * FROM context._ask_action(
    jsonb_build_object('do', 'delete_connected_file', 'connected_account_id', account,
      'keys', p_keys, 'digest', p_digest::context.sha256_hex),
    '{}', NULL, p_why, true, p_id, p_list, revision);
END;
$$;

CREATE FUNCTION context.claim_file_delete(p_request uuid, p_ids uuid[], p_seconds integer) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  account uuid;
  ids uuid[];
  keys text[];
  call uuid;
BEGIN
  SELECT * INTO account, ids, keys FROM context._claim_items(p_request, 'delete_connected_file', p_ids, '{}');
  IF NOT FOUND THEN RETURN false; END IF;
  IF EXISTS (SELECT FROM ingest.file_changes f WHERE f.connected_account_id = account AND f.external_key = ANY(keys)
    AND f.runs_until > clock_timestamp()) THEN
    RAISE EXCEPTION 'another call moves one of these files now' USING ERRCODE = '55P03';
  END IF;
  call := context._log_files(account, 'delete_connected_file');
  INSERT INTO ingest.file_changes (id, connected_account_id, call_id, external_key, runs_until)
  SELECT f.id, account, call, f.key, clock_timestamp() + make_interval(secs => p_seconds)
  FROM unnest(ids, keys) f (id, key);
  RETURN true;
END;
$$;

-- The caller that reserved a file can finish once, even when the assistant's permissions changed in the meantime.
CREATE FUNCTION context.end_file_changes(p_ids uuid[], p_states text[]) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  UPDATE ingest.file_changes f SET state = r.state, version_id = NULL, external_key = NULL, agent_id = NULL, runs_until = NULL
  FROM unnest(p_ids, p_states) r (id, state), ingest.connected_accounts c
  WHERE f.id = r.id AND f.runs_until IS NOT NULL AND c.id = f.connected_account_id
    AND c.owner_user_id = context.acting_user_id()
    AND CASE WHEN f.agent_id IS NULL THEN context.is_console()
      ELSE context.is_assistant() AND f.agent_id = current_setting('myctx.agent_id', true) END
$$;

CREATE FUNCTION context.file_delete_answer(p_request uuid) RETURNS TABLE (
  id uuid, connected_account_id uuid, ends_at timestamptz, denied boolean, item_list bytea,
  running boolean, states text[]
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT q.id, q.connected_account_id, q.ends_at, q.denied, q.item_list,
    EXISTS (SELECT FROM ingest.file_changes f WHERE f.id = ANY(q.item_changes)
      AND f.connected_account_id = q.connected_account_id AND f.runs_until > clock_timestamp()),
    CASE WHEN q.item_changes IS NOT NULL THEN ARRAY(
      SELECT f.state::text FROM unnest(q.item_changes) WITH ORDINALITY x (id, n)
      LEFT JOIN ingest.file_changes f ON f.id = x.id AND f.connected_account_id = q.connected_account_id ORDER BY x.n)
    END
  FROM context._item_answer(p_request, 'delete_connected_file') q
$$;
GRANT EXECUTE ON FUNCTION context.check_file_change(uuid),
context.begin_file_upload(uuid, timestamptz, uuid, uuid, uuid, integer),
context.ask_file_delete(uuid, timestamptz, text[], text, uuid, bytea, text),
context.claim_file_delete(uuid, uuid[], integer),
context.end_file_changes(uuid[], text[]),
context.file_delete_answer(uuid) TO myctx_request;

-- ingest.email_triage
-- A refusal must reach the assistant even when there is no mark to remove. A row policy alone would let
-- DELETE report success with zero rows. The console and the sync still have their own row rules.
CREATE FUNCTION context.check_feed_change() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF context.is_assistant() AND context.my_level('document') < 3 THEN
    RAISE EXCEPTION 'permission denied: this assistant cannot change the feed'
      USING ERRCODE = '42501', DETAIL = 'assistant_cannot_change_feed';
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER check_feed_change BEFORE INSERT OR DELETE ON ingest.email_triage
FOR EACH STATEMENT EXECUTE FUNCTION context.check_feed_change();

GRANT SELECT, INSERT, DELETE ON ingest.email_triage TO myctx_request;
CREATE POLICY own_read ON ingest.email_triage FOR SELECT
USING (
  owner_user_id = context.acting_user_id()
  AND connected_account_id IN (SELECT s.id FROM ingest.connected_accounts s)
);
CREATE POLICY own_insert ON ingest.email_triage FOR INSERT
WITH CHECK (
  owner_user_id = context.acting_user_id()
  AND context.has_scope('context:write')
  AND EXISTS (
    SELECT FROM ingest.connected_accounts s
    WHERE s.id = email_triage.connected_account_id
  )
);
CREATE POLICY own_delete ON ingest.email_triage FOR DELETE
USING (
  owner_user_id = context.acting_user_id() AND context.has_scope('context:write')
  AND connected_account_id IN (SELECT s.id FROM ingest.connected_accounts s)
);

-- ingest.audit_log
GRANT INSERT ON ingest.audit_log TO myctx_request;
CREATE POLICY own_insert ON ingest.audit_log FOR INSERT
WITH CHECK (
  owner_user_id = context.acting_user_id() AND context.has_scope('context:write')
  AND (SELECT context.may_see_accounts())
  -- Without an account it is about the link for a new one.
  AND (
    NOT context.is_assistant() OR connected_account_id IS null
    OR connected_account_id IN (SELECT s.id FROM ingest.connected_accounts s)
  )
);

-- Only an explicit change has this log entry. An import clears the mark too, and cleanup can add one.
-- The list for the person groups the rows of a call. It gets the account name and ID, never the key of an item.
CREATE FUNCTION context.trg_audit_triage() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF context.is_assistant() THEN
    INSERT INTO context.audit_log (table_name, action, space, changed_by, actor_app, change_reason, new_data)
    SELECT 'ingest.email_triage', CASE NEW.action WHEN 'email.dismissed' THEN 'INSERT' ELSE 'DELETE' END,
      context.acting_user(), context.acting_person(), context.acting_app(),
      nullif(btrim(current_setting('myctx.reason', true)), ''), jsonb_build_object('account', c.name, 'account_id', c.id)
    FROM ingest.connected_accounts c WHERE c.id = NEW.connected_account_id AND c.owner_user_id = context.acting_user_id();
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_audit_triage AFTER INSERT ON ingest.audit_log
FOR EACH ROW WHEN (
  new.action IN ('email.dismissed', 'email.undismissed') AND new.details @> '{"changed": true}'
) EXECUTE FUNCTION context.trg_audit_triage();

-- updated_at is the revision observed by both sync and the header cache. What assistants may do with an account is
-- nothing to them, so a change of that does not stop a sync.
CREATE FUNCTION ingest.bump_connected_account_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.mail_setup_id IS DISTINCT FROM OLD.mail_setup_id AND NOT context.is_console() THEN
        RAISE EXCEPTION 'only the owner can change outgoing mail settings' USING ERRCODE = '42501';
    END IF;
    NEW.requests_since := OLD.requests_since;
    IF (NEW.config, NEW.login, NEW.owner_user_id, NEW.enabled, NEW.kind, NEW.mail_setup_id)
        IS DISTINCT FROM (OLD.config, OLD.login, OLD.owner_user_id, OLD.enabled, OLD.kind, OLD.mail_setup_id) THEN
        NEW.updated_at := greatest(clock_timestamp(), OLD.updated_at + interval '1 microsecond');
        NEW.requests_since := NEW.updated_at;
    ELSIF NEW.assistant_access = OLD.assistant_access THEN
        NEW.updated_at := greatest(clock_timestamp(), OLD.updated_at + interval '1 microsecond');
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER bump_connected_account_revision BEFORE UPDATE ON ingest.connected_accounts
FOR EACH ROW EXECUTE FUNCTION ingest.bump_connected_account_revision();

-- A paused connected account opens no vault, also if the person approves afterwards. Another server, login or owner
-- makes the list worthless too.
CREATE FUNCTION ingest.end_password_sign_in() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    -- An UPDATE names these columns also when only the name of the connected account changes.
    other_vault boolean := (NEW.config, NEW.login, NEW.owner_user_id)
        IS DISTINCT FROM (OLD.config, OLD.login, OLD.owner_user_id);
BEGIN
    IF other_vault OR NEW.enabled IS DISTINCT FROM OLD.enabled THEN
        DELETE FROM ingest.password_sign_ins WHERE connected_account_id = NEW.id;
    END IF;
    IF other_vault THEN
        DELETE FROM ingest.password_lists WHERE connected_account_id = NEW.id;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER end_password_sign_in AFTER UPDATE OF enabled, config, login, owner_user_id ON ingest.connected_accounts
FOR EACH ROW EXECUTE FUNCTION ingest.end_password_sign_in();

-- mcp.setup_drafts has row security and no policy, so only its owner can use it.
