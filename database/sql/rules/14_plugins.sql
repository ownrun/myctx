-- Only the person who connected a plugin can use it.

-- Whether the plugin did not change since the sync began, and the sync is still at this place, or at none.
CREATE FUNCTION context.lock_sync_plugin(
  src uuid, revision timestamp with time zone, sync_part text, known_place jsonb
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM FROM ingest.plugins s WHERE s.id=src AND s.enabled AND s.updated_at=revision
        AND s.owner_user_id=context._acting_enabled_user_id()
        AND current_setting('myctx.actor',true)='email-sync' AND NOT context.is_assistant()
        AND context.has_scope('context:write')
        FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    RETURN (SELECT p.place FROM ingest.sync_places p WHERE p.plugin_id=src AND p.part=sync_part)
        IS NOT DISTINCT FROM known_place;
END;
$$;
GRANT EXECUTE ON FUNCTION context.lock_sync_plugin(uuid, timestamp with time zone, text, jsonb)
TO myctx_user;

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
    WHERE context.may_use_plugins() AND i.external_key = ANY(p_keys)
      AND (r.kind = 'document' OR i.external_key LIKE 'paperless:%')
      AND context._account_record_access(r.id, context._acting_enabled_user_id()) >= 1)
  SELECT DISTINCT k.external_key FROM known k
  WHERE k.deleted_at IS NOT NULL AND (k.sensitive OR k.external_key NOT LIKE 'thread:%' AND NOT EXISTS (
    SELECT FROM known other WHERE other.external_key = k.external_key AND other.deleted_at IS NULL
      -- The document that a deleted file was on is not a new import.
      AND (other.kind = k.kind OR other.kind = 'document' AND other.created_at > k.deleted_at)))
$$;
GRANT EXECUTE ON FUNCTION context.deleted_imports(text[]) TO myctx_user;

-- Whether a mail was imported or dismissed before, alone or as part of a conversation. The background sync asks this,
-- also about the trash, so that it does not bring back what a person deleted. An import that a person asks for may do
-- that. The keys of the conversations that the mail names count only for sensitive ones, so that no ordinary copy of a
-- new reply appears beside them.
CREATE FUNCTION context.mail_is_known(p_keys text[]) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT NOT context.is_assistant() AND context.may_use_plugins() AND (EXISTS (
    SELECT FROM context.record_imports i JOIN context.records r ON r.id = i.record_id
    WHERE i.external_key = ANY(p_keys) AND i.external_key LIKE 'email:%' AND r.kind = 'document'
      AND context._account_record_access(r.id, context._acting_enabled_user_id()) >= 1)
    OR EXISTS (
      SELECT FROM ingest.email_triage t WHERE t.external_key = ANY(p_keys) AND t.owner_user_id = context._acting_enabled_user_id())
    OR EXISTS (SELECT FROM context._sensitive_with_keys(p_keys, true)))
$$;
GRANT EXECUTE ON FUNCTION context.mail_is_known(text[]) TO myctx_user;

-- Which of these imports are saved as sensitive records, also ones that the assistant cannot find. It needs an
-- approval for them before it gets the original from the mailbox or from Paperless, with p_files also for the
-- files. Nobody can approve one in the trash, so there the server says that the original does not exist. After its last
-- day in the trash it no longer counts. p_checked is a record that the assistant adds replies to. It was checked before
-- and keeps its files, also deleted ones, so neither counts.
CREATE FUNCTION context.sensitive_imports(p_keys text[], p_files boolean, p_checked uuid DEFAULT null)
RETURNS TABLE (record_id uuid, deleted boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT s.id, s.deleted_at IS NOT NULL FROM context._sensitive_with_keys(p_keys, p_files) s
  WHERE context.is_assistant() AND context.may_use_plugins() AND (s.purge_at IS NULL OR s.purge_at > clock_timestamp())
    AND s.id IS DISTINCT FROM p_checked AND NOT EXISTS (
      SELECT FROM context.record_links l WHERE l.from_id = p_checked AND l.to_id = s.id AND l.relation = 'attachment')
  ORDER BY s.id
$$;
GRANT EXECUTE ON FUNCTION context.sensitive_imports(text[], boolean, uuid) TO myctx_user;

-- The scheduler has to find work before it knows the person. It gets no names, settings or
-- passwords. The revision shows it whether a plugin changed before it was loaded.
CREATE FUNCTION ingest.plugins_to_sync() RETURNS TABLE (
  plugin_id uuid, owner_user_id uuid, revision timestamp with time zone, due boolean
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT s.id, s.owner_user_id, s.updated_at,
    s.kind = 'imap' AND coalesce(s.config->>'sync_mode', 'auto') <> 'manual'
      AND (s.next_sync_at IS NULL OR s.next_sync_at <= now())
  FROM ingest.plugins s JOIN context.users u ON u.id = s.owner_user_id AND u.enabled
  WHERE s.enabled
  ORDER BY s.next_sync_at NULLS FIRST, s.created_at;
$$;
GRANT EXECUTE ON FUNCTION ingest.plugins_to_sync() TO myctx_mcp;

-- What an assistant filled in for a new plugin. The person finishes it in the console.
CREATE FUNCTION mcp.issue_setup_draft(
  token_hash bytea, uid uuid, details jsonb
) RETURNS timestamp with time zone
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    issued timestamptz;
    until_at timestamptz;
BEGIN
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
GRANT EXECUTE ON FUNCTION mcp.issue_setup_draft(bytea, uuid, jsonb) TO myctx_mcp;

CREATE FUNCTION mcp.take_setup_draft(token_hash bytea, uid uuid) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM mcp.setup_drafts WHERE digest=token_hash AND owner_id=uid
        AND expires_at>clock_timestamp() RETURNING payload
$$;
GRANT EXECUTE ON FUNCTION mcp.take_setup_draft(bytea, uuid) TO myctx_mcp;

-- ingest.plugins
GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.plugins TO myctx_user;
-- An assistant only reads them. The person adds, changes and deletes them in the console.
-- Each switch of an assistant is only about its own kinds. Neither an assistant nor background work can use a new kind
-- before somebody decides about it. The other tables follow this one, or have only the keys of mail and Paperless.
CREATE POLICY covered_kinds ON ingest.plugins AS RESTRICTIVE
USING (
  context.is_console()
  OR kind IN ('imap', 'paperless') AND (SELECT context.may_use_plugins())
  OR kind = 'bitwarden' AND (SELECT context.may_use_passwords())
);
CREATE POLICY own_read ON ingest.plugins FOR SELECT
USING (owner_user_id = context.acting_user_id());
CREATE POLICY own_insert ON ingest.plugins FOR INSERT
WITH CHECK (owner_user_id = context.acting_user_id() AND context.is_console());
-- The sync of the server writes when it ran, also if an assistant started it.
CREATE POLICY own_update ON ingest.plugins FOR UPDATE
USING (
  owner_user_id = context.acting_user_id() AND NOT context.is_assistant() AND context.has_scope('context:write')
);
CREATE POLICY own_delete ON ingest.plugins FOR DELETE
USING (owner_user_id = context.acting_user_id() AND context.is_console());

-- ingest.sync_places
GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.sync_places TO myctx_user;
-- The subquery follows the rules of ingest.plugins.
CREATE POLICY own_plugin ON ingest.sync_places
USING (
  NOT context.is_assistant() AND context.has_scope('context:write')
  AND EXISTS (
    SELECT FROM ingest.plugins s
    WHERE s.id = sync_places.plugin_id
  )
);

-- ingest.password_lists
GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.password_lists TO myctx_user;
CREATE POLICY own_plugin ON ingest.password_lists
USING (
  context.is_console() AND EXISTS (
    SELECT FROM ingest.plugins s
    WHERE s.id = password_lists.plugin_id
  )
);

-- An assistant that finds the plugin reads its list too, but not during a pause. It never sees the request to the
-- phone.
CREATE POLICY assistant_read ON ingest.password_lists FOR SELECT
USING (
  EXISTS (
    SELECT FROM ingest.plugins s
    WHERE s.id = password_lists.plugin_id AND s.enabled
  )
);

-- ingest.password_sign_ins
GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.password_sign_ins TO myctx_user;
CREATE POLICY own_plugin ON ingest.password_sign_ins
USING (
  context.is_console() AND EXISTS (
    SELECT FROM ingest.plugins s
    WHERE s.id = password_sign_ins.plugin_id
  )
);

-- ingest.email_triage
GRANT SELECT, INSERT, DELETE ON ingest.email_triage TO myctx_user;
CREATE POLICY own_read ON ingest.email_triage FOR SELECT
USING (owner_user_id = context.acting_user_id() AND (SELECT context.may_use_plugins()));
CREATE POLICY own_insert ON ingest.email_triage FOR INSERT
WITH CHECK (
  owner_user_id = context.acting_user_id()
  AND context.has_scope('context:write') AND (SELECT context.may_use_plugins())
  AND EXISTS (
    SELECT FROM ingest.plugins s
    WHERE s.id = email_triage.plugin_id
  )
);
CREATE POLICY own_delete ON ingest.email_triage FOR DELETE
USING (
  owner_user_id = context.acting_user_id() AND context.has_scope('context:write')
  AND (SELECT context.may_use_plugins())
);

-- ingest.audit_log
GRANT INSERT ON ingest.audit_log TO myctx_user;
CREATE POLICY own_insert ON ingest.audit_log FOR INSERT
WITH CHECK (
  owner_user_id = context.acting_user_id() AND context.has_scope('context:write')
  AND (SELECT context.may_use_plugins())
);

-- updated_at is the revision observed by both sync and the header cache.
CREATE FUNCTION ingest.bump_plugin_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    NEW.updated_at := greatest(clock_timestamp(), OLD.updated_at + interval '1 microsecond');
    RETURN NEW;
END;
$$;
CREATE TRIGGER bump_plugin_revision BEFORE UPDATE ON ingest.plugins
FOR EACH ROW EXECUTE FUNCTION ingest.bump_plugin_revision();

-- A paused plugin opens no vault, also if the person approves afterwards. Another server, login or owner makes the
-- list worthless too.
CREATE FUNCTION ingest.end_password_sign_in() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    -- An UPDATE names these columns also when only the name of the plugin changes.
    other_vault boolean := (NEW.config, NEW.login, NEW.owner_user_id)
        IS DISTINCT FROM (OLD.config, OLD.login, OLD.owner_user_id);
BEGIN
    IF other_vault OR NEW.enabled IS DISTINCT FROM OLD.enabled THEN
        DELETE FROM ingest.password_sign_ins WHERE plugin_id = NEW.id;
    END IF;
    IF other_vault THEN
        DELETE FROM ingest.password_lists WHERE plugin_id = NEW.id;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER end_password_sign_in AFTER UPDATE OF enabled, config, login, owner_user_id ON ingest.plugins
FOR EACH ROW EXECUTE FUNCTION ingest.end_password_sign_in();
