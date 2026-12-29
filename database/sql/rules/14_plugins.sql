-- Only the person who connected a plugin can use it.

-- Whether the plugin did not change since the sync began, and the sync is still at this place, or at none.
CREATE FUNCTION context.lock_sync_plugin(
  src uuid, revision timestamp with time zone, sync_part text, known_place jsonb
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM FROM ingest.plugins s WHERE s.id=src AND s.enabled AND s.updated_at=revision
        AND s.owner_user_id=context._acting_enabled_user_id()
        AND current_setting('myctx.actor',true)='email-sync' AND context.has_scope('sources:write')
        FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    RETURN (SELECT p.place FROM ingest.sync_places p WHERE p.plugin_id=src AND p.part=sync_part)
        IS NOT DISTINCT FROM known_place;
END;
$$;
GRANT EXECUTE ON FUNCTION context.lock_sync_plugin(uuid, timestamp with time zone, text, jsonb)
TO myctx_user;

-- The sensitive records of the caller with one of these import keys and, with p_files, the sensitive files on any
-- record with one of them. A file has no key of its own.
CREATE FUNCTION context._sensitive_with_keys(p_keys text[], p_files boolean) RETURNS SETOF context.records
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT s.* FROM context.records s
  WHERE s.id IN (
      SELECT r.id FROM context.records r WHERE r.external_key = ANY(p_keys)
      UNION ALL
      SELECT l.to_id FROM context.records r JOIN context.record_links l ON l.from_id = r.id
      WHERE p_files AND l.relation = 'attachment' AND r.external_key = ANY(p_keys))
    AND s.sensitive AND context._account_record_access(s.id, context._acting_enabled_user_id()) >= 1
$$;

-- The keys that stand for what a document was imported from. A conversation has one for each of its mails, which its
-- text lists. The text of a sensitive one is encrypted, so only its own key is known.
CREATE FUNCTION context._import_keys(p_key text, p_body text) RETURNS SETOF text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT p_key
  UNION
  SELECT m[1] FROM regexp_matches(substring(p_body FROM '- \*\*Message-Keys:\*\*[^\n]*'),
    'email:' || split_part(p_key, ':', 2) || ':[0-9a-f]{24}', 'g') m
  WHERE p_key LIKE 'thread:%'
$$;

-- Which of these import keys belong to something in the trash, until the clean-up removes it. A person sees such a mail
-- or document as dismissed. An assistant must not learn that it was there, so the server hides it. If the person
-- imported it again, only a sensitive one still counts. A document from Paperless counts too while only its file is in
-- the trash, because the file is what Paperless has.
CREATE FUNCTION context.deleted_imports(p_keys text[]) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH known AS (
    SELECT r.id, r.sensitive, r.deleted_at IS NOT NULL AS deleted, i.key
    FROM context.records r LEFT JOIN context.record_texts t ON t.record_id = r.id
    CROSS JOIN LATERAL context._import_keys(r.external_key, t.body) i (key)
    WHERE context.has_scope('sources:read') AND r.external_key = ANY(p_keys)
      AND context._account_record_access(r.id, context._acting_enabled_user_id()) >= 1)
  SELECT DISTINCT k.key FROM known k
  WHERE k.key = ANY(p_keys) AND CASE
    WHEN k.deleted THEN k.sensitive OR NOT EXISTS (SELECT FROM known other WHERE other.key = k.key AND NOT other.deleted)
    ELSE k.key LIKE 'paperless:%' AND EXISTS (
      SELECT FROM context.record_links l JOIN context.records f ON f.id = l.to_id
      WHERE l.from_id = k.id AND l.relation = 'attachment' AND f.deleted_at IS NOT NULL)
  END
$$;
GRANT EXECUTE ON FUNCTION context.deleted_imports(text[]) TO myctx_user;

-- Whether a mail was imported or dismissed before. The background sync asks this, also about the trash, so that it does
-- not bring back what a person deleted. An import that a person asks for may do that. The keys of the conversations
-- that the mail names count only for deleted and for sensitive ones, so that no ordinary copy appears beside them.
CREATE FUNCTION context.mail_is_known(p_keys text[]) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT NOT context.is_assistant() AND context.has_scope('sources:write') AND (EXISTS (
    SELECT FROM context.records r WHERE r.external_key = ANY(p_keys) AND r.external_key LIKE 'email:%'
      AND context._account_record_access(r.id, context._acting_enabled_user_id()) >= 1)
    OR EXISTS (
      SELECT FROM ingest.email_triage t WHERE t.external_key = ANY(p_keys) AND t.owner_user_id = context._acting_enabled_user_id())
    OR EXISTS (SELECT FROM context.deleted_imports(p_keys) d (key) WHERE d.key LIKE 'email:%')
    OR EXISTS (SELECT FROM context._sensitive_with_keys(p_keys, true)))
$$;
GRANT EXECUTE ON FUNCTION context.mail_is_known(text[]) TO myctx_user;

-- The saved conversations of a mailbox that are sensitive or have a sensitive file, with their texts. The server looks
-- there for the messages that they hold. Row rules hide what is in the trash, but it counts until its last day is over.
-- So only the owner of the mailbox gets them, and nobody else who could read a conversation.
CREATE FUNCTION context.sensitive_conversations(p_plugin uuid)
RETURNS TABLE (id uuid, external_key text, body text, sealed context.sealed_value)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT r.id, r.external_key, t.body, t.sealed
  FROM context.records r JOIN context.record_texts t ON t.record_id = r.id
  WHERE NOT context.is_assistant() AND context.has_scope('context:read')
    AND EXISTS (SELECT FROM ingest.plugins s WHERE s.id = p_plugin AND s.owner_user_id = context._acting_enabled_user_id())
    AND (r.purge_at IS NULL OR r.purge_at > clock_timestamp())
    AND starts_with(r.external_key, 'thread:' || replace(p_plugin::text, '-', '') || ':')
    AND (r.sensitive OR EXISTS (
      SELECT FROM context.record_links l JOIN context.records f ON f.id = l.to_id
      WHERE l.from_id = r.id AND l.relation = 'attachment' AND f.sensitive))
    AND context._account_record_access(r.id, context._acting_enabled_user_id()) >= 1
$$;
GRANT EXECUTE ON FUNCTION context.sensitive_conversations(uuid) TO myctx_user;

-- Which of these imports are saved as sensitive records, also ones that the assistant cannot find. It needs an
-- approval for them before it gets the original from the mailbox or from Paperless, with p_files also for the
-- files. Nobody can approve one in the trash, so there the server says that the original does not exist. After its last
-- day in the trash it no longer counts. p_checked is a record that the assistant adds replies to. It was checked before
-- and keeps its files, also deleted ones, so neither counts.
CREATE FUNCTION context.sensitive_imports(p_keys text[], p_files boolean, p_checked uuid DEFAULT null)
RETURNS TABLE (record_id uuid, deleted boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT s.id, s.deleted_at IS NOT NULL FROM context._sensitive_with_keys(p_keys, p_files) s
  WHERE context.is_assistant() AND context.has_scope('sources:read') AND (s.purge_at IS NULL OR s.purge_at > clock_timestamp())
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
CREATE POLICY own_read ON ingest.plugins FOR SELECT
USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:read'));
CREATE POLICY own_insert ON ingest.plugins FOR INSERT
WITH CHECK (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));
CREATE POLICY own_update ON ingest.plugins FOR UPDATE
USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));
CREATE POLICY own_delete ON ingest.plugins FOR DELETE
USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));

-- ingest.sync_places
GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.sync_places TO myctx_user;
-- The subquery follows the rules of ingest.plugins.
CREATE POLICY own_plugin ON ingest.sync_places
USING (
  context.has_scope('sources:write')
  AND EXISTS (
    SELECT FROM ingest.plugins s
    WHERE s.id = sync_places.plugin_id
  )
);

-- ingest.email_triage
GRANT SELECT, INSERT, DELETE ON ingest.email_triage TO myctx_user;
CREATE POLICY own_read ON ingest.email_triage FOR SELECT
USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:read'));
CREATE POLICY own_insert ON ingest.email_triage FOR INSERT
WITH CHECK (
  owner_user_id = context.acting_user_id()
  AND context.has_scope('sources:write')
  AND EXISTS (
    SELECT FROM ingest.plugins s
    WHERE s.id = email_triage.plugin_id
  )
);
CREATE POLICY own_delete ON ingest.email_triage FOR DELETE
USING (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));

-- ingest.audit_log
GRANT INSERT ON ingest.audit_log TO myctx_user;
CREATE POLICY own_insert ON ingest.audit_log FOR INSERT
WITH CHECK (owner_user_id = context.acting_user_id() AND context.has_scope('sources:write'));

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
