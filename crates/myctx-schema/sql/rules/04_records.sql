-- Who can find and change a record, where it can move, and the functions that save it.

-- The key to show the caller: where the document was imported from, or their own key.
CREATE FUNCTION context.record_key(p_record_id uuid, p_space text, p_import_key text) RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(p_import_key, (
    SELECT k.key FROM context.record_keys k
    WHERE k.record_id = p_record_id AND k.user_id = context.acting_user_id()
      AND k.space = p_space AND k.current
  ));
$$;
GRANT EXECUTE ON FUNCTION context.record_key(uuid, text, text) TO myctx_request;

-- The document a key names for the caller, if they can find it. A save may change it only if it is `usable`. Their own
-- key wins, and it stays taken while its document is archived, and after that has left the space. In a circle, fall
-- back to a document that another member keeps under the key, for which the same is true. Never look at other people's
-- keys in a personal space.
CREATE FUNCTION context.find_record_by_key(
  p_space text, p_key text
) RETURNS TABLE (record_id uuid, usable boolean)
LANGUAGE sql STABLE SECURITY DEFINER ROWS 1 SET search_path = pg_catalog, pg_temp AS $$
  SELECT f.id, f.own AND f.in_use AND context.may_edit(f.id)
  FROM (
    SELECT r.id, r.updated_at, true AS own, k.current AND r.archived_at IS NULL AS in_use
    FROM context.record_keys k JOIN context.records r ON r.id = k.record_id
    WHERE k.user_id = context.acting_user_id() AND k.key = p_key AND k.space = p_space AND r.deleted_at IS NULL
    UNION ALL
    SELECT r.id, r.updated_at, false, k.current AND r.archived_at IS NULL
    FROM context.record_keys k JOIN context.records r ON r.id = k.record_id
    JOIN context.circle_members m ON m.circle = p_space AND m.user_id = k.user_id
    JOIN context.circle_members me ON me.circle = p_space AND me.user_id = context.acting_user_id()
    WHERE k.key = p_key AND k.space = p_space AND k.user_id <> context.acting_user_id() AND r.deleted_at IS NULL
    UNION ALL
    SELECT r.id, r.updated_at, true, r.space = p_space AND r.archived_at IS NULL
    FROM context.records r
    WHERE r.external_key = p_key AND r.kind = 'document' AND r.deleted_at IS NULL
  ) f
  WHERE context.my_record_access(f.id) > 0
  ORDER BY f.own DESC, f.in_use DESC, f.updated_at DESC, f.id
  LIMIT 1;
$$;
GRANT EXECUTE ON FUNCTION context.find_record_by_key(text, text) TO myctx_request;

-- Set or, with NULL, clear the caller's own key for a document. Returns whether anything changed.
CREATE FUNCTION context.set_record_key(p_record_id uuid, p_key text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_user  uuid := context._acting_enabled_user_id();
  v_space text;
BEGIN
  -- Wait for an open move. It cannot see this key yet, so it would not end it.
  SELECT r.space INTO v_space FROM context.records r
  WHERE r.id = p_record_id AND r.kind = 'document' FOR NO KEY UPDATE;
  -- The key tells nothing about the text. So an assistant that adds a sensitive document can set its key.
  IF NOT FOUND OR NOT (
    context.may_edit(p_record_id) OR context.my_record_access(p_record_id) >= 2 AND context.my_level('document') >= 3
  ) THEN
    RAISE EXCEPTION 'permission denied: write access to document % is required', p_record_id
      USING ERRCODE = '42501';
  END IF;
  IF p_key IS NULL THEN
    DELETE FROM context.record_keys k WHERE k.record_id = p_record_id AND k.user_id = v_user;
    RETURN FOUND;
  END IF;

  IF EXISTS (
    SELECT FROM context.record_keys k
    WHERE k.record_id = p_record_id AND k.user_id = v_user
      AND k.space = v_space AND k.key = p_key AND k.current
  ) THEN
    RETURN false;
  END IF;
  -- Ask about the account's access: an agent limited to some documents must not take a key away from a document it cannot
  -- see. A document gives its key free in the trash, or when the person can no longer save there. One that is archived or
  -- has left the space keeps it as long as the person can find it. The unique index refuses a key that another save sets
  -- at the same time.
  DELETE FROM context.record_keys k USING context.records r
  WHERE r.id = k.record_id AND k.user_id = v_user AND k.space = v_space AND k.key = p_key AND r.id <> p_record_id
    AND (r.deleted_at IS NOT NULL OR context._account_record_access(r.id, v_user)
      < CASE WHEN k.current AND r.archived_at IS NULL THEN 2 ELSE 1 END);
  IF EXISTS (
    SELECT FROM context.record_keys k
    WHERE k.user_id = v_user AND k.space = v_space AND k.key = p_key AND k.record_id <> p_record_id
  ) THEN
    RAISE EXCEPTION 'external_key is already in use for another document'
      USING ERRCODE = '23505', DETAIL = 'document_key_in_use';
  END IF;

  INSERT INTO context.record_keys (record_id, user_id, space, key)
  VALUES (p_record_id, v_user, v_space, p_key)
  ON CONFLICT (record_id, user_id)
  DO UPDATE SET space = excluded.space, key = excluded.key, current = true;
  RETURN true;
END;
$$;
GRANT EXECUTE ON FUNCTION context.set_record_key(uuid, text) TO myctx_request;

-- The text is NULL if the caller can only find the document.
CREATE VIEW context.active_documents WITH (security_invoker = true) AS
SELECT
  r.id,
  r.space,
  r.prefix,
  r.title,
  t.body,
  t.sealed,
  r.tags,
  r.external_key,
  r.starts_on,
  r.ends_on,
  r.sensitive,
  r.revision,
  r.created_by,
  r.updated_by,
  r.created_at,
  r.updated_at
FROM context.records r
LEFT JOIN context.record_texts t ON t.record_id = r.id
WHERE r.kind = 'document' AND r.archived_at IS null;
GRANT SELECT ON context.active_documents TO myctx_request;

CREATE VIEW context.catalog WITH (security_invoker = true) AS
SELECT
  r.space,
  t.tag,
  count(*) FILTER (WHERE r.kind = 'document') AS document_count,
  count(*) FILTER (WHERE r.kind = 'file') AS file_count,
  max(r.updated_at) AS latest_update,
  min(r.ends_on) FILTER (WHERE r.ends_on IS NOT null) AS next_expiry
FROM context.records r
LEFT JOIN LATERAL unnest(
  CASE
    WHEN cardinality(r.tags) > 0 THEN r.tags
    ELSE ARRAY['(untagged)']
  END
) t (tag) ON true
WHERE r.archived_at IS null
GROUP BY r.space, t.tag
ORDER BY r.space, (count(*)) DESC, t.tag;
GRANT SELECT ON context.catalog TO myctx_request;

CREATE VIEW context.expiring_soon WITH (security_invoker = true) AS
SELECT
  id,
  kind,
  space,
  title,
  tags,
  starts_on,
  ends_on,
  floor(extract(EPOCH FROM ends_on - now()) / 86400::numeric)::integer AS days_left,
  updated_at
FROM context.records
WHERE
  archived_at IS null AND ends_on IS NOT null
  AND NOT (('travel' = any(tags)) AND ends_on < now())
ORDER BY ends_on;
GRANT SELECT ON context.expiring_soon TO myctx_request;

-- context.records
-- Everything else changes only through the functions below, because it also makes a version, an entry in the
-- change log or both.
GRANT SELECT, UPDATE (space, external_key, archived_at) ON context.records TO myctx_request;
-- The transaction flag only chooses between equivalent plans. Lists and search check all records at once,
-- everything else checks each row.
CREATE POLICY find ON context.records FOR SELECT
USING (CASE
  WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on')
    THEN id IN (SELECT m.record_id FROM context.my_records() m)
  ELSE context.my_record_access(id) >= 1
END);
CREATE POLICY change ON context.records FOR UPDATE
USING (context.may_change(id) OR context.may_archive(id))
WITH CHECK (
  space = context.acting_user()
  OR context.my_circle_access(space) >= 2
  OR space = context.record_current_space(id)
);

-- context.record_texts
GRANT SELECT ON context.record_texts TO myctx_request;
CREATE POLICY read ON context.record_texts FOR SELECT
USING (CASE
  WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on')
    THEN record_id IN (
      SELECT m.record_id FROM context.my_records() m
      WHERE m.can_read
    )
  ELSE context.may_read(record_id)
END);

-- context.record_imports
GRANT SELECT ON context.record_imports TO myctx_request;
CREATE POLICY read ON context.record_imports FOR SELECT
USING (context.may_read(record_id));

-- context.record_keys
GRANT SELECT ON context.record_keys TO myctx_request;
CREATE POLICY own ON context.record_keys FOR SELECT
USING (user_id = context.acting_user_id() AND context.my_record_access(record_id) > 0);

CREATE FUNCTION context.trg_records_before_write() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  NEW.tags := ARRAY(SELECT DISTINCT lower(btrim(t)) FROM unnest(NEW.tags) t WHERE btrim(t) <> '' ORDER BY 1);
  IF TG_OP = 'INSERT' THEN
    NEW.revision   := 1;
    NEW.created_by := context.acting_person();
    NEW.updated_by := NEW.created_by;
    NEW.created_at := now();
    NEW.updated_at := now();
    RETURN NEW;
  END IF;
  NEW.id         := OLD.id;
  NEW.kind       := OLD.kind;
  NEW.created_by := OLD.created_by;
  NEW.created_at := OLD.created_at;
  -- Nobody can choose or change the time.
  IF NEW.archived_at IS NOT NULL THEN NEW.archived_at := coalesce(OLD.archived_at, clock_timestamp()); END IF;
  IF NEW IS NOT DISTINCT FROM OLD THEN RETURN NEW; END IF;

  -- Another trigger moves records too, for example when a person gets another username.
  IF pg_trigger_depth() = 1 AND NOT context.is_operator()
     AND (NEW.space, NEW.archived_at) IS DISTINCT FROM (OLD.space, OLD.archived_at)
     AND context.my_record_access(OLD.id) < 3 THEN
    RAISE EXCEPTION 'Only an owner can move, archive or restore a record'
      USING ERRCODE = '42501', DETAIL = 'owner_access_required';
  END IF;
  -- The row rules let an assistant reach a sensitive record here to archive or restore it. For its key it needs an
  -- approval to edit.
  IF context.is_assistant() AND pg_trigger_depth() = 1
     AND NEW.external_key IS DISTINCT FROM OLD.external_key AND NOT context.may_edit(OLD.id) THEN
    RAISE EXCEPTION 'permission denied: cannot change the import key of %', OLD.id USING ERRCODE = '42501';
  END IF;
  NEW.revision   := OLD.revision + 1;
  NEW.updated_by := context.acting_person();
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_records_before_write BEFORE INSERT OR UPDATE ON context.records
FOR EACH ROW EXECUTE FUNCTION context.trg_records_before_write();

-- A space change alters who can see a record, in either direction, so it needs the right to share like
-- every other sharing change.
CREATE FUNCTION context.trg_guard_sharing_space_move() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF pg_trigger_depth() = 1 AND NOT context.is_operator() AND NOT context.may_share(OLD.id) THEN
    RAISE EXCEPTION 'permission denied: changing the space of a record requires sharing:write'
      USING ERRCODE = '42501', DETAIL = 'sharing_scope_required';
  ELSIF pg_trigger_depth() = 1 AND OLD.sensitive AND context.is_assistant() THEN
    RAISE EXCEPTION 'Only a person can move a sensitive record' USING ERRCODE = '42501', DETAIL = 'person_required';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_records_guard_sharing_space_move BEFORE UPDATE OF space ON context.records
FOR EACH ROW
WHEN (old.space IS DISTINCT FROM new.space)
EXECUTE FUNCTION context.trg_guard_sharing_space_move();

-- On-demand import matches records by external_key across every visible
-- space, so a forged importer key would pull a private thread into someone
-- else's record. Only the owner of connected account <connected_account32> may label a record
-- email|thread|paperless:<connected_account32>:... SECURITY DEFINER because user roles
-- have no access to ingest.
CREATE FUNCTION context.trg_records_connected_account_key_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_src text := substring(NEW.external_key from '^(?:email|thread|paperless):([0-9a-f]{32}):');
BEGIN
  -- Depth > 1 is trg_record_circles_after_delete_space_sync appending ':detached:' to an existing key.
  IF v_src IS NULL OR pg_trigger_depth() <> 1 OR context.is_operator() THEN
    RETURN NEW;
  END IF;
  -- An unchanged key passes, so other writers can still edit an imported record.
  IF TG_OP = 'UPDATE' THEN
    IF NEW.external_key IS NOT DISTINCT FROM OLD.external_key THEN
      RETURN NEW;
    END IF;
  END IF;
  IF NOT EXISTS (
    SELECT FROM ingest.connected_accounts s
    WHERE s.id = v_src::uuid AND s.owner_user_id = context.acting_user_id()
  ) THEN
    RAISE EXCEPTION 'permission denied: external_key % is reserved for imports by the owner of that connected account', NEW.external_key
      USING ERRCODE = '42501', DETAIL = 'connected_account_key_reserved';
  END IF;
  -- An import key stays taken like a person's key, also for an assistant that cannot find its document. The answer is
  -- the same wherever that document is. Only add_record leaves a document in use in the same space to the unique index,
  -- because an import then uses that document.
  IF EXISTS (
    SELECT FROM context.records r
    WHERE r.external_key = NEW.external_key AND r.id <> NEW.id AND r.deleted_at IS NULL
      AND (TG_OP = 'UPDATE' OR r.archived_at IS NOT NULL OR r.space <> NEW.space)
      AND context._account_record_access(r.id, context.acting_user_id()) >= 1
  ) THEN
    RAISE EXCEPTION 'external_key is already in use for another document'
      USING ERRCODE = '23505', DETAIL = 'document_key_in_use';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_records_connected_account_key_guard BEFORE INSERT OR UPDATE ON context.records
FOR EACH ROW EXECUTE FUNCTION context.trg_records_connected_account_key_guard();

-- Change or remove the import key of a document. An approval to edit is enough, and the row rules do not count it.
CREATE FUNCTION context.set_import_key(p_id uuid, p_key text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_archived timestamptz;
BEGIN
  SELECT archived_at INTO v_archived FROM context.records WHERE id = p_id AND kind = 'document' FOR NO KEY UPDATE;
  IF NOT FOUND OR NOT context.may_edit(p_id) THEN
    RAISE EXCEPTION 'permission denied: cannot change the import key of %', p_id USING ERRCODE = '42501';
  ELSIF v_archived IS NOT NULL THEN
    RAISE EXCEPTION 'The record is archived' USING ERRCODE = '23514', DETAIL = 'record_archived';
  END IF;
  UPDATE context.records SET external_key = p_key WHERE id = p_id;
END;
$$;
GRANT EXECUTE ON FUNCTION context.set_import_key(uuid, text) TO myctx_request;

-- Remember what a new document was imported from, even if somebody takes its key away later.
CREATE FUNCTION context.trg_records_remember_key() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  INSERT INTO context.record_imports (record_id, external_key) VALUES (NEW.id, NEW.external_key);
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_records_remember_key AFTER INSERT ON context.records
FOR EACH ROW WHEN (new.external_key ~ '^(email|thread|paperless):[0-9a-f]{32}:')
EXECUTE FUNCTION context.trg_records_remember_key();

-- Remember the mails or the scan of an import that has just saved a document, and which of its files came with which
-- one. A file is named by its contents, because it can be there already. All keys belong to connected accounts that the
-- caller may use.
CREATE FUNCTION context.remember_import(
  p_id uuid, p_keys text[], p_senders text[], p_sealed bytea[], p_sent timestamptz[],
  p_contents text[], p_file_keys text[]
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  -- An assistant may add more than it may edit later.
  IF NOT context.may_see_accounts() OR NOT EXISTS (
    SELECT FROM context.records r WHERE r.id = p_id AND r.kind = 'document'
      AND (context.may_edit(r.id) OR r.created_at = now() AND r.created_by = context.acting_person())
  ) OR EXISTS (
    SELECT FROM unnest(p_keys || p_file_keys) k (key) WHERE NOT context.may_use_account(context._account_of_key(k.key))
  ) THEN
    RAISE EXCEPTION 'permission denied: cannot remember an import for %', p_id USING ERRCODE = '42501';
  END IF;
  INSERT INTO context.record_imports (record_id, external_key, sender, sealed, sent_at)
  SELECT DISTINCT ON (x.key) p_id, x.key, x.sender, x.sealed, x.sent
  FROM unnest(p_keys, p_senders, p_sealed, p_sent) x (key, sender, sealed, sent) ORDER BY x.key
  ON CONFLICT (record_id, external_key)
  DO UPDATE SET sender = excluded.sender, sealed = excluded.sealed, sent_at = excluded.sent_at;
  INSERT INTO context.record_imports (record_id, external_key)
  SELECT DISTINCT f.id, x.key
  FROM unnest(p_contents, p_file_keys) x (sha256, key)
  JOIN context._imported_files(p_id) f ON EXISTS (
    SELECT FROM context.record_versions v WHERE v.record_id = f.id AND v.checksum IS NOT DISTINCT FROM x.sha256)
  -- Not a file that the person cannot see, as in context.has_contents.
  WHERE context._account_record_access(f.id, context._acting_enabled_user_id()) >= 1
  ORDER BY f.id, x.key
  ON CONFLICT DO NOTHING;
END;
$$;
GRANT EXECUTE ON FUNCTION
context.remember_import(uuid, text[], text[], bytea[], timestamptz[], text[], text[]) TO myctx_request;

-- The files on a document, and those that came with one of its mails or its scan and are on no document any more. The
-- same mail can be a document of its own too, with its own files.
CREATE FUNCTION context._imported_files(p_document uuid) RETURNS TABLE (id uuid)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT l.to_id FROM context.record_links l WHERE l.from_id = p_document AND l.relation = 'attachment'
  UNION
  SELECT f.id FROM context.record_imports d JOIN context.record_imports i USING (external_key)
  JOIN context.records f ON f.id = i.record_id AND f.kind = 'file'
  WHERE d.record_id = p_document
    AND NOT EXISTS (SELECT FROM context.record_links l WHERE l.to_id = f.id AND l.relation = 'attachment')
$$;

-- Which documents that the caller can find came from these mails, scans or conversations. It tells nothing about
-- other mails of a conversation, so it does not matter that the caller may not read it.
CREATE FUNCTION context.imported(p_keys text[]) RETURNS TABLE (external_key text, record_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT i.external_key, r.id FROM context.record_imports i JOIN context.records r ON r.id = i.record_id
  WHERE i.external_key = ANY(p_keys) AND r.kind = 'document' AND context.my_record_access(r.id) >= 1
$$;
GRANT EXECUTE ON FUNCTION context.imported(text[]) TO myctx_request;

-- All mails of a saved conversation, for an import that adds replies to it. An approval to edit is enough.
CREATE FUNCTION context.mails_to_update(p_id uuid) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT i.external_key FROM context.record_imports i
  WHERE i.record_id = p_id AND i.external_key LIKE 'email:%' AND context.may_edit(p_id)
$$;
GRANT EXECUTE ON FUNCTION context.mails_to_update(uuid) TO myctx_request;

-- The person who adds a record owns it. In the space of a circle it is shared with the circle.
CREATE FUNCTION context.trg_records_after_insert_acl() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_owner uuid := coalesce(context._acting_enabled_user_id(), (SELECT u.id FROM context.users u WHERE u.username = NEW.space));
BEGIN
  IF v_owner IS NOT NULL THEN
    INSERT INTO context.record_members (record_id, user_id, role) VALUES (NEW.id, v_owner, 'owner');
  END IF;
  INSERT INTO context.record_circles (record_id, circle, access)
  SELECT NEW.id, c.name, 'write' FROM context.circles c WHERE c.name = NEW.space AND c.archived_at IS NULL;
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_records_after_insert_acl AFTER INSERT ON context.records
FOR EACH ROW EXECUTE FUNCTION context.trg_records_after_insert_acl();

CREATE FUNCTION context.trg_records_after_space_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  -- A document that has left the space may come back shared with others, so its key names it, but no save uses it.
  UPDATE context.record_keys SET current = false WHERE record_id = NEW.id AND space <> NEW.space AND current;
  -- trg_record_circles_after_delete_space_sync already changed the circles.
  IF pg_trigger_depth() > 1 THEN RETURN NULL; END IF;
  -- The trigger on record_circles adds the owners, and refuses a circle that somebody has just archived.
  INSERT INTO context.record_circles (record_id, circle, access)
  SELECT NEW.id, c.name, 'write' FROM context.circles c WHERE c.name = NEW.space
  ON CONFLICT (record_id, circle) DO NOTHING;
  -- Only now, or it would end the approvals of people who are in both circles.
  DELETE FROM context.record_circles WHERE record_id = NEW.id AND circle = OLD.space;
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_records_after_space_change AFTER UPDATE OF space ON context.records
FOR EACH ROW
WHEN (old.space IS DISTINCT FROM new.space)
EXECUTE FUNCTION context.trg_records_after_space_change();

-- The prefix in the spelling that the space already has, also for the parts before it: travel/2027 becomes
-- Travel/2027 next to Travel/2026. Only other records that the caller can find count.
CREATE FUNCTION context._known_prefix(p_space text, p_prefix text, p_id uuid DEFAULT null) RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce((
    SELECT array_to_string((string_to_array(known.prefix, '/'))[:n] || parts[n + 1:], '/')
    FROM (SELECT string_to_array(p_prefix, '/') AS parts) p
    CROSS JOIN LATERAL generate_series(cardinality(parts), 1, -1) n
    CROSS JOIN LATERAL (SELECT lower(array_to_string(parts[:n], '/')) AS part) q
    CROSS JOIN LATERAL (
      SELECT r.prefix FROM context.records r
      WHERE r.space = p_space AND r.prefix <> '' AND r.id IS DISTINCT FROM p_id
        -- The part itself or anything below it. "0" is the character after "/".
        AND (lower(r.prefix) = part OR lower(r.prefix) ~>=~ (part || '/') AND lower(r.prefix) ~<~ (part || '0'))
        AND context.my_record_access(r.id) >= 1
      LIMIT 1
    ) known
    ORDER BY n DESC LIMIT 1
  ), p_prefix)
$$;

-- Lock the record, then check the caller and the revision that the change is based on.
CREATE FUNCTION context._lock_for_edit(p_id uuid, p_revision integer) RETURNS context.records
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE r context.records;
BEGIN
  SELECT * INTO r FROM context.records WHERE id = p_id FOR NO KEY UPDATE;
  IF NOT FOUND OR NOT context.may_edit(p_id) THEN
    RAISE EXCEPTION 'permission denied: cannot change record %', p_id USING ERRCODE = '42501';
  ELSIF r.archived_at IS NOT NULL THEN
    RAISE EXCEPTION 'The record is archived' USING ERRCODE = '23514', DETAIL = 'record_archived';
  ELSIF r.revision IS DISTINCT FROM p_revision THEN
    RAISE EXCEPTION 'Someone else changed the record first' USING ERRCODE = '23514', DETAIL = 'version_replaced';
  END IF;
  RETURN r;
END;
$$;

CREATE FUNCTION context._add_version(
  r context.records, p_id uuid, p_number integer, p_body text, p_sealed bytea, p_mime text, p_checksum text, p_uri text
) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO context.record_versions (
    id, record_id, kind, version, title, body, sealed, tags, starts_on, ends_on,
    mime_type, checksum, external_uri, size_bytes, created_by, actor_app, change_reason
  )
  SELECT p_id, r.id, r.kind, p_number, r.title, p_body, p_sealed, r.tags, r.starts_on, r.ends_on, p_mime, p_checksum, nullif(btrim(p_uri), ''),
    (SELECT b.size_bytes FROM context.blobs b WHERE b.sha256 = p_checksum),
    context.acting_person(), context.acting_app(), nullif(btrim(current_setting('myctx.reason', true)), '')
$$;

-- Readable text never stays with a sensitive record, whatever the server sends.
CREATE FUNCTION context.check_sealed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF (NEW.sealed IS NOT NULL) IS DISTINCT FROM (SELECT r.sensitive FROM context.records r WHERE r.id = NEW.record_id) THEN
    RAISE EXCEPTION 'The text of a sensitive record must be encrypted, and no other text'
      USING ERRCODE = '23514', DETAIL = 'text_not_sealed';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER check_sealed BEFORE INSERT OR UPDATE OF body, sealed ON context.record_texts
FOR EACH ROW EXECUTE FUNCTION context.check_sealed();
CREATE TRIGGER check_sealed BEFORE INSERT OR UPDATE OF body, sealed ON context.record_versions
FOR EACH ROW EXECUTE FUNCTION context.check_sealed();
CREATE TRIGGER check_sealed BEFORE INSERT OR UPDATE OF sender, sealed ON context.record_imports
FOR EACH ROW WHEN (num_nonnulls(new.sender, new.sealed) > 0) EXECUTE FUNCTION context.check_sealed();

-- How long the readable text is, also for one that is encrypted.
CREATE FUNCTION context.text_bytes(p_body text, p_sealed bytea) RETURNS bigint
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT octet_length(p_body)::bigint + coalesce(octet_length(p_sealed) - 49, 0)
$$;

-- End the current version. Returns its number.
CREATE FUNCTION context._end_version(p_id uuid) RETURNS integer
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  UPDATE context.record_versions SET replaced_at = clock_timestamp()
  WHERE record_id = p_id AND replaced_at IS NULL RETURNING version
$$;

-- Whether the caller may add a record to a space. An import leaves out attachments that it may not add.
CREATE FUNCTION context.may_add(p_kind text, p_space text, p_attached boolean) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(
    context.my_level(p_kind) >= 3
    -- An assistant limited to a selection can only add files to a document in it.
    AND (p_attached OR context.agent_allows_circle(NULL::text))
    AND (p_space = context.acting_user() OR context.my_circle_access(p_space) >= 2 AND context.agent_allows_circle(p_space)),
    false)
$$;

-- Refuse a record that the caller may not add to a space. An upload also asks this before it stores any bytes.
CREATE FUNCTION context.check_may_add(p_kind text, p_space text, p_attached boolean) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF context.may_add(p_kind, p_space, p_attached) THEN
    RETURN;
  ELSIF context.is_assistant() AND (
    context.my_level(p_kind) < 3 OR NOT p_attached AND NOT context.agent_allows_circle(NULL::text)
  ) THEN
    RAISE EXCEPTION 'permission denied: this assistant cannot add a %', p_kind
      USING ERRCODE = '42501', DETAIL = 'assistant_cannot_add';
  END IF;
  RAISE EXCEPTION 'permission denied: cannot add a % in this space', p_kind USING ERRCODE = '42501';
END;
$$;
GRANT EXECUTE ON FUNCTION context.may_add(text, text, boolean), context.check_may_add(text, text, boolean)
TO myctx_request;

-- Add a document or a file. A file has contents that add_blob recorded, a link to another system or both.
-- p_version is the ID of the first version, which an upload reserves before. p_attach_to is the document that
-- the file belongs to. The text of a sensitive record comes in p_sealed, and it is encrypted for p_id, so the server
-- chooses that before. Returns the ID of the record, or NULL if another active one already has the import key.
CREATE FUNCTION context.add_record(
  p_kind text, p_space text, p_title text, p_body text DEFAULT '', p_tags text[] DEFAULT '{}', p_prefix text DEFAULT '',
  p_sensitive boolean DEFAULT false, p_starts timestamptz DEFAULT null, p_ends timestamptz DEFAULT null,
  p_key text DEFAULT null, p_aliases text[] DEFAULT '{}',
  p_mime text DEFAULT null, p_checksum text DEFAULT null, p_uri text DEFAULT null,
  p_version uuid DEFAULT uuidv7(), p_attach_to uuid DEFAULT null, p_id uuid DEFAULT uuidv7(),
  p_sealed bytea DEFAULT null
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r context.records;
  doc context.records;
BEGIN
  PERFORM context.acting_person(); -- Tells the server when the account is not active.
  -- Sharing the record locks the circle. That must come before the lock of the document.
  PERFORM FROM context.circles WHERE name = p_space FOR SHARE;
  IF p_attach_to IS NOT NULL THEN
    -- The whole transaction may save the document too, so take the lock for that now.
    SELECT * INTO doc FROM context.records WHERE id = p_attach_to FOR NO KEY UPDATE;
    IF NOT coalesce(p_kind = 'file' AND doc.kind = 'document' AND context.may_edit(doc.id), false) THEN
      RAISE EXCEPTION 'permission denied: cannot attach to %', p_attach_to USING ERRCODE = '42501';
    ELSIF doc.archived_at IS NOT NULL THEN
      RAISE EXCEPTION 'The record is archived' USING ERRCODE = '23514', DETAIL = 'record_archived';
    ELSIF doc.sensitive AND NOT p_sensitive AND context.is_assistant() THEN
      RAISE EXCEPTION 'What an assistant adds to a sensitive document is sensitive too' USING ERRCODE = '23514';
    END IF;
  END IF;
  PERFORM context.check_may_add(p_kind, p_space, p_attach_to IS NOT NULL);

  INSERT INTO context.records (id, kind, space, prefix, title, tags, sensitive, starts_on, ends_on, external_key)
  VALUES (p_id, p_kind, p_space, context._known_prefix(p_space, p_prefix), p_title, p_tags, p_sensitive, p_starts, p_ends, p_key)
  ON CONFLICT (space, external_key) WHERE external_key IS NOT NULL AND archived_at IS NULL AND deleted_at IS NULL
  DO NOTHING RETURNING * INTO r;
  IF NOT FOUND THEN RETURN NULL; END IF;
  INSERT INTO context.record_texts (record_id, body, sealed, search_aliases)
  VALUES (r.id, p_body, p_sealed, CASE WHEN p_sensitive THEN '{}' ELSE p_aliases END);
  PERFORM context._add_version(r, p_version, 1, p_body, p_sealed, p_mime, p_checksum, p_uri);
  PERFORM context.log_change(r.id, 'INSERT', '{}', p_version);

  IF p_attach_to IS NOT NULL THEN
    INSERT INTO context.agent_records (user_id, agent_id, record_id)
    SELECT g.user_id, g.agent_id, r.id FROM context.agents g
    WHERE g.user_id = context.acting_user_id() AND g.agent_id = nullif(current_setting('myctx.agent_id', true), '')
      AND g.selected_only;
    -- An assistant must find the file to attach it.
    INSERT INTO context.record_links (from_id, to_id, relation) VALUES (p_attach_to, r.id, 'attachment');
  END IF;
  RETURN r.id;
END;
$$;

-- The only place that decides when a record gets a new version, for documents and files. v is the current version with
-- the changes of the caller, and with the ID for the new version. Another title, text, tag, date or contents makes one
-- version, another prefix makes none, and other search aliases are no change. The caller has locked the record.
-- Returns the new revision, or the same one if nothing changed.
CREATE FUNCTION context._save(
  old context.records, v context.record_versions, p_prefix text DEFAULT null, p_aliases text[] DEFAULT null
) RETURNS integer
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r context.records;
  before context.record_versions;
  old_text context.record_texts;
  new_text boolean;
  new_contents boolean;
  changed text[];
BEGIN
  -- The new version needs its contents, and an upload locks them first too. Then come the version that ends, the lock of
  -- _quota_charge, and the job for the vectors.
  PERFORM FROM context.blobs WHERE sha256 = v.checksum FOR KEY SHARE;
  SELECT * INTO STRICT before FROM context.record_versions WHERE record_id = old.id AND replaced_at IS NULL FOR NO KEY UPDATE;
  PERFORM pg_advisory_xact_lock(509);
  SELECT * INTO STRICT old_text FROM context.record_texts WHERE record_id = old.id;
  new_text := v.body <> old_text.body OR v.sealed IS DISTINCT FROM old_text.sealed;
  new_contents := (v.checksum, v.external_uri, v.mime_type) IS DISTINCT FROM (before.checksum, before.external_uri, before.mime_type);
  -- The quota counts the title and the text one after the other. The one that gets shorter must be first.
  IF octet_length(v.title) > octet_length(old.title)
     AND context.text_bytes(v.body, v.sealed) < context.text_bytes(old_text.body, old_text.sealed) THEN
    UPDATE context.record_texts SET body = v.body, sealed = v.sealed WHERE record_id = old.id;
  END IF;
  UPDATE context.records SET
    title = v.title, tags = v.tags, starts_on = v.starts_on, ends_on = v.ends_on,
    prefix = CASE WHEN p_prefix IS NULL THEN prefix ELSE context._known_prefix(space, p_prefix, old.id) END,
    -- The trigger counts it if anything changed. It cannot see the text and the contents.
    revision = revision + (new_text OR new_contents)::integer
  WHERE id = old.id RETURNING * INTO r;
  -- Every column that changed, so nobody has to list a new one here.
  changed := array_remove(ARRAY[CASE WHEN new_contents THEN 'contents' END, CASE WHEN new_text THEN 'body' END], NULL) || ARRAY(
    SELECT o.key FROM json_each(to_json(old)) WITH ORDINALITY o (key, value, n)
    WHERE o.key NOT IN ('revision', 'updated_by', 'updated_at') AND o.value::jsonb IS DISTINCT FROM to_jsonb(r) -> o.key
    ORDER BY o.n
  );

  -- The aliases stay until somebody saves others. Nobody can see that they changed.
  UPDATE context.record_texts SET body = v.body, sealed = v.sealed,
    search_aliases = CASE WHEN r.sensitive THEN '{}' ELSE coalesce(p_aliases, search_aliases) END
  WHERE record_id = old.id AND (new_text OR search_aliases <> p_aliases);
  IF cardinality(changed) = 0 THEN
    RETURN r.revision;
  ELSIF changed = '{prefix}' THEN
    PERFORM context.log_change(old.id, 'UPDATE', changed);
    RETURN r.revision;
  END IF;

  PERFORM context._add_version(r, v.id, context._end_version(old.id) + 1, v.body, v.sealed, v.mime_type, v.checksum, v.external_uri);
  IF new_contents THEN
    DELETE FROM context.record_chunks WHERE version_id = before.id AND page_no > 0;
    PERFORM context.enqueue_parents(ARRAY[old.id]);
  END IF;
  -- What is left are the chunks of a title, text and pages that did not change.
  UPDATE context.record_chunks SET version_id = v.id WHERE version_id = before.id;
  PERFORM context._move_pages(ARRAY[old.id]);
  PERFORM context.log_change(old.id, 'UPDATE', changed, v.id);
  RETURN r.revision;
END;
$$;

-- Change the text, title, tags, dates and prefix of a record. NULL keeps the value. The dates have no
-- default, because NULL removes them. A sensitive record gets its text in p_sealed. The same text looks the same when
-- it is encrypted again, so this sees whether it changed. Returns the new revision, or the same one if nothing changed.
CREATE FUNCTION context.save_record(
  p_id uuid,
  p_revision integer,
  p_starts timestamptz,
  p_ends timestamptz,
  p_title text DEFAULT null,
  p_body text DEFAULT null,
  p_tags text[] DEFAULT null, p_prefix text DEFAULT null, p_aliases text[] DEFAULT null,
  p_sealed bytea DEFAULT null
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  old context.records := context._lock_for_edit(p_id, p_revision);
  v context.record_versions;
BEGIN
  SELECT * INTO STRICT v FROM context.record_versions WHERE record_id = p_id AND replaced_at IS NULL;
  v.id := uuidv7();
  v.title := coalesce(p_title, v.title);
  v.body := coalesce(p_body, v.body);
  v.sealed := coalesce(p_sealed, v.sealed);
  v.tags := coalesce(p_tags, v.tags);
  v.starts_on := p_starts;
  v.ends_on := p_ends;
  RETURN context._save(old, v, p_prefix, p_aliases);
END;
$$;

-- Take the locks of save_record early and check the same, for a caller that first reads the text it changes. The
-- approval is locked after these and before the counter for stored bytes, so this must not take the counter.
CREATE FUNCTION context.lock_to_edit(p_id uuid, p_revision integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context._lock_for_edit(p_id, p_revision);
  PERFORM FROM context.record_versions WHERE record_id = p_id AND replaced_at IS NULL FOR NO KEY UPDATE;
END;
$$;

-- Lock records that an owner wants to make sensitive or ordinary. An assistant can only make them sensitive, if it
-- may change them without asking. The revisions are those that the caller saw.
CREATE FUNCTION context._lock_to_convert(p_ids uuid[], p_revisions integer[], p_sensitive boolean) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM FROM context.records WHERE id = ANY(p_ids) ORDER BY id FOR NO KEY UPDATE;
  IF EXISTS (
    SELECT FROM unnest(p_ids) x (id) WHERE context.my_record_access(x.id) < 3
      OR NOT (context.is_console() OR p_sensitive AND context.is_assistant() AND context.may_change(x.id))
  ) THEN
    RAISE EXCEPTION 'Only an owner can make a record sensitive, and only in the console make it ordinary'
      USING ERRCODE = '42501';
  END IF;
  IF EXISTS (
    SELECT FROM unnest(p_ids, p_revisions) x (id, seen) LEFT JOIN context.records r ON r.id = x.id
    WHERE r.revision IS DISTINCT FROM x.seen
  ) THEN
    RAISE EXCEPTION 'Someone else changed the record first' USING ERRCODE = '23514', DETAIL = 'version_replaced';
  END IF;
END;
$$;

-- What the server must encrypt or open before set_sensitive, each different text once. These are all versions, also
-- ones in the trash and from before the owner got access, so the server never shows them to anybody. The senders of
-- imported mails are texts too.
CREATE FUNCTION context.texts_to_convert(p_ids uuid[], p_revisions integer[], p_sensitive boolean)
RETURNS TABLE (record_id uuid, body text, sealed bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context._lock_to_convert(p_ids, p_revisions, p_sensitive);
  RETURN QUERY
    SELECT x.record_id, x.body, x.sealed FROM (
      SELECT t.record_id, t.body::text, t.sealed::bytea FROM context.record_texts t WHERE t.record_id = ANY(p_ids)
      UNION SELECT v.record_id, v.body, v.sealed::bytea FROM context.record_versions v WHERE v.record_id = ANY(p_ids)
      UNION SELECT i.record_id, i.sender::text, i.sealed::bytea FROM context.record_imports i
      WHERE i.record_id = ANY(p_ids) AND num_nonnulls(i.sender, i.sealed) > 0
    ) x JOIN context.records r ON r.id = x.record_id WHERE r.sensitive <> p_sensitive;
END;
$$;

-- Make a record sensitive or ordinary, and others with it. The last three lists have each text of
-- texts_to_convert twice, readable and encrypted. Returns the new revision of p_id.
CREATE FUNCTION context.set_sensitive(
  p_id uuid, p_revision integer, p_sensitive boolean, p_also uuid[] DEFAULT '{}',
  p_also_revisions integer[] DEFAULT '{}',
  p_records uuid[] DEFAULT '{}', p_bodies text[] DEFAULT '{}', p_sealed bytea[] DEFAULT '{}'
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  ids uuid[] := p_also || p_id;
  now_at integer;
BEGIN
  PERFORM context._lock_to_convert(ids, p_also_revisions || p_revision, p_sensitive);
  IF p_sensitive THEN PERFORM context.lock_approvals(ids); END IF;
  UPDATE context.records SET sensitive = p_sensitive WHERE id = ANY(ids) AND sensitive <> p_sensitive;
  IF FOUND THEN
    UPDATE context.record_texts t SET body = CASE WHEN p_sensitive THEN '' ELSE x.body END,
      sealed = CASE WHEN p_sensitive THEN x.sealed END, search_aliases = '{}'
    FROM unnest(p_records, p_bodies, p_sealed) x (record_id, body, sealed)
    WHERE t.record_id = ANY(ids) AND t.record_id = x.record_id AND (t.sealed IS NULL) = p_sensitive
      AND CASE WHEN p_sensitive THEN t.body = x.body ELSE t.sealed = x.sealed END;
    UPDATE context.record_versions v SET body = CASE WHEN p_sensitive THEN '' ELSE x.body END,
      sealed = CASE WHEN p_sensitive THEN x.sealed END
    FROM unnest(p_records, p_bodies, p_sealed) x (record_id, body, sealed)
    WHERE v.record_id = ANY(ids) AND v.record_id = x.record_id AND (v.sealed IS NULL) = p_sensitive
      AND CASE WHEN p_sensitive THEN v.body = x.body ELSE v.sealed = x.sealed END;
    UPDATE context.record_imports i SET sender = CASE WHEN NOT p_sensitive THEN x.body END,
      sealed = CASE WHEN p_sensitive THEN x.sealed END
    FROM unnest(p_records, p_bodies, p_sealed) x (record_id, body, sealed)
    WHERE i.record_id = ANY(ids) AND i.record_id = x.record_id
      AND CASE WHEN p_sensitive THEN i.sender = x.body ELSE i.sealed = x.sealed END;
    IF EXISTS (SELECT FROM context.record_texts WHERE record_id = ANY(ids) AND (sealed IS NULL) = p_sensitive)
       OR EXISTS (SELECT FROM context.record_versions WHERE record_id = ANY(ids) AND (sealed IS NULL) = p_sensitive)
       OR EXISTS (SELECT FROM context.record_imports
         WHERE record_id = ANY(ids) AND CASE WHEN p_sensitive THEN sender IS NOT NULL ELSE sealed IS NOT NULL END) THEN
      RAISE EXCEPTION 'A text of the record was not converted' USING ERRCODE = '23514', DETAIL = 'text_not_sealed';
    END IF;
    -- The text of the pages is readable, also that of earlier versions. When the files are ordinary again, the
    -- server reads those that it can. It cannot read a PDF.
    IF p_sensitive THEN DELETE FROM context.record_pages WHERE record_id = ANY(ids); END IF;
    -- Once for all of them, because it reads the words of all texts.
    PERFORM context.rebuild_vocabulary();
  END IF;
  SELECT revision INTO now_at FROM context.records WHERE id = p_id;
  RETURN now_at;
END;
$$;
GRANT EXECUTE ON FUNCTION context.add_record(
  text, text, text, text, text[], text, boolean, timestamptz, timestamptz, text, text[], text, text, text,
  uuid, uuid, uuid, bytea
), context.save_record(uuid, integer, timestamptz, timestamptz, text, text, text[], text, text[], bytea),
context.lock_to_edit(uuid, integer), context.texts_to_convert(uuid[], integer[], boolean),
context.set_sensitive(uuid, integer, boolean, uuid[], integer[], uuid[], text[], bytea[]) TO myctx_request;
