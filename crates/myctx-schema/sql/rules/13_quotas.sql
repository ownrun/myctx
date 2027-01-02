-- How storage is counted and limited.

CREATE FUNCTION context._quota_charge(p_user uuid, p_resource text, delta bigint) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  limits RECORD;
  bucket TIMESTAMP;
  account UUID;
  total BIGINT;
BEGIN
  IF delta = 0 THEN RETURN; END IF;
  -- One request can charge the counters in another order than the next one, so take a lock for all of them.
  IF p_resource <> 'embedding_bytes' THEN PERFORM pg_advisory_xact_lock(509); END IF;
  SELECT * INTO limits FROM context._quota_limits(p_user, p_resource);
  FOREACH account IN ARRAY ARRAY[NULL::uuid, p_user] LOOP
    INSERT INTO context.quota_usage(user_id, resource, used)
    VALUES (account, p_resource, 0) ON CONFLICT DO NOTHING;
    IF p_resource = 'embedding_bytes' AND account IS NULL THEN
      -- Read the clock after waiting so a queued request cannot undo rollover.
      PERFORM 1 FROM context.quota_usage
      WHERE user_id IS NULL AND resource = p_resource FOR UPDATE;
      bucket := date_trunc(limits.period, clock_timestamp() AT TIME ZONE 'UTC');
    END IF;
    UPDATE context.quota_usage
    SET used = CASE WHEN period_start IS DISTINCT FROM bucket THEN delta ELSE used + delta END,
        period_start = bucket
    WHERE resource = p_resource AND (user_id = account OR (account IS NULL AND user_id IS NULL))
    RETURNING used INTO STRICT total;
    IF delta > 0 AND total > (CASE WHEN account IS NULL THEN limits.server_cap ELSE limits.user_cap END) THEN
      RAISE EXCEPTION 'Quota exceeded' USING ERRCODE = 'LC429', DETAIL = p_resource;
    END IF;
    EXIT WHEN p_user IS NULL;
  END LOOP;
END;
$$;

CREATE FUNCTION context._quota_limits(
  p_user uuid, p_resource text, OUT server_cap bigint, OUT user_cap bigint, OUT period text
) RETURNS record
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $$
DECLARE
  cfg JSONB := nullif(current_setting('myctx.quotas', true), '')::jsonb;
  account TEXT;
BEGIN
  IF cfg IS NULL THEN RETURN; END IF;
  IF cfg->'users' <> '{}'::jsonb THEN
    SELECT username INTO account FROM context.users WHERE id = p_user;
  END IF;
  server_cap := (cfg->'server'->>p_resource)::bigint;
  user_cap := coalesce(cfg->'users'->account->>p_resource, cfg->'per_user'->>p_resource)::bigint;
  period := coalesce(cfg->>'period', 'month');
END;
$$;

CREATE FUNCTION context.reserve_embedding_bytes(p_bytes bigint, p_record uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  account UUID := context._acting_enabled_user_id();
BEGIN
  IF account IS NULL OR NOT context.has_scope('context:read') OR p_bytes IS NULL OR p_bytes <= 0 THEN
    RAISE insufficient_privilege;
  END IF;
  IF p_record IS NOT NULL THEN
    -- The person who added the document pays, and for a file the one who uploaded its current contents.
    SELECT o.user_id INTO account
    FROM context.records i JOIN context.record_versions v ON v.record_id = i.id AND v.replaced_at IS NULL
    JOIN context.quota_objects o ON o.kind = CASE i.kind WHEN 'file' THEN 'file_bytes' ELSE 'content_bytes' END
      AND o.object_id = CASE i.kind WHEN 'file' THEN context._counted_version(v) ELSE i.id END
    WHERE i.id = p_record AND context.has_scope('context:write') AND context.my_record_access(i.id) >= 2
      AND CASE i.kind WHEN 'file' THEN context.file_embedding_access(i.space) ELSE context.embedding_access(i.space) END >= 2
      AND NOT ('no-embed' = ANY(i.tags));
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
  END IF;
  PERFORM context._quota_charge(account, 'embedding_bytes', p_bytes);
END;
$$;
GRANT EXECUTE ON FUNCTION context.reserve_embedding_bytes(bigint, uuid) TO myctx_request;

-- What the caller can still add: with a new record its title, text and contents, with an edited document new text and
-- files, and without both only contents.
CREATE FUNCTION context.upload_budget(
  new_record boolean, edited_document uuid, OUT file_bytes bigint, OUT content_bytes bigint
) RETURNS record
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  uploader UUID := context._acting_enabled_user_id();
  creator UUID := uploader;
  prior BIGINT := 0;
  account UUID;
  limits RECORD;
  available BIGINT;
  metric TEXT;
BEGIN
  IF uploader IS NULL OR NOT context.has_scope('vault:write') THEN
    RAISE insufficient_privilege;
  END IF;
  IF edited_document IS NOT NULL THEN
    SELECT o.user_id, octet_length(i.title) + context.text_bytes(t.body, t.sealed) INTO creator, prior
    FROM context.records i JOIN context.record_texts t ON t.record_id = i.id
    JOIN context.quota_objects o ON o.object_id = i.id AND o.kind = 'content_bytes'
    WHERE i.id = edited_document AND i.archived_at IS NULL AND context.may_edit(i.id);
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
  END IF;
  FOREACH metric IN ARRAY ARRAY['documents','content_bytes','file_bytes'] LOOP
    CONTINUE WHEN metric = 'documents' AND NOT new_record;
    CONTINUE WHEN metric = 'content_bytes' AND NOT new_record AND edited_document IS NULL;
    account := CASE WHEN metric = 'file_bytes' THEN uploader ELSE creator END;
    SELECT * INTO limits FROM context._quota_limits(account, metric);
    available := least(
      limits.server_cap - coalesce((SELECT used FROM context.quota_usage WHERE user_id IS NULL AND resource = metric), 0),
      CASE WHEN account IS NOT NULL THEN limits.user_cap -
        coalesce((SELECT used FROM context.quota_usage WHERE user_id = account AND resource = metric), 0) END);
    IF metric = 'documents' AND available <= 0 THEN
      RAISE EXCEPTION 'Quota exceeded' USING ERRCODE = 'LC429', DETAIL = metric;
    ELSIF metric = 'content_bytes' AND available IS NOT NULL THEN
      content_bytes := prior + greatest(0, available);
    ELSIF metric = 'file_bytes' AND available IS NOT NULL THEN
      file_bytes := greatest(0, available);
    END IF;
  END LOOP;
END;
$$;
GRANT EXECUTE ON FUNCTION context.upload_budget(boolean, uuid) TO myctx_request;

-- context.quota_objects has row security and no policy, so only its owner can use it.
-- context.quota_usage has row security and no policy, so only its owner can use it.

-- The version of a file that the quota counts for the contents of v. Several versions can have the same ones.
CREATE FUNCTION context._counted_version(v context.record_versions) RETURNS uuid
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT x.id FROM context.record_versions x JOIN context.quota_objects o ON o.kind = 'file_bytes' AND o.object_id = x.id
  WHERE x.record_id = v.record_id AND coalesce(x.checksum, x.external_uri) = coalesce(v.checksum, v.external_uri) LIMIT 1
$$;

-- A record costs its title and text, and a file also its contents, once for all of its versions that have them.
CREATE FUNCTION context.track_storage_quota() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  resource TEXT := TG_ARGV[0];
  account UUID;
  delta BIGINT;
BEGIN
  IF TG_TABLE_NAME = 'record_texts' THEN
    SELECT user_id INTO account FROM context.quota_objects WHERE kind = resource AND object_id = NEW.record_id;
    IF FOUND THEN
      PERFORM context._quota_charge(account, resource, context.text_bytes(NEW.body, NEW.sealed)
        - coalesce(context.text_bytes(OLD.body, OLD.sealed), 0));
    END IF;
    RETURN NULL;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF resource = 'file_bytes' THEN
      IF context._counted_version(NEW) IS NOT NULL THEN RETURN NULL; END IF;
    END IF;
    account := context.acting_user_id();
    INSERT INTO context.quota_objects VALUES (resource, NEW.id, account);
  ELSIF TG_OP = 'DELETE' THEN
    IF resource = 'file_bytes' THEN
      -- Another version still has these contents. It counts for them now.
      UPDATE context.quota_objects o SET object_id = v.id FROM (
        SELECT x.id FROM context.record_versions x WHERE x.record_id = OLD.record_id
          AND coalesce(x.checksum, x.external_uri) = coalesce(OLD.checksum, OLD.external_uri) LIMIT 1
      ) v WHERE o.kind = resource AND o.object_id = OLD.id;
      IF FOUND THEN RETURN NULL; END IF;
    END IF;
    DELETE FROM context.quota_objects WHERE kind = resource AND object_id = OLD.id
    RETURNING user_id INTO account;
    -- Nothing to give back. An error would keep the record forever.
    IF NOT FOUND THEN RETURN OLD; END IF;
  ELSE
    SELECT user_id INTO account FROM context.quota_objects WHERE kind = resource AND object_id = OLD.id;
    -- Another version of the file counts for these contents.
    IF NOT FOUND THEN RETURN NULL; END IF;
  END IF;
  IF resource = 'content_bytes' THEN
    IF TG_OP <> 'UPDATE' THEN
      PERFORM context._quota_charge(account, 'documents', CASE WHEN TG_OP = 'INSERT' THEN 1 ELSE -1 END);
    END IF;
    delta := coalesce(octet_length(NEW.title), 0)::bigint - coalesce(octet_length(OLD.title), 0);
    -- The text goes away with the record, so give both back here.
    IF TG_OP = 'DELETE' THEN
      delta := delta - (SELECT context.text_bytes(body, sealed) FROM context.record_texts WHERE record_id = OLD.id);
    END IF;
  ELSE
    -- Everyone pays the full size, also for contents that someone else has.
    delta := coalesce(NEW.size_bytes, 0) - coalesce(OLD.size_bytes, 0);
  END IF;
  PERFORM context._quota_charge(account, resource, delta);
  RETURN coalesce(NEW, OLD);
END;
$$;
CREATE TRIGGER track_document_quota AFTER INSERT OR UPDATE OF title ON context.records
FOR EACH ROW EXECUTE FUNCTION context.track_storage_quota('content_bytes');
-- Before, because the text must still be there.
CREATE TRIGGER track_removed_document_quota BEFORE DELETE ON context.records
FOR EACH ROW EXECUTE FUNCTION context.track_storage_quota('content_bytes');
CREATE TRIGGER track_text_quota AFTER INSERT OR UPDATE OF body, sealed ON context.record_texts
FOR EACH ROW EXECUTE FUNCTION context.track_storage_quota('content_bytes');
CREATE TRIGGER track_file_quota AFTER INSERT OR UPDATE OF size_bytes ON context.record_versions
FOR EACH ROW
WHEN (new.kind = 'file')
EXECUTE FUNCTION context.track_storage_quota('file_bytes');
CREATE TRIGGER track_removed_file_quota AFTER DELETE ON context.record_versions
FOR EACH ROW
WHEN (old.kind = 'file')
EXECUTE FUNCTION context.track_storage_quota('file_bytes');
