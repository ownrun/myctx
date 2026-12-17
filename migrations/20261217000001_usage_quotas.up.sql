-- Owner-only accounting. Keep the original UUID across username, ACL and space
-- changes, without adding private metadata to item snapshots or file responses.
CREATE TABLE context.quota_objects (
  kind TEXT NOT NULL CHECK (kind IN ('content_bytes', 'file_bytes')),
  object_id UUID NOT NULL,
  user_id UUID,
  bytes BIGINT NOT NULL CHECK (bytes >= 0),
  PRIMARY KEY (kind, object_id)
);
CREATE TABLE context.quota_usage (
  user_id UUID,
  resource TEXT NOT NULL CHECK (resource IN ('documents','content_bytes','file_bytes','embedding_bytes')),
  used BIGINT NOT NULL CHECK (used >= 0),
  period_start TIMESTAMP,
  UNIQUE NULLS NOT DISTINCT (user_id, resource)
);
REVOKE ALL ON context.quota_objects, context.quota_usage FROM PUBLIC;
ALTER TABLE context.quota_objects ENABLE ROW LEVEL SECURITY;
ALTER TABLE context.quota_usage ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION context._quota_limits(p_user UUID, p_resource TEXT,
    OUT server_cap BIGINT, OUT user_cap BIGINT, OUT period TEXT)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $$
DECLARE
  cfg JSONB := nullif(current_setting('lifecontext.quotas', true), '')::jsonb;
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

-- Storage deltas roll back with the originating write. Embedding reservations
-- commit before network I/O. The app uses READ COMMITTED. Lock across accounts
-- only for a configured server cap, then read a fresh snapshot after waiting.
CREATE FUNCTION context._quota_charge(p_user UUID, p_resource TEXT, delta BIGINT)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  limits RECORD;
  bucket TIMESTAMP;
  total BIGINT;
BEGIN
  IF delta = 0 THEN RETURN; END IF;
  SELECT * INTO limits FROM context._quota_limits(p_user, p_resource);
  IF limits.server_cap IS NOT NULL THEN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
      RAISE EXCEPTION 'Server quotas require read committed isolation';
    END IF;
    PERFORM pg_advisory_xact_lock(191937, 1);
  END IF;
  INSERT INTO context.quota_usage(user_id, resource, used)
    VALUES (p_user, p_resource, 0)
    ON CONFLICT (user_id, resource) DO NOTHING;
  IF p_resource = 'embedding_bytes' THEN
    PERFORM 1 FROM context.quota_usage
      WHERE user_id = p_user AND resource = p_resource FOR UPDATE;
    bucket := date_trunc(limits.period, clock_timestamp() AT TIME ZONE 'UTC');
  END IF;

  UPDATE context.quota_usage
  SET used = CASE WHEN period_start IS DISTINCT FROM bucket THEN delta ELSE used + delta END,
      period_start = bucket
  WHERE (user_id = p_user OR (p_user IS NULL AND user_id IS NULL)) AND resource = p_resource
  RETURNING used INTO STRICT total;
  IF delta > 0 AND (
    (p_user IS NOT NULL AND total > limits.user_cap)
    OR (limits.server_cap IS NOT NULL AND
        (SELECT sum(used) FROM context.quota_usage
         WHERE resource = p_resource AND period_start IS NOT DISTINCT FROM bucket) > limits.server_cap)
  ) THEN
    RAISE EXCEPTION 'Quota exceeded' USING ERRCODE = 'LC429', DETAIL = p_resource;
  END IF;
END;
$$;

CREATE FUNCTION context.track_storage_quota() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  resource TEXT := TG_ARGV[0];
  account UUID;
  prior BIGINT := 0;
  amount BIGINT := 0;
BEGIN
  IF TG_OP <> 'DELETE' THEN
    IF resource = 'content_bytes' THEN
      amount := octet_length(NEW.title)::bigint + octet_length(NEW.body);
    ELSE
      amount := coalesce(NEW.size_bytes, NEW.external_size_bytes, 0);
    END IF;
  END IF;
  IF TG_OP = 'INSERT' THEN
    SELECT id INTO account FROM context.users WHERE username = NEW.created_by;
    INSERT INTO context.quota_objects VALUES (resource, NEW.id, account, amount);
  ELSE
    SELECT user_id, bytes INTO STRICT account, prior FROM context.quota_objects
    WHERE kind = resource AND object_id = OLD.id;
    IF TG_OP = 'DELETE' THEN
      DELETE FROM context.quota_objects WHERE kind = resource AND object_id = OLD.id;
    ELSIF amount <> prior THEN
      UPDATE context.quota_objects SET bytes = amount WHERE kind = resource AND object_id = OLD.id;
    END IF;
  END IF;
  IF resource = 'content_bytes' AND TG_OP <> 'UPDATE' THEN
    PERFORM context._quota_charge(account, 'documents', CASE WHEN TG_OP = 'INSERT' THEN 1 ELSE -1 END);
  END IF;
  PERFORM context._quota_charge(account, resource, amount - prior);
  RETURN NULL;
END;
$$;
CREATE TRIGGER track_document_quota AFTER INSERT OR UPDATE OF title, body OR DELETE ON context.items
FOR EACH ROW EXECUTE FUNCTION context.track_storage_quota('content_bytes');
CREATE TRIGGER track_file_quota AFTER INSERT OR UPDATE OF data, external_size_bytes OR DELETE ON vault.files
FOR EACH ROW EXECUTE FUNCTION context.track_storage_quota('file_bytes');

-- CREATE TRIGGER holds both table locks through the sqlx transaction.
-- An old creator name may no longer exist. Unattributed usage still counts
-- against the server. Only persisted plaintext lengths are available in SQL.
INSERT INTO context.quota_objects
SELECT 'content_bytes', i.id, u.id, octet_length(i.title)::bigint + octet_length(i.body)
FROM context.items i LEFT JOIN context.users u ON u.username = i.created_by
UNION ALL
SELECT 'file_bytes', f.id, u.id, coalesce(f.size_bytes, f.external_size_bytes, 0)
FROM vault.files f LEFT JOIN context.users u ON u.username = f.created_by;

INSERT INTO context.quota_usage (user_id, resource, used)
SELECT user_id, kind, sum(bytes) FROM context.quota_objects GROUP BY user_id, kind
UNION ALL
SELECT user_id, 'documents', count(*) FROM context.quota_objects
WHERE kind = 'content_bytes' GROUP BY user_id;

-- Do not let the worker's traversal order determine the bill for a shared
-- document. Only accept an item that this user can currently index.
CREATE FUNCTION context.reserve_embedding_bytes(p_bytes BIGINT, p_item UUID) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  account UUID := context._acting_enabled_user_id();
BEGIN
  IF account IS NULL OR NOT context.has_scope('context:read') OR p_bytes IS NULL OR p_bytes <= 0 THEN
    RAISE insufficient_privilege;
  END IF;
  IF p_item IS NOT NULL THEN
    SELECT coalesce(o.user_id, account) INTO account
    FROM context.items i JOIN context.quota_objects o ON o.object_id = i.id AND o.kind = 'content_bytes'
    WHERE i.id = p_item AND context.has_scope('context:write')
      AND context.embedding_access(i.space) >= 2 AND context.my_item_access(i.id) >= 2
      AND NOT ('no-embed' = ANY(i.tags));
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
  END IF;
  PERFORM context._quota_charge(account, 'embedding_bytes', p_bytes);
END;
$$;

-- Advisory streaming bound only. Publication always rechecks in the trigger.
CREATE FUNCTION context.remaining_file_bytes(new_document BOOLEAN DEFAULT FALSE) RETURNS BIGINT
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  account UUID := context._acting_enabled_user_id();
  limits RECORD;
  available BIGINT;
  metric TEXT;
  metrics TEXT[] := ARRAY['file_bytes'];
BEGIN
  IF account IS NULL OR NOT context.has_scope('vault:write') THEN
    RAISE insufficient_privilege;
  END IF;
  IF new_document THEN
    metrics := ARRAY['documents','content_bytes','file_bytes'];
  END IF;
  FOREACH metric IN ARRAY metrics LOOP
    SELECT * INTO limits FROM context._quota_limits(account, metric);
    available := limits.user_cap - coalesce((SELECT used FROM context.quota_usage
      WHERE user_id = account AND resource = metric), 0);
    IF limits.server_cap IS NOT NULL THEN
      available := least(available, limits.server_cap - (SELECT coalesce(sum(used),0)
        FROM context.quota_usage WHERE resource = metric));
    END IF;
    IF available <= 0 AND metric <> 'file_bytes' THEN
      RAISE EXCEPTION 'Quota exceeded' USING ERRCODE = 'LC429', DETAIL = metric;
    END IF;
  END LOOP;
  RETURN greatest(0, coalesce(available, 9223372036854775807));
END;
$$;

REVOKE ALL ON FUNCTION context._quota_limits(UUID,TEXT), context._quota_charge(UUID,TEXT,BIGINT),
  context.track_storage_quota(), context.reserve_embedding_bytes(BIGINT,UUID),
  context.remaining_file_bytes(BOOLEAN) FROM PUBLIC;
DO $$
BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'lifecontext_user') THEN
    GRANT EXECUTE ON FUNCTION context.reserve_embedding_bytes(BIGINT,UUID) TO lifecontext_user;
  END IF;
  IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'lifecontext_vault') THEN
    GRANT EXECUTE ON FUNCTION context.remaining_file_bytes(BOOLEAN) TO lifecontext_vault;
  END IF;
END $$;
