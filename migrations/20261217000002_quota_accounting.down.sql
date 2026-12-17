LOCK TABLE context.items, vault.files IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE context.quota_usage IN ACCESS EXCLUSIVE MODE;
ALTER TABLE context.quota_objects ADD COLUMN bytes BIGINT CHECK (bytes >= 0);
UPDATE context.quota_objects o SET bytes = octet_length(i.title)::bigint + octet_length(i.body)
FROM context.items i WHERE o.kind = 'content_bytes' AND o.object_id = i.id;
UPDATE context.quota_objects o SET bytes = coalesce(f.size_bytes, f.external_size_bytes, 0)
FROM vault.files f WHERE o.kind = 'file_bytes' AND o.object_id = f.id;
ALTER TABLE context.quota_objects ALTER COLUMN bytes SET NOT NULL;
-- Restore the old NULL bucket as unattributed usage, preserving reservations.
UPDATE context.quota_usage s SET used = s.used - coalesce((
  SELECT sum(u.used) FROM context.quota_usage u WHERE u.user_id IS NOT NULL
    AND u.resource = s.resource AND u.period_start IS NOT DISTINCT FROM s.period_start), 0)
WHERE s.user_id IS NULL;
DELETE FROM context.quota_usage WHERE user_id IS NULL AND used = 0;
DROP FUNCTION context.upload_budget(BOOLEAN, UUID);
CREATE OR REPLACE FUNCTION context._quota_charge(p_user UUID, p_resource TEXT, delta BIGINT)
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

CREATE OR REPLACE FUNCTION context.track_storage_quota() RETURNS trigger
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
-- Do not let the worker's traversal order determine the bill for a shared
-- document. Only accept an item that this user can currently index.
CREATE OR REPLACE FUNCTION context.reserve_embedding_bytes(p_bytes BIGINT, p_item UUID) RETURNS void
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
CREATE OR REPLACE FUNCTION context.remaining_file_bytes(new_document BOOLEAN DEFAULT FALSE) RETURNS BIGINT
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
REVOKE ALL ON FUNCTION context.remaining_file_bytes(BOOLEAN) FROM PUBLIC;
DO $$
BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'lifecontext_vault') THEN
    GRANT EXECUTE ON FUNCTION context.remaining_file_bytes(BOOLEAN) TO lifecontext_vault;
  END IF;
END $$;
