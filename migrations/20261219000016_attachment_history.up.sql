-- A key is identified by the secret snapshot where its current value began.
-- NULL on a pre-upgrade row means every key starts at the current snapshot.
-- No secret rewrite or invalidation of existing approvals during upgrade.
ALTER TABLE vault.secrets ADD COLUMN key_versions jsonb;
CREATE FUNCTION vault.track_key_versions() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'INSERT' OR NEW.version <> OLD.version THEN NEW.updated_at := clock_timestamp(); END IF;
  IF TG_OP = 'INSERT' THEN
    NEW.key_versions := NULL;
  ELSIF NEW.version = OLD.version THEN
    NEW.key_versions := OLD.key_versions;
  ELSE
    SELECT jsonb_object_agg(k, CASE
      WHEN (OLD.data -> k) IS NOT DISTINCT FROM (NEW.data -> k)
        THEN coalesce((OLD.key_versions ->> k)::integer, OLD.version)
      ELSE NEW.version END)
    INTO NEW.key_versions FROM jsonb_object_keys(NEW.data) AS k;
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION vault.track_key_versions() FROM PUBLIC;
-- Runs after trg_vault_secrets_before_write assigns the snapshot version.
CREATE TRIGGER version_secret_keys BEFORE INSERT OR UPDATE ON vault.secrets
  FOR EACH ROW EXECUTE FUNCTION vault.track_key_versions();

-- Whole-object deletion and ACL changes still retire access as before.
-- An edit only retires the keys that changed, including pending requests.
CREATE FUNCTION vault.retire_changed_keys() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE a vault.secret_approvals;
BEGIN
  FOR a IN DELETE FROM vault.secret_approvals r
    WHERE r.item_id = OLD.item_id AND r.file_id IS NULL
      AND (OLD.data -> r.key_name) IS DISTINCT FROM (NEW.data -> r.key_name)
    RETURNING *
  LOOP
    PERFORM vault.audit_secret_access(a,'invalidate');
  END LOOP;
  RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION vault.retire_changed_keys() FROM PUBLIC;
DROP TRIGGER retire_secret_access ON vault.secrets;
CREATE TRIGGER retire_secret_access AFTER UPDATE ON vault.secrets
  FOR EACH ROW WHEN (OLD.version IS DISTINCT FROM NEW.version)
  EXECUTE FUNCTION vault.retire_changed_keys();

-- Keep the existing token, rate, retry and lock checks. Match approvals
-- against the key revision but log the snapshot actually read.
DO $$
DECLARE
  req text := pg_get_functiondef('vault.request_secret_target'::regproc);
  decide text := pg_get_functiondef('vault.decide_secret_request'::regproc);
BEGIN
  IF strpos(req,'SELECT version INTO v FROM vault.secrets') = 0 OR
     strpos(req,'AND version = v;') = 0 OR strpos(req,'p_item,v,space_name') = 0 OR
     strpos(decide,'s.version = r.secret_version') = 0 OR
     strpos(req,'v integer;') = 0 THEN
    RAISE EXCEPTION 'Unknown secret approval schema';
  END IF;
  req := replace(req,'v integer;', 'v integer; snapshot integer;');
  req := replace(req,'SELECT version INTO v FROM vault.secrets',
    'SELECT coalesce((key_versions ->> p_key)::integer,version),version INTO v,snapshot FROM vault.secrets');
  req := replace(req,'AND version = v;', 'AND version = snapshot;');
  EXECUTE replace(req,'p_item,v,space_name','p_item,snapshot,space_name');
  EXECUTE replace(decide,'s.version = r.secret_version',
    'coalesce((s.key_versions ->> r.key_name)::integer,s.version) = r.secret_version');
END;
$$;

-- A row remains the exact file a link or approval addressed. The first
-- row's id identifies the attachment. Never infer prior replacements by name.
ALTER TABLE vault.files
  ADD COLUMN attachment_id uuid,
  ADD COLUMN revision integer NOT NULL DEFAULT 1,
  ADD COLUMN superseded boolean NOT NULL DEFAULT false,
  ADD CONSTRAINT attachment_revision CHECK (
    ((attachment_id IS NULL AND revision = 1) OR
     (attachment_id IS NOT NULL AND revision > 1 AND attachment_id <> id))
    AND (NOT superseded OR archived_at IS NOT NULL));
CREATE UNIQUE INDEX attachment_revisions ON vault.files(coalesce(attachment_id,id),revision);
CREATE UNIQUE INDEX attachment_head ON vault.files(coalesce(attachment_id,id)) WHERE NOT superseded;

-- The previous head is retired in the same transaction as publication.
-- Use the caller's RLS visibility and row lock to inherit classification.
CREATE FUNCTION vault.check_attachment_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  prev record;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    -- Only the owner toggle on the head can change historical protection.
    -- Storage maintenance can still move the bytes to another store.
    IF OLD.superseded AND pg_trigger_depth() = 1 AND
       (NEW.is_secret IS DISTINCT FROM OLD.is_secret OR
        current_user IN ('myctx_vault','myctx_user')) THEN
      RAISE EXCEPTION 'Edit the current attachment instead' USING ERRCODE='42501';
    END IF;
    IF NEW.attachment_id IS DISTINCT FROM OLD.attachment_id OR NEW.revision <> OLD.revision
       OR (OLD.superseded AND (NOT NEW.superseded OR NEW.archived_at IS DISTINCT FROM OLD.archived_at))
       OR (NOT OLD.superseded AND NEW.superseded AND OLD.archived_at IS NOT NULL) THEN
      RAISE EXCEPTION 'Cannot rewrite attachment history' USING ERRCODE='23514';
    END IF;
    IF NEW.archived_at IS NOT NULL AND OLD.archived_at IS NULL THEN
      NEW.archived_at := clock_timestamp();
    END IF;
  ELSIF NEW.attachment_id IS NOT NULL THEN
    SELECT revision,is_secret,superseded INTO prev FROM vault.files
      WHERE coalesce(attachment_id,id)=NEW.attachment_id AND item_id=NEW.item_id
      ORDER BY revision DESC LIMIT 1 FOR UPDATE;
    IF NOT FOUND OR NOT prev.superseded OR NEW.superseded OR NEW.archived_at IS NOT NULL THEN
      RAISE EXCEPTION 'Missing previous attachment revision' USING ERRCODE='23514';
    END IF;
    IF NEW.is_secret AND NOT prev.is_secret THEN
      RAISE EXCEPTION 'Protect the attachment before replacing it' USING ERRCODE='42501';
    END IF;
    NEW.revision := prev.revision + 1;
    NEW.is_secret := prev.is_secret;
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION vault.check_attachment_revision() FROM PUBLIC;
CREATE TRIGGER validate_attachment_revision BEFORE INSERT OR UPDATE ON vault.files
  FOR EACH ROW EXECUTE FUNCTION vault.check_attachment_revision();

-- The owner check on the head runs first. Synchronize even older versions
-- hidden from that owner by a later share, without returning their data.
CREATE FUNCTION vault.sync_attachment_protection() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  UPDATE vault.files SET is_secret = NEW.is_secret
   WHERE item_id=NEW.item_id AND coalesce(attachment_id,id)=coalesce(NEW.attachment_id,NEW.id)
     AND superseded AND is_secret <> NEW.is_secret;
  RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION vault.sync_attachment_protection() FROM PUBLIC;
CREATE TRIGGER sync_attachment_protection AFTER UPDATE OF is_secret ON vault.files
  FOR EACH ROW WHEN (NOT NEW.superseded AND NEW.is_secret IS DISTINCT FROM OLD.is_secret)
  EXECUTE FUNCTION vault.sync_attachment_protection();

-- Includes ordinary archived attachments so restore cannot expose a pre-share file.
CREATE POLICY attachment_history_read ON vault.files AS RESTRICTIVE FOR SELECT
  USING (archived_at IS NULL OR archived_at >= context.my_item_added_at(item_id));
CREATE POLICY attachment_history_write ON vault.files AS RESTRICTIVE FOR UPDATE
  USING (archived_at IS NULL OR archived_at >= context.my_item_added_at(item_id))
  WITH CHECK (true);

-- Membership, sharing and edits can happen in the same transaction. now()
-- is identical across those events. Use their actual order for new records.
CREATE FUNCTION context.stamp_history_start() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_TABLE_NAME='circle_members' THEN
    NEW.joined_at := clock_timestamp();
  ELSIF pg_trigger_depth() = 2 AND
      (TG_TABLE_NAME = 'item_circles' OR NEW.from_version=1) THEN
    -- Initial ACLs and space moves are issued after logging their own
    -- snapshot. Include that event without including earlier edits.
    SELECT max(changed_at) INTO NEW.added_at FROM context.audit_log
      WHERE item_id=NEW.item_id AND table_name='context.items'
        AND item_version=NEW.from_version
        AND (action='INSERT' OR (old_data->>'redacted')='true')
        AND xmin = pg_current_xact_id()::xid;
    NEW.added_at := coalesce(NEW.added_at,clock_timestamp());
  ELSE
    NEW.added_at := clock_timestamp();
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION context.stamp_history_start() FROM PUBLIC;
CREATE TRIGGER version_history_start BEFORE INSERT ON context.circle_members
  FOR EACH ROW EXECUTE FUNCTION context.stamp_history_start();
CREATE TRIGGER version_history_start BEFORE INSERT ON context.item_circles
  FOR EACH ROW EXECUTE FUNCTION context.stamp_history_start();
CREATE TRIGGER version_history_start BEFORE INSERT ON context.item_members
  FOR EACH ROW EXECUTE FUNCTION context.stamp_history_start();
ALTER TABLE context.audit_log ALTER COLUMN changed_at SET DEFAULT clock_timestamp();

-- my_item_added_at takes the earliest surviving grant, using the later
-- of membership and link time for each circle. Keep the version floors too.
CREATE POLICY history_start ON vault.secret_versions AS RESTRICTIVE FOR SELECT
  USING (changed_at >= context.my_item_added_at(item_id));
CREATE POLICY history_start ON context.audit_log AS RESTRICTIVE FOR SELECT
  USING (table_name NOT IN ('vault.files','vault.secrets','context.items') OR
    changed_at >= context.my_item_added_at(item_id));
