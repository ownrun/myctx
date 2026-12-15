-- SQL-Managed Circles & Direct Document Ownership (RFC 0002, PostgreSQL 18).
--
-- Replaces PostgreSQL `space_<name>` group-role RLS with 4 SQL-managed ACL tables
-- requiring zero superuser DDL for new circles, direct shares, or joint ownership:
--   - context.circles        (soft-archived only; blocks names matching existing pg_roles)
--   - context.circle_members (owner | write | read; self-deassign-only for owner; last-owner protected)
--   - context.item_members   (personal, joint multi-owner, direct read/write shares; from_version/from_secret_version)
--   - context.item_circles   (0..N circle links per doc; optional 'read' cap; from_version/from_secret_version)
--
-- Ordering inside this single migration transaction:
--   1. Create 4 ACL tables & indexes (WITHOUT BEFORE INSERT stamping triggers yet -> zero GUC bypass!)
--   2. Update context.audit_log constraints & context.recent_changes view
--   3. Create internal & caller-scoped SECURITY DEFINER helpers (oracle-free, recursion-free)
--   4. Run deterministic 3-pass backfill from existing space_* roles (Pass 1 auto_co_own BEFORE Pass 2)
--      + assert zero orphaned items
--   5. Attach all BEFORE/AFTER ACL, ownership, space-sync & audit triggers
--   6. Replace RLS policies on context.*, vault.*, and ACL tables + update vault.log_secret_read,
--      context.whoami(), context.my_circles(), and context.search()
--   7. Grant privileges on new tables/functions to existing app roles with USAGE on schema context
--      (never to lifecontext_mcp or PUBLIC)

-- ============================================================================
-- 1. Four ACL Tables (No Triggers Attached Yet During Backfill)
-- ============================================================================

CREATE TABLE context.circles (
  name        TEXT PRIMARY KEY CHECK (
                name ~ '^[a-z][a-z0-9_-]*$'
                AND char_length(name) <= 63
                AND name NOT LIKE 'space_%'
                AND name NOT IN ('postgres', 'context', 'lifecontext_mcp', 'public')
              ),
  description TEXT NOT NULL DEFAULT '' CHECK (char_length(description) <= 500),
  auto_co_own BOOLEAN NOT NULL DEFAULT FALSE,
  created_by  TEXT NOT NULL DEFAULT current_user,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  archived_at TIMESTAMPTZ,
  acl_ready   BOOLEAN NOT NULL DEFAULT FALSE
);

-- Internal bootstrap flag on context.items (TRUE for all committed rows; FALSE only during INSERT ... RETURNING
-- before AFTER INSERT stamps item_members). Eliminates any callable bootstrap helper or existence oracle.
ALTER TABLE context.items
  ADD COLUMN IF NOT EXISTS acl_ready BOOLEAN NOT NULL DEFAULT TRUE;

CREATE TABLE context.circle_members (
  circle     TEXT NOT NULL REFERENCES context.circles(name),
  member     TEXT NOT NULL CHECK (
               member ~ '^[a-z][a-z0-9_]*$'
               AND char_length(member) <= 63
               AND member NOT LIKE 'space_%'
               AND member NOT IN ('postgres', 'context', 'lifecontext_mcp', 'public')
             ),
  role       TEXT NOT NULL CHECK (role IN ('owner', 'write', 'read')),
  invited_by TEXT NOT NULL DEFAULT current_user,
  joined_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (circle, member)
);

CREATE INDEX idx_circle_members_member ON context.circle_members (member, circle);

CREATE TABLE context.item_members (
  item_id             UUID NOT NULL REFERENCES context.items(id),
  member              TEXT NOT NULL CHECK (
                        member ~ '^[a-z][a-z0-9_]*$'
                        AND char_length(member) <= 63
                        AND member NOT LIKE 'space_%'
                        AND member NOT IN ('postgres', 'context', 'lifecontext_mcp', 'public')
                      ),
  role                TEXT NOT NULL CHECK (role IN ('owner', 'write', 'read')),
  from_version        INTEGER NOT NULL DEFAULT 1 CHECK (from_version >= 1),
  from_secret_version INTEGER NOT NULL DEFAULT 1 CHECK (from_secret_version >= 1),
  added_by            TEXT NOT NULL DEFAULT current_user,
  added_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (item_id, member)
);

CREATE INDEX idx_item_members_member ON context.item_members (member, item_id);

CREATE TABLE context.item_circles (
  item_id             UUID NOT NULL REFERENCES context.items(id),
  circle              TEXT NOT NULL REFERENCES context.circles(name),
  access              TEXT NOT NULL DEFAULT 'write' CHECK (access IN ('write', 'read')),
  from_version        INTEGER NOT NULL DEFAULT 1 CHECK (from_version >= 1),
  from_secret_version INTEGER NOT NULL DEFAULT 1 CHECK (from_secret_version >= 1),
  added_by            TEXT NOT NULL DEFAULT current_user,
  added_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (item_id, circle)
);

CREATE INDEX idx_item_circles_circle ON context.item_circles (circle, item_id);

REVOKE ALL ON TABLE
  context.circles,
  context.circle_members,
  context.item_members,
  context.item_circles
FROM PUBLIC;

-- ============================================================================
-- 2. Extend context.audit_log for Circle & ACL Auditing
-- ============================================================================

ALTER TABLE context.audit_log ALTER COLUMN item_id DROP NOT NULL;

ALTER TABLE context.audit_log DROP CONSTRAINT IF EXISTS audit_log_table_name_check;
ALTER TABLE context.audit_log ADD CONSTRAINT audit_log_table_name_check
  CHECK (table_name IN (
    'context.items',
    'vault.secrets',
    'vault.files',
    'context.circles',
    'context.circle_members',
    'context.item_members',
    'context.item_circles'
  ));

ALTER TABLE context.audit_log DROP CONSTRAINT IF EXISTS audit_log_item_id_table_check;
ALTER TABLE context.audit_log ADD CONSTRAINT audit_log_item_id_table_check
  CHECK (
    (table_name IN ('context.circles', 'context.circle_members') AND item_id IS NULL)
    OR (table_name NOT IN ('context.circles', 'context.circle_members') AND item_id IS NOT NULL)
  );

CREATE OR REPLACE VIEW context.recent_changes
WITH (security_invoker = true) AS
SELECT
  a.id AS audit_id, a.changed_at, a.table_name, a.action, a.item_id, a.item_version,
  a.space,
  COALESCE(i.title, a.new_data->>'title', a.old_data->>'title', 'circle:' || a.space) AS item_title,
  a.changed_by, a.actor_app, a.change_reason, a.changed_fields, a.old_data, a.new_data
FROM context.audit_log a
LEFT JOIN context.items i ON i.id = a.item_id
ORDER BY a.changed_at DESC, a.id DESC;

-- ============================================================================
-- 3. Recursion-Free & Oracle-Free Access Helper Functions
-- ============================================================================

CREATE OR REPLACE FUNCTION context.role_rank(p_role TEXT)
RETURNS SMALLINT
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE p_role
    WHEN 'owner' THEN 3::SMALLINT
    WHEN 'write' THEN 2::SMALLINT
    WHEN 'read'  THEN 1::SMALLINT
    ELSE 0::SMALLINT
  END;
$$;

-- Internal role-parameterized helpers: STRICTLY non-callable by app roles (zero cross-user oracle!)
CREATE OR REPLACE FUNCTION context._circle_access_for_role(p_circle TEXT, p_role TEXT)
RETURNS SMALLINT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT COALESCE((
    SELECT context.role_rank(cm.role)
    FROM context.circle_members cm
    JOIN context.circles c ON c.name = cm.circle AND c.archived_at IS NULL
    WHERE cm.circle = p_circle AND cm.member = p_role
  ), 0::SMALLINT);
$$;

CREATE OR REPLACE FUNCTION context._circle_access_any_for_role(p_circle TEXT, p_role TEXT)
RETURNS SMALLINT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT COALESCE((
    SELECT context.role_rank(cm.role)
    FROM context.circle_members cm
    WHERE cm.circle = p_circle AND cm.member = p_role
  ), 0::SMALLINT);
$$;

CREATE OR REPLACE FUNCTION context._item_access_for_role(p_item_id UUID, p_role TEXT)
RETURNS SMALLINT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT GREATEST(
    COALESCE((
      SELECT context.role_rank(im.role)
      FROM context.item_members im
      WHERE im.item_id = p_item_id AND im.member = p_role
    ), 0::SMALLINT),
    COALESCE((
      SELECT MAX(LEAST(context.role_rank(cm.role), context.role_rank(ic.access)))
      FROM context.item_circles ic
      JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
      JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.member = p_role
      WHERE ic.item_id = p_item_id
    ), 0::SMALLINT)
  )::SMALLINT;
$$;

CREATE OR REPLACE FUNCTION context._item_from_version_for_role(p_item_id UUID, p_role TEXT)
RETURNS INTEGER
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT MIN(v) FROM (
    SELECT im.from_version AS v
    FROM context.item_members im
    WHERE im.item_id = p_item_id AND im.member = p_role
    UNION ALL
    SELECT ic.from_version AS v
    FROM context.item_circles ic
    JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
    JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.member = p_role
    WHERE ic.item_id = p_item_id
  ) grants;
$$;

CREATE OR REPLACE FUNCTION context._secret_from_version_for_role(p_item_id UUID, p_role TEXT)
RETURNS INTEGER
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT MIN(v) FROM (
    SELECT im.from_secret_version AS v
    FROM context.item_members im
    WHERE im.item_id = p_item_id AND im.member = p_role
    UNION ALL
    SELECT ic.from_secret_version AS v
    FROM context.item_circles ic
    JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
    JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.member = p_role
    WHERE ic.item_id = p_item_id
  ) grants;
$$;

CREATE OR REPLACE FUNCTION context._item_added_at_for_role(p_item_id UUID, p_role TEXT)
RETURNS TIMESTAMPTZ
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT MIN(ts) FROM (
    SELECT im.added_at AS ts
    FROM context.item_members im
    WHERE im.item_id = p_item_id AND im.member = p_role
    UNION ALL
    SELECT GREATEST(ic.added_at, cm.joined_at) AS ts
    FROM context.item_circles ic
    JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
    JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.member = p_role
    WHERE ic.item_id = p_item_id
  ) grants;
$$;

REVOKE ALL ON FUNCTION
  context._circle_access_for_role(TEXT, TEXT),
  context._circle_access_any_for_role(TEXT, TEXT),
  context._item_access_for_role(UUID, TEXT),
  context._item_from_version_for_role(UUID, TEXT),
  context._secret_from_version_for_role(UUID, TEXT),
  context._item_added_at_for_role(UUID, TEXT)
FROM PUBLIC;

-- Caller-scoped helpers (always evaluate strictly for context.acting_role(); zero cross-user oracle)
CREATE OR REPLACE FUNCTION context.my_circle_access(p_circle TEXT)
RETURNS SMALLINT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT context._circle_access_for_role(p_circle, context.acting_role());
$$;

CREATE OR REPLACE FUNCTION context.my_circle_access_any(p_circle TEXT)
RETURNS SMALLINT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT context._circle_access_any_for_role(p_circle, context.acting_role());
$$;

CREATE OR REPLACE FUNCTION context.my_circle_role(p_circle TEXT)
RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT cm.role
  FROM context.circle_members cm
  JOIN context.circles c ON c.name = cm.circle AND c.archived_at IS NULL
  WHERE cm.circle = p_circle AND cm.member = context.acting_role();
$$;

CREATE OR REPLACE FUNCTION context.my_circle_member_exists(p_circle TEXT)
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT EXISTS (
    SELECT 1
    FROM context.circle_members cm
    WHERE cm.circle = p_circle AND cm.member = context.acting_role()
  );
$$;

CREATE OR REPLACE FUNCTION context.my_item_access(p_item_id UUID)
RETURNS SMALLINT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT context._item_access_for_role(p_item_id, context.acting_role());
$$;

CREATE OR REPLACE FUNCTION context.my_item_access_name(p_item_id UUID)
RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT CASE context._item_access_for_role(p_item_id, context.acting_role())
    WHEN 3 THEN 'owner'
    WHEN 2 THEN 'write'
    WHEN 1 THEN 'read'
    ELSE NULL
  END;
$$;

CREATE OR REPLACE FUNCTION context.my_item_from_version(p_item_id UUID)
RETURNS INTEGER
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT context._item_from_version_for_role(p_item_id, context.acting_role());
$$;

CREATE OR REPLACE FUNCTION context.my_secret_from_version(p_item_id UUID)
RETURNS INTEGER
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT context._secret_from_version_for_role(p_item_id, context.acting_role());
$$;

CREATE OR REPLACE FUNCTION context.my_item_added_at(p_item_id UUID)
RETURNS TIMESTAMPTZ
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT context._item_added_at_for_role(p_item_id, context.acting_role());
$$;

-- Oracle-free helper for UPDATE WITH CHECK: returns NULL unless caller already has access >= 1
CREATE OR REPLACE FUNCTION context.item_current_space(p_item_id UUID)
RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT CASE
    WHEN context._item_access_for_role(p_item_id, context.acting_role()) >= 1
      THEN (SELECT i.space FROM context.items i WHERE i.id = p_item_id)
    ELSE NULL
  END;
$$;

REVOKE ALL ON FUNCTION
  context.role_rank(TEXT),
  context.my_circle_access(TEXT),
  context.my_circle_access_any(TEXT),
  context.my_circle_role(TEXT),
  context.my_circle_member_exists(TEXT),
  context.my_item_access(UUID),
  context.my_item_access_name(UUID),
  context.my_item_from_version(UUID),
  context.my_secret_from_version(UUID),
  context.my_item_added_at(UUID),
  context.item_current_space(UUID)
FROM PUBLIC;

-- ============================================================================
-- 4. Generic, Deterministic 3-Pass Backfill from Existing space_* Roles
--    (Runs BEFORE attaching BEFORE INSERT stamping triggers -> zero GUC bypass!)
-- ============================================================================

DO $$
DECLARE
  rec            RECORD;
  item_rec       RECORD;
  v_member       TEXT;
  v_creator      TEXT;
  v_has_subset   BOOLEAN;
  v_subset_owner TEXT[];
  v_vault_cnt    INTEGER;
  v_total_cnt    INTEGER;
  v_from_ver     INTEGER;
  v_from_sec_ver INTEGER;
  v_orphans      BIGINT;
BEGIN
  -- Pass 1: Personal namespaces AND auto_co_own = TRUE shared circles ('home', 'parents') FIRST!
  FOR rec IN
    SELECT
      substring(sp.rolname FROM 7) AS space_name,
      COALESCE(ARRAY_AGG(m.rolname::TEXT ORDER BY m.rolname) FILTER (WHERE m.rolname IS NOT NULL), '{}'::TEXT[]) AS members,
      EXISTS (SELECT 1 FROM pg_catalog.pg_roles u WHERE u.rolname = substring(sp.rolname FROM 7)) AS is_personal
    FROM pg_catalog.pg_roles sp
    LEFT JOIN pg_catalog.pg_auth_members am ON am.roleid = sp.oid
    LEFT JOIN pg_catalog.pg_roles m
      ON m.oid = am.member
      AND m.rolname NOT IN ('postgres', 'context', 'lifecontext_mcp', 'public')
      AND m.rolname NOT LIKE 'space_%'
      AND NOT m.rolsuper
    WHERE sp.rolname LIKE 'space_%'
      AND substring(sp.rolname FROM 7) ~ '^[a-z][a-z0-9_-]*$'
      AND char_length(substring(sp.rolname FROM 7)) <= 63
      AND substring(sp.rolname FROM 7) NOT IN ('postgres', 'context', 'lifecontext_mcp', 'public')
    GROUP BY sp.rolname
    ORDER BY
      (EXISTS (SELECT 1 FROM pg_catalog.pg_roles u WHERE u.rolname = substring(sp.rolname FROM 7))) DESC,
      (substring(sp.rolname FROM 7) IN ('home', 'parents')) DESC,
      substring(sp.rolname FROM 7) ASC
  LOOP
    IF rec.is_personal THEN
      -- Personal namespace: no fake circle; backfill personal items directly as owner
      FOR item_rec IN
        SELECT id, created_by, created_at FROM context.items WHERE space = rec.space_name
      LOOP
        INSERT INTO context.item_members (
          item_id, member, role, from_version, from_secret_version, added_by, added_at
        )
        VALUES (
          item_rec.id, rec.space_name, 'owner', 1, 1,
          COALESCE(NULLIF(item_rec.created_by, ''), rec.space_name),
          item_rec.created_at
        )
        ON CONFLICT (item_id, member) DO NOTHING;
      END LOOP;
    ELSIF rec.space_name IN ('home', 'parents') THEN
      -- Pass 1 shared circle: auto_co_own = TRUE, all members are owners
      v_creator := COALESCE(rec.members[1], 'context');
      INSERT INTO context.circles (name, description, auto_co_own, created_by, acl_ready)
      VALUES (rec.space_name, 'Migrated from space_' || rec.space_name, TRUE, v_creator, TRUE)
      ON CONFLICT (name) DO NOTHING;

      FOREACH v_member IN ARRAY rec.members LOOP
        INSERT INTO context.circle_members (circle, member, role, invited_by)
        VALUES (rec.space_name, v_member, 'owner', v_creator)
        ON CONFLICT (circle, member) DO NOTHING;
      END LOOP;
    END IF;
  END LOOP;

  -- Pass 2: Remaining shared circles (auto_co_own = FALSE, e.g. 'family') AFTER Pass 1 populated auto_co_own circles!
  FOR rec IN
    SELECT
      substring(sp.rolname FROM 7) AS space_name,
      COALESCE(ARRAY_AGG(m.rolname::TEXT ORDER BY m.rolname) FILTER (WHERE m.rolname IS NOT NULL), '{}'::TEXT[]) AS members
    FROM pg_catalog.pg_roles sp
    LEFT JOIN pg_catalog.pg_auth_members am ON am.roleid = sp.oid
    LEFT JOIN pg_catalog.pg_roles m
      ON m.oid = am.member
      AND m.rolname NOT IN ('postgres', 'context', 'lifecontext_mcp', 'public')
      AND m.rolname NOT LIKE 'space_%'
      AND NOT m.rolsuper
    WHERE sp.rolname LIKE 'space_%'
      AND substring(sp.rolname FROM 7) ~ '^[a-z][a-z0-9_-]*$'
      AND char_length(substring(sp.rolname FROM 7)) <= 63
      AND substring(sp.rolname FROM 7) NOT IN ('postgres', 'context', 'lifecontext_mcp', 'public')
      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles u WHERE u.rolname = substring(sp.rolname FROM 7))
      AND substring(sp.rolname FROM 7) NOT IN ('home', 'parents')
    GROUP BY sp.rolname
    ORDER BY substring(sp.rolname FROM 7) ASC
  LOOP
    v_creator := COALESCE(rec.members[1], 'context');
    INSERT INTO context.circles (name, description, auto_co_own, created_by, acl_ready)
    VALUES (rec.space_name, 'Migrated from space_' || rec.space_name, FALSE, v_creator, TRUE)
    ON CONFLICT (name) DO NOTHING;

    -- Determine owners for auto_co_own = FALSE circle:
    --   1. If an auto_co_own circle exists whose members are a non-empty strict subset of rec.members -> those are owners.
    --   2. Else if some (not all) members have vault schema USAGE -> vault-enabled members are owners.
    --   3. Else -> all members are owners.
    v_has_subset := FALSE;
    v_subset_owner := NULL;

    SELECT ARRAY_AGG(cm.member ORDER BY cm.member)
    INTO v_subset_owner
    FROM context.circles c
    JOIN context.circle_members cm ON cm.circle = c.name
    WHERE c.auto_co_own = TRUE
      AND EXISTS (SELECT 1 FROM context.circle_members cm2 WHERE cm2.circle = c.name)
      AND (SELECT ARRAY_AGG(cm3.member) FROM context.circle_members cm3 WHERE cm3.circle = c.name) <@ rec.members
      AND cardinality((SELECT ARRAY_AGG(cm3.member) FROM context.circle_members cm3 WHERE cm3.circle = c.name)) < cardinality(rec.members);

    IF v_subset_owner IS NOT NULL AND cardinality(v_subset_owner) > 0 THEN
      v_has_subset := TRUE;
    END IF;

    v_total_cnt := cardinality(rec.members);
    SELECT COUNT(*)::INTEGER INTO v_vault_cnt
    FROM unnest(rec.members) AS u(m)
    WHERE pg_catalog.has_schema_privilege(u.m, 'vault', 'USAGE');

    FOREACH v_member IN ARRAY rec.members LOOP
      INSERT INTO context.circle_members (circle, member, role, invited_by)
      VALUES (
        rec.space_name,
        v_member,
        CASE
          WHEN v_has_subset THEN
            CASE WHEN v_member = ANY(v_subset_owner) THEN 'owner' ELSE 'write' END
          WHEN v_vault_cnt > 0 AND v_vault_cnt < v_total_cnt THEN
            CASE WHEN pg_catalog.has_schema_privilege(v_member, 'vault', 'USAGE') THEN 'owner' ELSE 'write' END
          ELSE 'owner'
        END,
        v_creator
      )
      ON CONFLICT (circle, member) DO NOTHING;
    END LOOP;
  END LOOP;

  -- Pass 3: Backfill item_circles & item_members for every item homed in a shared circle (with history-safe cutoffs)
  FOR item_rec IN
    SELECT i.id, i.space, i.version, i.created_by, i.created_at, c.auto_co_own
    FROM context.items i
    JOIN context.circles c ON c.name = i.space
  LOOP
    SELECT COALESCE(MIN(a.item_version), item_rec.version)
    INTO v_from_ver
    FROM context.audit_log a
    WHERE a.item_id = item_rec.id
      AND a.table_name = 'context.items'
      AND a.space = item_rec.space
      AND a.item_version IS NOT NULL;

    SELECT COALESCE(
      (SELECT MIN(sv.version) FROM vault.secret_versions sv
       WHERE sv.item_id = item_rec.id AND sv.space = item_rec.space),
      COALESCE((SELECT s.version + 1 FROM vault.secrets s WHERE s.item_id = item_rec.id), 1)
    )
    INTO v_from_sec_ver;

    INSERT INTO context.item_circles (
      item_id, circle, access, from_version, from_secret_version, added_by, added_at
    )
    VALUES (
      item_rec.id, item_rec.space, 'write', v_from_ver, v_from_sec_ver,
      item_rec.created_by, item_rec.created_at
    )
    ON CONFLICT (item_id, circle) DO NOTHING;

    IF item_rec.auto_co_own THEN
      -- Joint ownership: every owner of the auto_co_own circle becomes a direct document owner
      INSERT INTO context.item_members (
        item_id, member, role, from_version, from_secret_version, added_by, added_at
      )
      SELECT
        item_rec.id,
        cm.member,
        'owner',
        CASE WHEN cm.member = item_rec.created_by THEN 1 ELSE v_from_ver END,
        CASE WHEN cm.member = item_rec.created_by THEN 1 ELSE v_from_sec_ver END,
        item_rec.created_by,
        item_rec.created_at
      FROM context.circle_members cm
      WHERE cm.circle = item_rec.space AND cm.role = 'owner'
      ON CONFLICT (item_id, member) DO NOTHING;
    ELSE
      -- Non-auto_co_own circle: creator owns it (if valid app role), else fall back to circle owners
      IF item_rec.created_by NOT IN ('postgres', 'context', 'lifecontext_mcp', 'public')
         AND item_rec.created_by NOT LIKE 'space_%'
         AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = item_rec.created_by AND NOT r.rolsuper) THEN
        INSERT INTO context.item_members (
          item_id, member, role, from_version, from_secret_version, added_by, added_at
        )
        VALUES (
          item_rec.id, item_rec.created_by, 'owner', 1, 1, item_rec.created_by, item_rec.created_at
        )
        ON CONFLICT (item_id, member) DO NOTHING;
      ELSE
        INSERT INTO context.item_members (
          item_id, member, role, from_version, from_secret_version, added_by, added_at
        )
        SELECT
          item_rec.id, cm.member, 'owner', v_from_ver, v_from_sec_ver, item_rec.created_by, item_rec.created_at
        FROM context.circle_members cm
        WHERE cm.circle = item_rec.space AND cm.role = 'owner'
        ON CONFLICT (item_id, member) DO NOTHING;
      END IF;
    END IF;
  END LOOP;

  -- Fallback for any personal-space item whose space had no space_<user> role but matches an existing user role
  FOR item_rec IN
    SELECT i.id, i.space, i.created_by, i.created_at
    FROM context.items i
    WHERE NOT EXISTS (SELECT 1 FROM context.item_members im WHERE im.item_id = i.id AND im.role = 'owner')
      AND EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles r
        WHERE r.rolname = i.space
          AND r.rolname NOT IN ('postgres', 'context', 'lifecontext_mcp', 'public')
          AND r.rolname NOT LIKE 'space_%'
          AND NOT r.rolsuper
      )
  LOOP
    INSERT INTO context.item_members (
      item_id, member, role, from_version, from_secret_version, added_by, added_at
    )
    VALUES (item_rec.id, item_rec.space, 'owner', 1, 1, item_rec.created_by, item_rec.created_at)
    ON CONFLICT (item_id, member) DO NOTHING;
  END LOOP;

  -- Orphan guard assertion: every single item MUST have >= 1 owner in context.item_members
  SELECT COUNT(*) INTO v_orphans
  FROM context.items i
  WHERE NOT EXISTS (
    SELECT 1 FROM context.item_members im
    WHERE im.item_id = i.id AND im.role = 'owner'
  );
  IF v_orphans > 0 THEN
    RAISE EXCEPTION 'Migration 07 aborted: % item(s) have no owner in context.item_members', v_orphans;
  END IF;
END $$;

-- ============================================================================
-- 5. Triggers (Iron Ownership, Stamping, Auto-Co-Own, Space Sync & Audit)
-- ============================================================================

-- 5.1 context.circles BEFORE INSERT / UPDATE
CREATE OR REPLACE FUNCTION context.trg_circles_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, context AS $$
BEGIN
  NEW.name        := lower(btrim(NEW.name));
  NEW.description := btrim(COALESCE(NEW.description, ''));

  IF TG_OP = 'INSERT' THEN
    -- Prevent circle name from hijacking any existing PostgreSQL role's personal namespace
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = NEW.name) THEN
      RAISE EXCEPTION 'Circle name % conflicts with an existing database role', NEW.name
        USING ERRCODE = '23514', DETAIL = 'circle_name_reserved';
    END IF;
    -- Normal app roles cannot spoof created_by; superuser/owner bootstrap scripts may pass explicit created_by
    IF current_user NOT IN ('postgres', 'context') OR NULLIF(btrim(COALESCE(NEW.created_by, '')), '') IS NULL THEN
      NEW.created_by := context.acting_role();
    ELSE
      NEW.created_by := lower(btrim(NEW.created_by));
    END IF;
    NEW.created_at := now();
    NEW.acl_ready  := FALSE;
  ELSE
    NEW.name       := OLD.name;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
    IF pg_trigger_depth() = 1 THEN
      NEW.acl_ready := OLD.acl_ready;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_circles_before_write
  BEFORE INSERT OR UPDATE ON context.circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_circles_before_write();

-- 5.2 context.circles AFTER INSERT -> creator becomes owner & flip acl_ready = TRUE
CREATE OR REPLACE FUNCTION context.trg_circles_after_insert_owner()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
BEGIN
  IF NEW.created_by NOT IN ('postgres', 'context', 'lifecontext_mcp', 'public')
     AND NEW.created_by NOT LIKE 'space_%' THEN
    INSERT INTO context.circle_members (circle, member, role, invited_by, joined_at)
    VALUES (NEW.name, NEW.created_by, 'owner', NEW.created_by, NEW.created_at)
    ON CONFLICT (circle, member) DO NOTHING;
  END IF;

  UPDATE context.circles SET acl_ready = TRUE WHERE name = NEW.name AND NOT acl_ready;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_circles_after_insert_owner
  AFTER INSERT ON context.circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_circles_after_insert_owner();

-- 5.3 context.circle_members BEFORE INSERT / UPDATE / DELETE (Iron Ownership + Canonical Lock Order)
CREATE OR REPLACE FUNCTION context.trg_circle_members_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_caller       TEXT := context.acting_role();
  v_other_owners INTEGER;
  v_archived     TIMESTAMPTZ;
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.circle := lower(btrim(NEW.circle));
    NEW.member := lower(btrim(NEW.member));

    -- Canonical lock order: lock context.circles first
    SELECT c.archived_at INTO v_archived
    FROM context.circles c
    WHERE c.name = NEW.circle
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Circle % does not exist', NEW.circle
        USING ERRCODE = '23503';
    END IF;
    IF v_archived IS NOT NULL AND pg_trigger_depth() = 1 THEN
      RAISE EXCEPTION 'Cannot add members to archived circle %', NEW.circle
        USING ERRCODE = '23514', DETAIL = 'circle_archived';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = NEW.member) THEN
      RAISE EXCEPTION 'Role % does not exist', NEW.member
        USING ERRCODE = '23514', DETAIL = 'member_not_found';
    END IF;

    NEW.invited_by := v_caller;
    NEW.joined_at  := now();
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    NEW.circle     := OLD.circle;
    NEW.member     := OLD.member;
    NEW.joined_at  := OLD.joined_at;
    NEW.invited_by := OLD.invited_by;

    IF OLD.role = 'owner' AND NEW.role <> 'owner' THEN
      IF OLD.member <> v_caller AND pg_trigger_depth() = 1 THEN
        RAISE EXCEPTION 'Cannot demote another owner of circle %', OLD.circle
          USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
      END IF;

      -- Canonical lock order: lock parent circle row FOR UPDATE before counting remaining owners
      PERFORM 1 FROM context.circles WHERE name = OLD.circle FOR UPDATE;

      SELECT COUNT(*)::INTEGER INTO v_other_owners
      FROM context.circle_members
      WHERE circle = OLD.circle AND role = 'owner' AND member <> OLD.member;

      IF v_other_owners = 0 THEN
        RAISE EXCEPTION 'Cannot demote the last owner of circle %', OLD.circle
          USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  -- TG_OP = 'DELETE'
  -- Canonical lock order: ALWAYS lock parent circle FOR UPDATE first (serializes last-owner + auto-detach)
  PERFORM 1 FROM context.circles WHERE name = OLD.circle FOR UPDATE;

  IF OLD.role = 'owner' THEN
    IF OLD.member <> v_caller AND pg_trigger_depth() = 1 THEN
      RAISE EXCEPTION 'Cannot remove another owner from circle %', OLD.circle
        USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
    END IF;

    SELECT COUNT(*)::INTEGER INTO v_other_owners
    FROM context.circle_members
    WHERE circle = OLD.circle AND role = 'owner' AND member <> OLD.member;

    IF v_other_owners = 0 THEN
      RAISE EXCEPTION 'Cannot remove the last owner from circle %', OLD.circle
        USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
    END IF;
  END IF;

  RETURN OLD;
END;
$$;

CREATE TRIGGER trg_circle_members_before_write
  BEFORE INSERT OR UPDATE OR DELETE ON context.circle_members
  FOR EACH ROW EXECUTE FUNCTION context.trg_circle_members_before_write();

-- 5.4 context.circle_members AFTER DELETE -> auto-detach sole-owner links (canonical lock order: circles -> items ASC)
CREATE OR REPLACE FUNCTION context.trg_circle_members_after_delete_detach()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_item_ids UUID[];
BEGIN
  -- Parent circle row is already locked FOR UPDATE by trg_circle_members_before_write.
  -- Lock all candidate items in canonical ORDER BY id ASC before deleting item_circles links.
  SELECT COALESCE(ARRAY_AGG(locked.id ORDER BY locked.id), '{}'::UUID[])
  INTO v_item_ids
  FROM (
    SELECT i.id
    FROM context.items i
    JOIN context.item_circles ic ON ic.item_id = i.id AND ic.circle = OLD.circle
    WHERE NOT EXISTS (
      SELECT 1
      FROM context.item_members im
      JOIN context.circle_members cm ON cm.circle = OLD.circle AND cm.member = im.member
      WHERE im.item_id = i.id AND im.role = 'owner'
    )
    ORDER BY i.id ASC
    FOR UPDATE OF i
  ) locked;

  IF cardinality(v_item_ids) > 0 THEN
    DELETE FROM context.item_circles
    WHERE circle = OLD.circle AND item_id = ANY(v_item_ids);
  END IF;

  RETURN OLD;
END;
$$;

CREATE TRIGGER trg_circle_members_after_delete_detach
  AFTER DELETE ON context.circle_members
  FOR EACH ROW EXECUTE FUNCTION context.trg_circle_members_after_delete_detach();

-- 5.5 context.item_members BEFORE INSERT / UPDATE / DELETE (Iron Ownership + Share Cutoff Stamping)
CREATE OR REPLACE FUNCTION context.trg_item_members_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_caller       TEXT := context.acting_role();
  v_item_ver     INTEGER;
  v_sec_ver      INTEGER;
  v_other_owners INTEGER;
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.member := lower(btrim(NEW.member));

    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = NEW.member) THEN
      RAISE EXCEPTION 'Role % does not exist', NEW.member
        USING ERRCODE = '23514', DETAIL = 'member_not_found';
    END IF;

    SELECT i.version INTO v_item_ver
    FROM context.items i
    WHERE i.id = NEW.item_id
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Item % does not exist', NEW.item_id
        USING ERRCODE = '23503';
    END IF;

    SELECT s.version INTO v_sec_ver
    FROM vault.secrets s
    WHERE s.item_id = NEW.item_id;

    NEW.from_version        := v_item_ver;
    NEW.from_secret_version := CASE WHEN v_sec_ver IS NOT NULL THEN v_sec_ver + 1 ELSE 1 END;
    NEW.added_by            := v_caller;
    NEW.added_at            := now();
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    NEW.item_id             := OLD.item_id;
    NEW.member              := OLD.member;
    NEW.from_version        := OLD.from_version;
    NEW.from_secret_version := OLD.from_secret_version;
    NEW.added_by            := OLD.added_by;
    NEW.added_at            := OLD.added_at;

    IF OLD.role = 'owner' AND NEW.role <> 'owner' THEN
      IF OLD.member <> v_caller AND pg_trigger_depth() = 1 THEN
        RAISE EXCEPTION 'Cannot demote another owner of item %', OLD.item_id
          USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
      END IF;

      PERFORM 1 FROM context.items WHERE id = OLD.item_id FOR UPDATE;

      SELECT COUNT(*)::INTEGER INTO v_other_owners
      FROM context.item_members
      WHERE item_id = OLD.item_id AND role = 'owner' AND member <> OLD.member;

      IF v_other_owners = 0 THEN
        RAISE EXCEPTION 'Cannot demote the last owner of item %', OLD.item_id
          USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  -- TG_OP = 'DELETE'
  PERFORM 1 FROM context.items WHERE id = OLD.item_id FOR UPDATE;

  IF OLD.role = 'owner' THEN
    IF OLD.member <> v_caller AND pg_trigger_depth() = 1 THEN
      RAISE EXCEPTION 'Cannot remove another owner from item %', OLD.item_id
        USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
    END IF;

    SELECT COUNT(*)::INTEGER INTO v_other_owners
    FROM context.item_members
    WHERE item_id = OLD.item_id AND role = 'owner' AND member <> OLD.member;

    IF v_other_owners = 0 THEN
      RAISE EXCEPTION 'Cannot remove the last owner from item %', OLD.item_id
        USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
    END IF;
  END IF;

  RETURN OLD;
END;
$$;

CREATE TRIGGER trg_item_members_before_write
  BEFORE INSERT OR UPDATE OR DELETE ON context.item_members
  FOR EACH ROW EXECUTE FUNCTION context.trg_item_members_before_write();

-- 5.6 context.item_circles BEFORE INSERT / UPDATE (Canonical Lock Order: circles -> items + Cutoff Stamping)
CREATE OR REPLACE FUNCTION context.trg_item_circles_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_caller   TEXT := context.acting_role();
  v_archived TIMESTAMPTZ;
  v_item_ver INTEGER;
  v_sec_ver  INTEGER;
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.circle := lower(btrim(NEW.circle));

    -- Canonical lock order: lock context.circles BEFORE context.items
    SELECT c.archived_at INTO v_archived
    FROM context.circles c
    WHERE c.name = NEW.circle
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Circle % does not exist', NEW.circle
        USING ERRCODE = '23503';
    END IF;
    IF v_archived IS NOT NULL THEN
      RAISE EXCEPTION 'Cannot link item to archived circle %', NEW.circle
        USING ERRCODE = '23514', DETAIL = 'circle_archived';
    END IF;

    SELECT i.version INTO v_item_ver
    FROM context.items i
    WHERE i.id = NEW.item_id
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Item % does not exist', NEW.item_id
        USING ERRCODE = '23503';
    END IF;

    SELECT s.version INTO v_sec_ver
    FROM vault.secrets s
    WHERE s.item_id = NEW.item_id;

    NEW.from_version        := v_item_ver;
    NEW.from_secret_version := CASE WHEN v_sec_ver IS NOT NULL THEN v_sec_ver + 1 ELSE 1 END;
    NEW.added_by            := v_caller;
    NEW.added_at            := now();
    RETURN NEW;
  END IF;

  -- TG_OP = 'UPDATE': only `access` is mutable (blocks rewriting `circle` to bypass INSERT check)
  NEW.item_id             := OLD.item_id;
  NEW.circle              := OLD.circle;
  NEW.from_version        := OLD.from_version;
  NEW.from_secret_version := OLD.from_secret_version;
  NEW.added_by            := OLD.added_by;
  NEW.added_at            := OLD.added_at;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_item_circles_before_write
  BEFORE INSERT OR UPDATE ON context.item_circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_item_circles_before_write();

-- 5.7 context.item_circles AFTER INSERT -> auto_co_own stamping (write links on active auto_co_own circles)
CREATE OR REPLACE FUNCTION context.trg_item_circles_after_insert_co_own()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_auto_co_own BOOLEAN;
BEGIN
  IF NEW.access <> 'write' THEN
    RETURN NEW;
  END IF;

  SELECT c.auto_co_own INTO v_auto_co_own
  FROM context.circles c
  WHERE c.name = NEW.circle AND c.archived_at IS NULL;

  IF COALESCE(v_auto_co_own, FALSE) THEN
    INSERT INTO context.item_members (item_id, member, role)
    SELECT NEW.item_id, cm.member, 'owner'
    FROM context.circle_members cm
    WHERE cm.circle = NEW.circle AND cm.role = 'owner'
    ON CONFLICT (item_id, member) DO UPDATE
      SET role = 'owner'
      WHERE context.item_members.role <> 'owner';
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_item_circles_after_insert_co_own
  AFTER INSERT ON context.item_circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_item_circles_after_insert_co_own();

-- 5.8 context.item_circles AFTER DELETE -> reassign stale context.items.space + external_key collision guard
CREATE OR REPLACE FUNCTION context.trg_item_circles_after_delete_space_sync()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_cur_space TEXT;
  v_ext_key   TEXT;
  v_created   TEXT;
  v_archived  TIMESTAMPTZ;
  v_new_space TEXT;
  v_new_ext   TEXT;
BEGIN
  SELECT i.space, i.external_key, i.created_by, i.archived_at
  INTO v_cur_space, v_ext_key, v_created, v_archived
  FROM context.items i
  WHERE i.id = OLD.item_id
  FOR UPDATE;

  IF NOT FOUND OR v_cur_space <> OLD.circle THEN
    RETURN OLD;
  END IF;

  -- Prefer another remaining active linked circle; otherwise a remaining owner's personal namespace
  SELECT ic.circle INTO v_new_space
  FROM context.item_circles ic
  JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
  WHERE ic.item_id = OLD.item_id
  ORDER BY ic.circle ASC
  LIMIT 1;

  IF v_new_space IS NULL THEN
    SELECT im.member INTO v_new_space
    FROM context.item_members im
    WHERE im.item_id = OLD.item_id AND im.role = 'owner'
    ORDER BY (im.member = v_created) DESC, im.member ASC
    LIMIT 1;
  END IF;

  IF v_new_space IS NULL OR v_new_space = v_cur_space THEN
    RETURN OLD;
  END IF;

  v_new_ext := v_ext_key;
  IF v_ext_key IS NOT NULL AND v_archived IS NULL THEN
    IF EXISTS (
      SELECT 1 FROM context.items
      WHERE space = v_new_space
        AND external_key = v_ext_key
        AND archived_at IS NULL
        AND id <> OLD.item_id
    ) THEN
      v_new_ext := left(v_ext_key, 175) || ':detached:' || left(OLD.item_id::TEXT, 8);
    END IF;
  END IF;

  UPDATE context.items
  SET space = v_new_space, external_key = v_new_ext
  WHERE id = OLD.item_id;

  RETURN OLD;
END;
$$;

CREATE TRIGGER trg_item_circles_after_delete_space_sync
  AFTER DELETE ON context.item_circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_item_circles_after_delete_space_sync();

-- 5.9 Update context.items BEFORE INSERT/UPDATE (enforce owner-only space/archive changes + acting_role() attribution)
CREATE OR REPLACE FUNCTION context.trg_items_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, context, public AS $$
DECLARE
  v_internal CONSTANT TEXT[] := ARRAY['search_tsv', 'search_text', 'updated_at', 'updated_by', 'created_at', 'created_by', 'version', 'acl_ready'];
  v_actor              TEXT := context.acting_role();
  v_searchable_changed BOOLEAN;
  v_meaningful_changed BOOLEAN;
BEGIN
  NEW.space        := lower(btrim(NEW.space));
  NEW.title        := btrim(NEW.title);
  NEW.body         := COALESCE(NEW.body, '');
  NEW.external_key := NULLIF(btrim(COALESCE(NEW.external_key, '')), '');
  NEW.tags         := COALESCE(ARRAY(
    SELECT DISTINCT lower(btrim(t)) FROM unnest(COALESCE(NEW.tags, '{}'::TEXT[])) AS t
    WHERE btrim(t) <> '' ORDER BY 1
  ), '{}'::TEXT[]);

  IF TG_OP = 'INSERT' THEN
    NEW.version    := 1;
    NEW.created_by := v_actor;
    NEW.updated_by := v_actor;
    NEW.created_at := now();
    NEW.updated_at := now();
    NEW.acl_ready  := FALSE;
    v_searchable_changed := TRUE;
  ELSE
    NEW.id         := OLD.id;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
    IF pg_trigger_depth() = 1 THEN
      NEW.acl_ready := OLD.acl_ready;
    END IF;

    -- Direct user updates (pg_trigger_depth() = 1) require document owner for space or archive transitions
    IF pg_trigger_depth() = 1 AND current_user NOT IN ('postgres', 'context') THEN
      IF NEW.space IS DISTINCT FROM OLD.space AND context.my_item_access(OLD.id) < 3 THEN
        RAISE EXCEPTION 'Only a document owner can change item space'
          USING ERRCODE = '42501', DETAIL = 'owner_access_required';
      END IF;
      IF NEW.archived_at IS DISTINCT FROM OLD.archived_at AND context.my_item_access(OLD.id) < 3 THEN
        RAISE EXCEPTION 'Only a document owner can archive or restore an item'
          USING ERRCODE = '42501', DETAIL = 'owner_access_required';
      END IF;
    END IF;

    v_searchable_changed :=
         NEW.title IS DISTINCT FROM OLD.title
      OR NEW.body  IS DISTINCT FROM OLD.body
      OR NEW.tags  IS DISTINCT FROM OLD.tags;

    v_meaningful_changed := (to_jsonb(NEW) - v_internal) IS DISTINCT FROM (to_jsonb(OLD) - v_internal);

    IF v_meaningful_changed THEN
      NEW.version    := OLD.version + 1;
      NEW.updated_by := v_actor;
      NEW.updated_at := now();
    ELSE
      NEW.version    := OLD.version;
      NEW.updated_by := OLD.updated_by;
      NEW.updated_at := OLD.updated_at;
    END IF;
  END IF;

  IF v_searchable_changed THEN
    NEW.search_tsv :=
      setweight(to_tsvector('english', public.unaccent(NEW.title)), 'A') ||
      setweight(to_tsvector('russian', public.unaccent(NEW.title)), 'A') ||
      setweight(to_tsvector('simple',  public.unaccent(NEW.title)), 'A') ||
      setweight(to_tsvector('simple',  array_to_string(NEW.tags, ' ')), 'B') ||
      setweight(to_tsvector('english', public.unaccent(left(NEW.body, 250000))), 'C') ||
      setweight(to_tsvector('russian', public.unaccent(left(NEW.body, 250000))), 'C') ||
      setweight(to_tsvector('simple',  public.unaccent(left(NEW.body, 250000))), 'C');
    NEW.search_text := left(
      public.unaccent(concat_ws(' ', NEW.title, array_to_string(NEW.tags, ' '), NEW.body)),
      4000
    );
  END IF;

  RETURN NEW;
END;
$$;

-- 5.10 Update context.trg_audit_items() (dynamic circle redaction instead of hardcoded 'family'/'parents')
CREATE OR REPLACE FUNCTION context.trg_audit_items()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_internal CONSTANT TEXT[] := ARRAY['id', 'search_tsv', 'search_text', 'updated_at', 'updated_by', 'created_at', 'created_by', 'version', 'acl_ready'];
  v_actor    TEXT := context.acting_role();
  v_app      TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason   TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_old      JSONB;
  v_new      JSONB;
  v_changed  TEXT[];
  v_old_diff JSONB;
  v_space    TEXT;
BEGIN
  IF TG_OP = 'INSERT' THEN
    v_new := to_jsonb(NEW) - v_internal;
    INSERT INTO context.audit_log (table_name, action, item_id, item_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
    VALUES ('context.items', 'INSERT', NEW.id, NEW.version, NEW.space, v_actor, v_app, v_reason,
            ARRAY(SELECT k FROM jsonb_object_keys(v_new) AS k ORDER BY k), NULL, v_new);
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    v_old := to_jsonb(OLD) - v_internal;
    v_new := to_jsonb(NEW) - v_internal;

    SELECT
      COALESCE(array_agg(k ORDER BY k), '{}'),
      COALESCE(jsonb_object_agg(k, v_old -> k), '{}'::jsonb)
    INTO v_changed, v_old_diff
    FROM jsonb_object_keys(v_new) AS k
    WHERE (v_old -> k) IS DISTINCT FROM (v_new -> k);

    IF cardinality(v_changed) = 0 THEN
      RETURN NEW;
    END IF;

    -- Dynamically redact pre-share or post-unshare content across space transitions
    IF OLD.space IS DISTINCT FROM NEW.space THEN
      IF EXISTS (SELECT 1 FROM context.circles c WHERE c.name = NEW.space) THEN
        v_space    := NEW.space;
        v_old_diff := jsonb_build_object('space', OLD.space, 'redacted', true);
      ELSE
        v_space := OLD.space;
        v_new   := jsonb_build_object('space', NEW.space, 'redacted', true);
      END IF;
    ELSE
      v_space := NEW.space;
    END IF;

    INSERT INTO context.audit_log (table_name, action, item_id, item_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
    VALUES ('context.items', 'UPDATE', NEW.id, NEW.version, v_space, v_actor, v_app, v_reason, v_changed, v_old_diff, v_new);
    RETURN NEW;
  END IF;

  INSERT INTO context.audit_log (table_name, action, item_id, item_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
  VALUES ('context.items', 'DELETE', OLD.id, OLD.version, OLD.space, v_actor, v_app, v_reason, '{}', to_jsonb(OLD) - v_internal, NULL);
  RETURN OLD;
END;
$$;

-- 5.11 context.items AFTER INSERT -> stamp creator as owner + circle link (+ auto_co_own via item_circles trigger)
CREATE OR REPLACE FUNCTION context.trg_items_after_insert_acl()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
BEGIN
  INSERT INTO context.item_members (item_id, member, role)
  VALUES (NEW.id, NEW.created_by, 'owner')
  ON CONFLICT (item_id, member) DO NOTHING;

  IF EXISTS (SELECT 1 FROM context.circles c WHERE c.name = NEW.space AND c.archived_at IS NULL) THEN
    INSERT INTO context.item_circles (item_id, circle, access)
    VALUES (NEW.id, NEW.space, 'write')
    ON CONFLICT (item_id, circle) DO NOTHING;
  END IF;

  UPDATE context.items SET acl_ready = TRUE WHERE id = NEW.id AND NOT acl_ready;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_items_after_insert_acl
  AFTER INSERT ON context.items
  FOR EACH ROW EXECUTE FUNCTION context.trg_items_after_insert_acl();

-- 5.12 context.items AFTER UPDATE (space transition sync for move_item_space & psql UPDATE SET space = ...)
CREATE OR REPLACE FUNCTION context.trg_items_after_space_change()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
BEGIN
  -- Skip internal space reassignments initiated by trg_item_circles_after_delete_space_sync
  IF pg_trigger_depth() > 1 OR OLD.space IS NOT DISTINCT FROM NEW.space THEN
    RETURN NEW;
  END IF;

  -- Detach old circle link if OLD.space was linked
  DELETE FROM context.item_circles
  WHERE item_id = NEW.id AND circle = OLD.space;

  -- Attach new circle link if NEW.space is an active circle (auto_co_own fires via item_circles trigger)
  IF EXISTS (SELECT 1 FROM context.circles c WHERE c.name = NEW.space AND c.archived_at IS NULL) THEN
    INSERT INTO context.item_circles (item_id, circle, access)
    VALUES (NEW.id, NEW.space, 'write')
    ON CONFLICT (item_id, circle) DO NOTHING;
  END IF;

  UPDATE context.items SET acl_ready = TRUE WHERE id = NEW.id AND NOT acl_ready;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_items_after_space_change
  AFTER UPDATE OF space ON context.items
  FOR EACH ROW EXECUTE FUNCTION context.trg_items_after_space_change();

-- 5.13 Tamper-proof ACL audit trigger for circles, circle_members, item_members, item_circles
CREATE OR REPLACE FUNCTION context.trg_audit_acl()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_table   TEXT := TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  v_actor   TEXT := context.acting_role();
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_item_id UUID := NULL;
  v_space   TEXT;
  v_old     JSONB := NULL;
  v_new     JSONB := NULL;
  v_changed TEXT[] := '{}';
BEGIN
  -- Skip redundant noise from automatic creator bootstrap inside item/circle creation
  -- (while STILL logging auto-detach DELETEs from circle_members -> item_circles!)
  IF pg_trigger_depth() > 1 AND NOT (TG_TABLE_NAME = 'item_circles' AND TG_OP = 'DELETE') THEN
    RETURN COALESCE(NEW, OLD);
  END IF;

  IF TG_OP IN ('UPDATE', 'DELETE') THEN v_old := to_jsonb(OLD) - 'acl_ready'; END IF;
  IF TG_OP IN ('INSERT', 'UPDATE') THEN v_new := to_jsonb(NEW) - 'acl_ready'; END IF;

  IF TG_TABLE_NAME = 'circles' THEN
    v_space := COALESCE(NEW.name, OLD.name);
  ELSIF TG_TABLE_NAME = 'circle_members' THEN
    v_space := COALESCE(NEW.circle, OLD.circle);
  ELSIF TG_TABLE_NAME = 'item_members' THEN
    v_item_id := COALESCE(NEW.item_id, OLD.item_id);
    SELECT i.space INTO v_space FROM context.items i WHERE i.id = v_item_id;
  ELSIF TG_TABLE_NAME = 'item_circles' THEN
    v_item_id := COALESCE(NEW.item_id, OLD.item_id);
    v_space := COALESCE(NEW.circle, OLD.circle);
    IF pg_trigger_depth() > 1 AND TG_OP = 'DELETE' AND v_reason IS NULL THEN
      v_reason := 'Auto-detached after sole owner left circle';
    END IF;
  END IF;

  IF v_space IS NULL THEN
    RETURN COALESCE(NEW, OLD);
  END IF;

  IF TG_OP = 'INSERT' THEN
    v_changed := COALESCE(ARRAY(SELECT k FROM jsonb_object_keys(v_new) AS k ORDER BY k), '{}');
  ELSIF TG_OP = 'UPDATE' THEN
    v_changed := COALESCE(ARRAY(
      SELECT k FROM jsonb_object_keys(v_new) AS k
      WHERE (v_old -> k) IS DISTINCT FROM (v_new -> k)
      ORDER BY k
    ), '{}');
    IF cardinality(v_changed) = 0 THEN
      RETURN NEW;
    END IF;
  ELSE
    v_changed := COALESCE(ARRAY(SELECT k FROM jsonb_object_keys(v_old) AS k ORDER BY k), '{}');
  END IF;

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    v_table, TG_OP, v_item_id, NULL, v_space,
    v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  RETURN COALESCE(NEW, OLD);
END;
$$;

CREATE TRIGGER trg_audit_circles
  AFTER INSERT OR UPDATE ON context.circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();

CREATE TRIGGER trg_audit_circle_members
  AFTER INSERT OR UPDATE OR DELETE ON context.circle_members
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();

CREATE TRIGGER trg_audit_item_members
  AFTER INSERT OR UPDATE OR DELETE ON context.item_members
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();

CREATE TRIGGER trg_audit_item_circles
  AFTER INSERT OR UPDATE OR DELETE ON context.item_circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();

REVOKE ALL ON FUNCTION
  context.trg_circles_before_write(),
  context.trg_circles_after_insert_owner(),
  context.trg_circle_members_before_write(),
  context.trg_circle_members_after_delete_detach(),
  context.trg_item_members_before_write(),
  context.trg_item_circles_before_write(),
  context.trg_item_circles_after_insert_co_own(),
  context.trg_item_circles_after_delete_space_sync(),
  context.trg_items_after_insert_acl(),
  context.trg_items_after_space_change(),
  context.trg_audit_items(),
  context.trg_audit_acl()
FROM PUBLIC;

-- ============================================================================
-- 6. Replace RLS Policies Across context.*, ACL Tables & vault.*
-- ============================================================================

ALTER TABLE context.circles        ENABLE ROW LEVEL SECURITY;
ALTER TABLE context.circle_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE context.item_members   ENABLE ROW LEVEL SECURITY;
ALTER TABLE context.item_circles   ENABLE ROW LEVEL SECURITY;

-- 6.1 context.items (drop old space_* policy; install per-command ACL policies)
DROP POLICY IF EXISTS rls_items ON context.items;

CREATE POLICY rls_items_select ON context.items
  FOR SELECT
  USING (
    context.my_item_access(id) >= 1
    OR (NOT acl_ready AND created_by = current_user)
  );

CREATE POLICY rls_items_insert ON context.items
  FOR INSERT
  WITH CHECK (
    created_by = current_user
    AND (
      space = current_user
      OR context.my_circle_access(space) >= 2
    )
  );

CREATE POLICY rls_items_update ON context.items
  FOR UPDATE
  USING (context.my_item_access(id) >= 2)
  WITH CHECK (
    context.my_item_access(id) >= 2
    AND (
      space = current_user
      OR context.my_circle_access(space) >= 2
      OR space = context.item_current_space(id)
    )
  );

-- 6.2 context.circles
CREATE POLICY rls_circles_select ON context.circles
  FOR SELECT
  USING (
    context.my_circle_member_exists(name)
    OR (NOT acl_ready AND created_by = current_user)
  );

CREATE POLICY rls_circles_insert ON context.circles
  FOR INSERT
  WITH CHECK (created_by = current_user);

CREATE POLICY rls_circles_update ON context.circles
  FOR UPDATE
  USING (context.my_circle_access_any(name) = 3)
  WITH CHECK (context.my_circle_access_any(name) = 3);

-- 6.3 context.circle_members (anti-self-promotion + co-owner protection)
CREATE POLICY rls_circle_members_select ON context.circle_members
  FOR SELECT
  USING (context.my_circle_member_exists(circle));

CREATE POLICY rls_circle_members_insert ON context.circle_members
  FOR INSERT
  WITH CHECK (context.my_circle_access(circle) = 3);

CREATE POLICY rls_circle_members_update ON context.circle_members
  FOR UPDATE
  USING (
    (context.my_circle_access(circle) = 3 AND role <> 'owner')
    OR (member = current_user AND role = 'owner' AND context.my_circle_access(circle) = 3)
  )
  WITH CHECK (role IN ('owner', 'write', 'read'));

CREATE POLICY rls_circle_members_delete ON context.circle_members
  FOR DELETE
  USING (
    (context.my_circle_access(circle) = 3 AND role <> 'owner')
    OR member = current_user
  );

-- 6.4 context.item_members (identical Iron Ownership Rules)
CREATE POLICY rls_item_members_select ON context.item_members
  FOR SELECT
  USING (context.my_item_access(item_id) >= 1);

CREATE POLICY rls_item_members_insert ON context.item_members
  FOR INSERT
  WITH CHECK (context.my_item_access(item_id) = 3);

CREATE POLICY rls_item_members_update ON context.item_members
  FOR UPDATE
  USING (
    (context.my_item_access(item_id) = 3 AND role <> 'owner')
    OR (member = current_user AND role = 'owner' AND context.my_item_access(item_id) = 3)
  )
  WITH CHECK (role IN ('owner', 'write', 'read'));

CREATE POLICY rls_item_members_delete ON context.item_members
  FOR DELETE
  USING (
    (context.my_item_access(item_id) = 3 AND role <> 'owner')
    OR member = current_user
  );

-- 6.5 context.item_circles
CREATE POLICY rls_item_circles_select ON context.item_circles
  FOR SELECT
  USING (context.my_item_access(item_id) >= 1);

CREATE POLICY rls_item_circles_insert ON context.item_circles
  FOR INSERT
  WITH CHECK (
    context.my_item_access(item_id) = 3
    AND context.my_circle_access(circle) >= 2
  );

CREATE POLICY rls_item_circles_update ON context.item_circles
  FOR UPDATE
  USING (context.my_item_access(item_id) = 3)
  WITH CHECK (context.my_item_access(item_id) = 3);

CREATE POLICY rls_item_circles_delete ON context.item_circles
  FOR DELETE
  USING (
    context.my_item_access(item_id) = 3
    OR context.my_circle_access(circle) = 3
  );

-- 6.6 context.audit_log (history-safe: closes v(from_version).old_data leak + hides pre-share vault/ACL events)
DROP POLICY IF EXISTS rls_audit_log_select ON context.audit_log;

CREATE POLICY rls_audit_log_select ON context.audit_log
  FOR SELECT
  USING (
    CASE
      WHEN table_name IN ('context.circles', 'context.circle_members') THEN
        context.my_circle_member_exists(space)

      WHEN table_name = 'context.items' THEN
        context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR item_version > context.my_item_from_version(item_id)
          OR (
            item_version = context.my_item_from_version(item_id)
            AND (old_data IS NULL OR COALESCE((old_data->>'redacted')::BOOLEAN, FALSE) = TRUE)
          )
        )

      WHEN table_name = 'vault.secrets' THEN
        pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
        AND context.my_item_access(item_id) >= 1
        AND (
          context.my_secret_from_version(item_id) = 1
          OR COALESCE(item_version, 0) >= context.my_secret_from_version(item_id)
          OR (action = 'READ' AND changed_at >= context.my_item_added_at(item_id))
        )

      WHEN table_name = 'vault.files' THEN
        pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
        AND context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR changed_at >= context.my_item_added_at(item_id)
        )

      WHEN table_name IN ('context.item_members', 'context.item_circles') THEN
        context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR changed_at >= context.my_item_added_at(item_id)
        )

      ELSE FALSE
    END
  );

-- 6.7 Split Vault RLS Policies (read-only users CANNOT INSERT/UPDATE vault.secrets or vault.files!)
DROP POLICY IF EXISTS rls_vault_secrets ON vault.secrets;
CREATE POLICY rls_vault_secrets_select ON vault.secrets
  FOR SELECT USING (context.my_item_access(item_id) >= 1);
CREATE POLICY rls_vault_secrets_insert ON vault.secrets
  FOR INSERT WITH CHECK (context.my_item_access(item_id) >= 2);
CREATE POLICY rls_vault_secrets_update ON vault.secrets
  FOR UPDATE
  USING (context.my_item_access(item_id) >= 2)
  WITH CHECK (context.my_item_access(item_id) >= 2);

DROP POLICY IF EXISTS rls_vault_files ON vault.files;
CREATE POLICY rls_vault_files_select ON vault.files
  FOR SELECT USING (context.my_item_access(item_id) >= 1);
CREATE POLICY rls_vault_files_insert ON vault.files
  FOR INSERT WITH CHECK (context.my_item_access(item_id) >= 2);
CREATE POLICY rls_vault_files_update ON vault.files
  FOR UPDATE
  USING (context.my_item_access(item_id) >= 2)
  WITH CHECK (context.my_item_access(item_id) >= 2);

DROP POLICY IF EXISTS rls_vault_secret_versions_select ON vault.secret_versions;
CREATE POLICY rls_vault_secret_versions_select ON vault.secret_versions
  FOR SELECT
  USING (
    pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 1
    AND version >= context.my_secret_from_version(item_id)
  );

-- 6.8 Update vault.log_secret_read() to authorize via item ACL + exact (version, space) verification
CREATE OR REPLACE FUNCTION vault.log_secret_read(
  p_item_id UUID,
  p_version INTEGER,
  p_space   TEXT,
  p_keys    TEXT[]
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_caller TEXT := context.acting_role();
  v_app    TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_keys   TEXT[];
  v_valid  BOOLEAN;
BEGIN
  IF p_space IS NULL
     OR p_version IS NULL
     OR NOT pg_catalog.has_schema_privilege(v_caller, 'vault', 'USAGE')
     OR context._item_access_for_role(p_item_id, v_caller) < 1 THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit'
      USING ERRCODE = '42501';
  END IF;

  -- Verify exact (version, space) matches either current vault.secrets or a visible post-share secret_versions row
  SELECT (
    EXISTS (
      SELECT 1
      FROM context.items i
      JOIN vault.secrets s ON s.item_id = i.id
      WHERE i.id = p_item_id AND s.version = p_version AND i.space = p_space
    )
    OR EXISTS (
      SELECT 1
      FROM vault.secret_versions sv
      WHERE sv.item_id = p_item_id
        AND sv.version = p_version
        AND sv.space = p_space
        AND sv.version >= context._secret_from_version_for_role(p_item_id, v_caller)
    )
  ) INTO v_valid;

  IF NOT COALESCE(v_valid, FALSE) THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit'
      USING ERRCODE = '42501';
  END IF;

  v_keys := COALESCE(
    ARRAY(SELECT DISTINCT k FROM unnest(COALESCE(p_keys, '{}'::TEXT[])) AS k ORDER BY k),
    '{}'::TEXT[]
  );

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'vault.secrets',
    'READ',
    p_item_id,
    p_version,
    p_space,
    v_caller,
    v_app,
    v_reason,
    v_keys,
    NULL,
    jsonb_build_object('keys', COALESCE(to_jsonb(v_keys), '[]'::jsonb))
  );
END;
$$;

REVOKE ALL ON FUNCTION vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]) FROM PUBLIC;

-- 6.9 Update context.whoami(), add context.my_circles(), and enhance context.search() for linked circles
CREATE OR REPLACE FUNCTION context.whoami()
RETURNS TABLE (
  db_user          TEXT,
  allowed_spaces   TEXT[],
  can_access_vault BOOLEAN
)
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, context AS $$
  SELECT
    current_user::TEXT,
    COALESCE(ARRAY(
      SELECT s FROM (
        SELECT current_user::TEXT AS s
        UNION
        SELECT cm.circle AS s
        FROM context.circle_members cm
        JOIN context.circles c ON c.name = cm.circle AND c.archived_at IS NULL
        WHERE cm.member = current_user::TEXT
      ) u
      ORDER BY s
    ), ARRAY[current_user::TEXT]),
    pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE');
$$;

CREATE OR REPLACE FUNCTION context.my_circles()
RETURNS TABLE (
  circle       TEXT,
  role         TEXT,
  auto_co_own  BOOLEAN,
  description  TEXT,
  member_count BIGINT,
  item_count   BIGINT
)
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, context AS $$
  SELECT
    c.name AS circle,
    cm.role,
    c.auto_co_own,
    c.description,
    (SELECT COUNT(*)::BIGINT FROM context.circle_members m WHERE m.circle = c.name) AS member_count,
    (SELECT COUNT(*)::BIGINT
     FROM context.item_circles ic
     JOIN context.items i ON i.id = ic.item_id
     WHERE ic.circle = c.name AND i.archived_at IS NULL) AS item_count
  FROM context.circles c
  JOIN context.circle_members cm ON cm.circle = c.name AND cm.member = context.acting_role()
  WHERE c.archived_at IS NULL
  ORDER BY c.name;
$$;

REVOKE ALL ON FUNCTION context.my_circles() FROM PUBLIC;

CREATE OR REPLACE FUNCTION context.search(
  p_query            TEXT DEFAULT NULL,
  p_space            TEXT DEFAULT NULL,
  p_tags             TEXT[] DEFAULT NULL,
  p_include_archived BOOLEAN DEFAULT FALSE,
  p_limit            INTEGER DEFAULT 10
)
RETURNS TABLE (
  id           UUID,
  space        TEXT,
  title        TEXT,
  snippet      TEXT,
  tags         TEXT[],
  external_key TEXT,
  starts_on    TIMESTAMPTZ,
  ends_on      TIMESTAMPTZ,
  version      INTEGER,
  updated_at   TIMESTAMPTZ,
  updated_by   TEXT,
  score        DOUBLE PRECISION,
  match_type   TEXT
)
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = context, public, pg_catalog AS $$
DECLARE
  v_query      TEXT := NULLIF(btrim(COALESCE(p_query, '')), '');
  v_norm       TEXT;
  v_like       TEXT;
  v_space      TEXT := NULLIF(lower(btrim(COALESCE(p_space, ''))), '');
  v_tags       TEXT[];
  v_limit      INTEGER := GREATEST(1, LEAST(COALESCE(p_limit, 10), 100));
  v_pool       INTEGER := GREATEST(v_limit * 5, 50);
  v_tsq_en     TSQUERY;
  v_tsq_ru     TSQUERY;
  v_tsq_simple TSQUERY;
  v_tsq_or_en  TSQUERY;
  v_tsq_or_ru  TSQUERY;
BEGIN
  IF p_tags IS NOT NULL AND cardinality(p_tags) > 0 THEN
    v_tags := NULLIF(ARRAY(SELECT DISTINCT lower(btrim(t)) FROM unnest(p_tags) AS t WHERE btrim(t) <> ''), '{}'::TEXT[]);
  END IF;

  IF v_query IS NULL THEN
    RETURN QUERY
    SELECT
      i.id, i.space, i.title, left(regexp_replace(i.body, '\s+', ' ', 'g'), 240),
      i.tags, i.external_key, i.starts_on, i.ends_on, i.version, i.updated_at, i.updated_by,
      1.0::DOUBLE PRECISION, 'filter'::TEXT
    FROM context.items i
    WHERE (p_include_archived OR i.archived_at IS NULL)
      AND (v_space IS NULL OR i.space = v_space OR EXISTS (
            SELECT 1 FROM context.item_circles ic WHERE ic.item_id = i.id AND ic.circle = v_space
          ))
      AND (v_tags  IS NULL OR i.tags @> v_tags)
    ORDER BY i.updated_at DESC
    LIMIT v_limit;
    RETURN;
  END IF;

  v_norm       := public.unaccent(v_query);
  v_like       := '%' || replace(replace(replace(v_norm, '\', '\\'), '%', '\%'), '_', '\_') || '%';
  v_tsq_en     := websearch_to_tsquery('english', v_norm);
  v_tsq_ru     := websearch_to_tsquery('russian', v_norm);
  v_tsq_simple := websearch_to_tsquery('simple',  v_norm);
  v_tsq_or_en  := CASE WHEN numnode(plainto_tsquery('english', v_norm)) > 0
                       THEN replace(plainto_tsquery('english', v_norm)::TEXT, ' & ', ' | ')::TSQUERY END;
  v_tsq_or_ru  := CASE WHEN numnode(plainto_tsquery('russian', v_norm)) > 0
                       THEN replace(plainto_tsquery('russian', v_norm)::TEXT, ' & ', ' | ')::TSQUERY END;

  RETURN QUERY
  WITH fts_exact AS (
    SELECT b.id, row_number() OVER (ORDER BY b.rk_score DESC, b.updated_at DESC) AS rk
    FROM (
      SELECT i.id, i.updated_at, GREATEST(
        CASE WHEN numnode(v_tsq_en)     > 0 AND i.search_tsv @@ v_tsq_en     THEN ts_rank_cd(i.search_tsv, v_tsq_en,     1 | 32) ELSE 0 END,
        CASE WHEN numnode(v_tsq_ru)     > 0 AND i.search_tsv @@ v_tsq_ru     THEN ts_rank_cd(i.search_tsv, v_tsq_ru,     1 | 32) ELSE 0 END,
        CASE WHEN numnode(v_tsq_simple) > 0 AND i.search_tsv @@ v_tsq_simple THEN ts_rank_cd(i.search_tsv, v_tsq_simple, 1 | 32) ELSE 0 END
      ) AS rk_score
      FROM context.items i
      WHERE (p_include_archived OR i.archived_at IS NULL)
        AND (v_space IS NULL OR i.space = v_space OR EXISTS (
              SELECT 1 FROM context.item_circles ic WHERE ic.item_id = i.id AND ic.circle = v_space
            ))
        AND (v_tags  IS NULL OR i.tags @> v_tags)
        AND (
          (numnode(v_tsq_en)     > 0 AND i.search_tsv @@ v_tsq_en)
          OR (numnode(v_tsq_ru)  > 0 AND i.search_tsv @@ v_tsq_ru)
          OR (numnode(v_tsq_simple) > 0 AND i.search_tsv @@ v_tsq_simple)
        )
      ORDER BY rk_score DESC, i.updated_at DESC
      LIMIT v_pool
    ) b
  ),
  title_tag_hits AS (
    SELECT b.id, row_number() OVER (ORDER BY b.tt_score DESC, b.updated_at DESC) AS rk
    FROM (
      SELECT i.id, i.updated_at, GREATEST(
        CASE WHEN numnode(v_tsq_en)     > 0 AND (setweight(to_tsvector('english', public.unaccent(i.title)), 'A') || setweight(to_tsvector('simple', array_to_string(i.tags, ' ')), 'B')) @@ v_tsq_en
             THEN ts_rank(setweight(to_tsvector('english', public.unaccent(i.title)), 'A') || setweight(to_tsvector('simple', array_to_string(i.tags, ' ')), 'B'), v_tsq_en)     ELSE 0 END,
        CASE WHEN numnode(v_tsq_ru)     > 0 AND (setweight(to_tsvector('russian', public.unaccent(i.title)), 'A') || setweight(to_tsvector('simple', array_to_string(i.tags, ' ')), 'B')) @@ v_tsq_ru
             THEN ts_rank(setweight(to_tsvector('russian', public.unaccent(i.title)), 'A') || setweight(to_tsvector('simple', array_to_string(i.tags, ' ')), 'B'), v_tsq_ru)     ELSE 0 END,
        CASE WHEN numnode(v_tsq_simple) > 0 AND (setweight(to_tsvector('simple',  public.unaccent(i.title)), 'A') || setweight(to_tsvector('simple', array_to_string(i.tags, ' ')), 'B')) @@ v_tsq_simple
             THEN ts_rank(setweight(to_tsvector('simple',  public.unaccent(i.title)), 'A') || setweight(to_tsvector('simple', array_to_string(i.tags, ' ')), 'B'), v_tsq_simple) ELSE 0 END
      ) AS tt_score
      FROM context.items i
      WHERE (p_include_archived OR i.archived_at IS NULL)
        AND (v_space IS NULL OR i.space = v_space OR EXISTS (
              SELECT 1 FROM context.item_circles ic WHERE ic.item_id = i.id AND ic.circle = v_space
            ))
        AND (v_tags  IS NULL OR i.tags @> v_tags)
    ) b
    WHERE b.tt_score > 0
    ORDER BY b.tt_score DESC, b.updated_at DESC
    LIMIT v_pool
  ),
  fts_partial AS (
    SELECT b.id, row_number() OVER (ORDER BY b.rk_score DESC, b.updated_at DESC) AS rk
    FROM (
      SELECT i.id, i.updated_at, GREATEST(
        CASE WHEN v_tsq_or_en IS NOT NULL AND i.search_tsv @@ v_tsq_or_en THEN ts_rank_cd(i.search_tsv, v_tsq_or_en, 1 | 32) ELSE 0 END,
        CASE WHEN v_tsq_or_ru IS NOT NULL AND i.search_tsv @@ v_tsq_or_ru THEN ts_rank_cd(i.search_tsv, v_tsq_or_ru, 1 | 32) ELSE 0 END
      ) AS rk_score
      FROM context.items i
      WHERE (p_include_archived OR i.archived_at IS NULL)
        AND (v_space IS NULL OR i.space = v_space OR EXISTS (
              SELECT 1 FROM context.item_circles ic WHERE ic.item_id = i.id AND ic.circle = v_space
            ))
        AND (v_tags  IS NULL OR i.tags @> v_tags)
        AND (
          (v_tsq_or_en IS NOT NULL AND i.search_tsv @@ v_tsq_or_en)
          OR (v_tsq_or_ru IS NOT NULL AND i.search_tsv @@ v_tsq_or_ru)
        )
      ORDER BY rk_score DESC, i.updated_at DESC
      LIMIT v_pool
    ) b
  ),
  primary_hits AS MATERIALIZED (
    SELECT
      COALESCE(fe.id, tt.id, fp.id) AS id,
      (COALESCE(1.5 / (60.0 + fe.rk), 0.0)
       + COALESCE(1.6 / (60.0 + tt.rk), 0.0)
       + COALESCE(0.8 / (60.0 + fp.rk), 0.0))::DOUBLE PRECISION AS rrf_score,
      CASE
        WHEN tt.id IS NOT NULL AND fe.id IS NOT NULL THEN 'title+fts'
        WHEN fe.id IS NOT NULL THEN 'fts'
        WHEN tt.id IS NOT NULL THEN 'title'
        ELSE 'partial'
      END AS mtype
    FROM fts_exact fe
    FULL OUTER JOIN title_tag_hits tt ON tt.id = fe.id
    FULL OUTER JOIN fts_partial fp    ON fp.id = COALESCE(fe.id, tt.id)
  ),
  fuzzy_hits AS (
    SELECT b.id, row_number() OVER (ORDER BY b.fuzzy_score DESC, b.updated_at DESC) AS rk
    FROM (
      SELECT i.id, i.updated_at, GREATEST(
        CASE WHEN i.search_text ILIKE v_like ESCAPE '\' THEN 1.0 ELSE 0.0 END,
        public.word_similarity(v_norm, i.search_text)::DOUBLE PRECISION
      ) AS fuzzy_score
      FROM context.items i
      WHERE (SELECT count(*) FROM primary_hits) < 3
        AND (p_include_archived OR i.archived_at IS NULL)
        AND (v_space IS NULL OR i.space = v_space OR EXISTS (
              SELECT 1 FROM context.item_circles ic WHERE ic.item_id = i.id AND ic.circle = v_space
            ))
        AND (v_tags  IS NULL OR i.tags @> v_tags)
        AND (
          i.search_text ILIKE v_like ESCAPE '\'
          OR (length(v_norm) >= 4 AND public.word_similarity(v_norm, i.search_text) >= 0.58)
        )
      ORDER BY fuzzy_score DESC, i.updated_at DESC
      LIMIT v_pool
    ) b
  ),
  top_hits AS (
    SELECT
      COALESCE(p.id, fz.id) AS id,
      (COALESCE(p.rrf_score, 0.0) + COALESCE(0.6 / (60.0 + fz.rk), 0.0))::DOUBLE PRECISION AS rrf_score,
      COALESCE(p.mtype, 'fuzzy') AS mtype
    FROM primary_hits p
    FULL OUTER JOIN fuzzy_hits fz ON fz.id = p.id
    ORDER BY rrf_score DESC
    LIMIT v_limit
  )
  SELECT
    i.id, i.space, i.title,
    left(regexp_replace(
      CASE
        WHEN i.body = '' THEN ''
        WHEN numnode(v_tsq_en)     > 0 AND to_tsvector('english', left(i.body, 25000)) @@ v_tsq_en     THEN ts_headline('english', left(i.body, 25000), v_tsq_en,     'MaxFragments=2, MaxWords=22, MinWords=8, StartSel=**, StopSel=**, FragmentDelimiter= ... ')
        WHEN numnode(v_tsq_ru)     > 0 AND to_tsvector('russian', left(i.body, 25000)) @@ v_tsq_ru     THEN ts_headline('russian', left(i.body, 25000), v_tsq_ru,     'MaxFragments=2, MaxWords=22, MinWords=8, StartSel=**, StopSel=**, FragmentDelimiter= ... ')
        WHEN numnode(v_tsq_simple) > 0 AND to_tsvector('simple',  left(i.body, 25000)) @@ v_tsq_simple THEN ts_headline('simple',  left(i.body, 25000), v_tsq_simple, 'MaxFragments=2, MaxWords=22, MinWords=8, StartSel=**, StopSel=**, FragmentDelimiter= ... ')
        WHEN v_tsq_or_en IS NOT NULL AND to_tsvector('english', left(i.body, 25000)) @@ v_tsq_or_en    THEN ts_headline('english', left(i.body, 25000), v_tsq_or_en,  'MaxFragments=2, MaxWords=22, MinWords=8, StartSel=**, StopSel=**, FragmentDelimiter= ... ')
        WHEN v_tsq_or_ru IS NOT NULL AND to_tsvector('russian', left(i.body, 25000)) @@ v_tsq_or_ru    THEN ts_headline('russian', left(i.body, 25000), v_tsq_or_ru,  'MaxFragments=2, MaxWords=22, MinWords=8, StartSel=**, StopSel=**, FragmentDelimiter= ... ')
        ELSE left(i.body, 240)
      END,
      '\s+', ' ', 'g'
    ), 260),
    i.tags, i.external_key, i.starts_on, i.ends_on, i.version, i.updated_at, i.updated_by,
    t.rrf_score, t.mtype
  FROM top_hits t
  JOIN context.items i ON i.id = t.id
  ORDER BY t.rrf_score DESC, i.updated_at DESC;
END;
$$;

-- ============================================================================
-- 7. Zero-Downtime Grants for Existing App Roles (NEVER to lifecontext_mcp)
-- ============================================================================

DO $$
DECLARE
  r TEXT;
BEGIN
  FOR r IN
    SELECT rolname
    FROM pg_catalog.pg_roles
    WHERE rolname NOT IN ('postgres', 'context', 'lifecontext_mcp', 'public')
      AND rolname NOT LIKE 'space_%'
      AND rolname NOT LIKE 'pg_%'
      AND NOT rolsuper
      AND pg_catalog.has_schema_privilege(rolname, 'context', 'USAGE')
    ORDER BY rolname
  LOOP
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON context.circles TO %I', r);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON context.circle_members, context.item_members, context.item_circles TO %I', r);
    EXECUTE format(
      'GRANT EXECUTE ON FUNCTION
         context.role_rank(TEXT),
         context.my_circle_access(TEXT),
         context.my_circle_access_any(TEXT),
         context.my_circle_role(TEXT),
         context.my_circle_member_exists(TEXT),
         context.my_item_access(UUID),
         context.my_item_access_name(UUID),
         context.my_item_from_version(UUID),
         context.my_secret_from_version(UUID),
         context.my_item_added_at(UUID),
         context.item_current_space(UUID),
         context.my_circles()
       TO %I', r
    );
    -- Preserve vault.log_secret_read EXECUTE for existing vault-enabled app roles
    IF pg_catalog.has_schema_privilege(r, 'vault', 'USAGE') THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]) TO %I', r);
    END IF;
  END LOOP;
END $$;
