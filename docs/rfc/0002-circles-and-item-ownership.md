# RFC 0002: SQL-Managed Circles & Direct Document Ownership (`item_members` + `item_circles`)

- **RFC:** 0002
- **Status:** Implemented
- **Date:** 2026-12-13
- **Applies to:** `lifecontext` (PostgreSQL 18 migration `20261213000007_circles_and_item_acl.sql`, `docs/roles.sql`, `lifecontext-mcp`, SQL & PG18 E2E test suites)
- **Supersedes (Access Model):** `space_<name>` PostgreSQL group-role RLS from `migrations/20261213000001_init.sql` (while preserving `context.items.space`, `external_key` upserts, `context.whoami()`, and `src/sources/` with zero downtime)

---

## 1. Motivation

`lifecontext` v1 enforced visibility with PostgreSQL group roles (`space_family`, `space_home`, `space_alice`, ...). That model was simple, but hit five structural limits in real household usage:

1. **Superuser DDL for every new shared group:** Creating a new shared context (e.g., `trip-italy-2026`, `parents-medical`, `tax-2026`) required a superuser running `CREATE ROLE space_<name>` and `GRANT space_<name> TO ...` over SSH.
2. **All-or-nothing read/write:** Every `space_<name>` member had identical `SELECT` + `INSERT` + `UPDATE` power over items, files, and secrets; there was no way to grant `read`-only access to a kid, parent, or guest, or to cap a sensitive shared document to `read` inside a writable circle.
3. **Single-location coupling:** An item could only belong to one `space` at a time. Sharing a personal document with one person (or with two circles) required moving it out of its original space.
4. **No document ownership or revocation safety:** Moving an item into `family` gave every `family` member equal power to overwrite, archive, or move it elsewhere. Removing a user from a shared space risked cutting them off from documents they co-owned.
5. **Hardcoded redaction list:** `trg_audit_items()` hardcoded `IF NEW.space IN ('family', 'parents')`, missing `home` and any future shared group.

This RFC replaces PostgreSQL `space_*` role RLS with **4 SQL-managed ACL tables** (`context.circles`, `context.circle_members`, `context.item_members`, `context.item_circles`) enforced natively by PostgreSQL 18 RLS and `SECURITY DEFINER` triggers/helpers -- requiring **zero superuser DDL** for new circles, direct shares, or joint ownership, while preserving 100% backwards compatibility for `psql`, `src/sources/` IMAP sync, and existing live deployments.

---

## 2. Core Data Model & Invariants

```mermaid
erDiagram
    CIRCLES ||--o{ CIRCLE_MEMBERS : "has members"
    CIRCLES ||--o{ ITEM_CIRCLES : "linked docs"
    ITEMS ||--|{ ITEM_MEMBERS : "direct owners & shares"
    ITEMS ||--o{ ITEM_CIRCLES : "0..N circle links"
    ITEMS ||--o| VAULT_SECRETS : "1:1 secret"
    ITEMS ||--o{ VAULT_SECRET_VERSIONS : "append-only secret history"
    ITEMS ||--o{ VAULT_FILES : "1:N files"

    CIRCLES {
        text name PK
        text description
        boolean auto_co_own
        text created_by
        timestamptz created_at
        timestamptz archived_at
    }
    CIRCLE_MEMBERS {
        text circle PK
        text member PK
        text role "owner | write | read"
        text invited_by
        timestamptz joined_at
    }
    ITEM_MEMBERS {
        uuid item_id PK
        text member PK
        text role "owner | write | read"
        int from_version
        int from_secret_version
        text added_by
        timestamptz added_at
    }
    ITEM_CIRCLES {
        uuid item_id PK
        text circle PK
        text access "write | read"
        int from_version
        int from_secret_version
        text added_by
        timestamptz added_at
    }
```

### 2.1 Four ACL Tables (Zero Superuser DDL)

#### `context.circles`
```sql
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
  archived_at TIMESTAMPTZ
);
```
- **Namespace collision guard (`BEFORE INSERT` trigger):** Rejects any circle `name` that matches an existing PostgreSQL role (`EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = NEW.name)`). This prevents a user (`bob`) from creating a circle named `alice` to hijack `alice`'s personal `space = 'alice'` namespace or collide with her `(space, external_key)` entries.
- **No hard `DELETE`:** App roles receive `SELECT, INSERT, UPDATE` only. Archiving sets `archived_at = now()`; archived circles immediately stop granting item access via `item_circles` while remaining readable in `context.circles` / `context.circle_members` / `context.audit_log` for historical inspection (and unarchivable by a circle `owner`).

#### `context.circle_members`
```sql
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
```
- **`member` existence check (`BEFORE INSERT` trigger):** Verifies `EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = NEW.member)` so typos fail immediately (`23514` / `invalid_input`) instead of creating phantom ACL entries. (Checks `pg_roles` without requiring `rolcanlogin` so transactional SQL tests with `NOLOGIN` test roles work identically to production.)

#### `context.item_members`
```sql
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
```
- Supports **personal ownership** (1 `owner`), **joint multi-user ownership** (N `owner`s, e.g. `alice` + `bob` on `home` documents), and **direct per-user `write` / `read` shares** on any document without creating a circle.
- `from_version` and `from_secret_version` are stamped automatically on `INSERT` (see Section 2.4) and are immutable on `UPDATE`.

#### `context.item_circles`
```sql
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
```
- Links a document to 0, 1, or many circles. `access` acts as a per-document ceiling for that circle (`'read'` caps even circle `owner`s and `write`rs to read-only through that link; direct `item_members` grants are unaffected).

---

### 2.2 Iron Ownership Rules (Identical for Circles and Documents, DB-Enforced)

Every rule below is enforced inside PostgreSQL RLS + `SECURITY DEFINER` triggers -- so direct `psql`, MCP, and background workers are bound by the exact same invariants:

1. **Creator becomes `owner`:**
   - Creating a circle (`INSERT INTO context.circles`) triggers an `AFTER INSERT` `SECURITY DEFINER` trigger that inserts `(NEW.name, NEW.created_by, 'owner', NEW.created_by)` into `context.circle_members`.
   - Creating an item (`INSERT INTO context.items`) triggers an `AFTER INSERT` `SECURITY DEFINER` trigger that:
     1. Inserts `(NEW.id, NEW.created_by, 'owner', 1, 1, NEW.created_by, NEW.created_at)` into `context.item_members`.
     2. If `NEW.space` matches an active `context.circles` row, inserts `(NEW.id, NEW.space, 'write', 1, 1, NEW.created_by, NEW.created_at)` into `context.item_circles`.
     3. If that circle has `auto_co_own = TRUE`, stamps all **current** `owner`s of that circle into `context.item_members` as `'owner'` (`from_version = 1, from_secret_version = 1`, `ON CONFLICT DO NOTHING`) for true joint ownership.
   - Similarly, explicitly linking an existing item to an active circle with `auto_co_own = TRUE` and `access = 'write'` stamps that circle's **current** `owner`s into `context.item_members` as `'owner'` at the item's current `(from_version, from_secret_version)` (`ON CONFLICT (item_id, member) DO UPDATE SET role = 'owner' WHERE item_members.role <> 'owner'`). Linking with `access = 'read'` does **not** trigger `auto_co_own` (so an owner can share a personal doc read-only into `home` without handing over ownership). Adding a new `owner` to an `auto_co_own` circle later is **not** retroactive on older documents (though the new circle owner still gets `write` access via `circle_members` immediately).
2. **Self-deassign ONLY for `owner`:**
   - **No `owner` can demote or remove another `owner`** -- neither on a circle (`context.circle_members`) nor on a document (`context.item_members`).
   - Enforced by BOTH RLS (`USING` rejects `OLD.role = 'owner' AND OLD.member <> current_user`) AND a `BEFORE UPDATE OR DELETE` trigger raising `ERRCODE = '42501'` with a distinct detail tag (`cannot_modify_co_owner`) so the MCP layer maps it to `McpErrorCode::CannotModifyCoOwner`.
   - An `owner` may only voluntarily demote (`UPDATE SET role = 'write' | 'read'`) or remove (`DELETE`) **themselves**.
3. **Last-owner protection (race-free under `READ COMMITTED`):**
   - A `BEFORE UPDATE OR DELETE` `SECURITY DEFINER` trigger prevents demoting or deleting the **last** `owner` of any circle or document -- so no circle or document can ever be orphaned.
   - **Concurrency serialization:** Before counting remaining owners, the trigger acquires a row lock on the parent row (`SELECT 1 FROM context.circles WHERE name = OLD.circle FOR UPDATE` or `SELECT 1 FROM context.items WHERE id = OLD.item_id FOR UPDATE`). This prevents two concurrent co-owners under PostgreSQL `READ COMMITTED` from both seeing `owner_count = 2` and simultaneously self-removing to leave `0` owners. Raises `ERRCODE = 'P0001'` / `check_violation` with detail tag `last_owner_protected` -> `McpErrorCode::LastOwnerProtected`.
4. **Owner privileges vs `write` vs `read`:**
   - Any `owner` can invite, change the role of (including promoting to `owner`), or remove any `write` or `read` member.
   - Any member (`read`, `write`, or `owner` if not last) can voluntarily leave a circle or remove themselves from `item_members`.
   - **Document capability matrix:**

| Operation | `owner` (3) | `write` (2) | `read` (1) | None (0) |
| --- | :---: | :---: | :---: | :---: |
| `SELECT` item, `search`, `item_versions` (post-share) | Yes | Yes | Yes | No |
| `SELECT` `vault.files`, `vault.secrets`, `vault.secret_versions` (if role has `vault` `USAGE`) | Yes | Yes | Yes | No |
| `UPDATE` item content (`title`, `body`, `tags`, `starts_on`, `ends_on`, `external_key`) | Yes | Yes | **No (`42501`)** | No |
| `INSERT`/`UPDATE` `vault.secrets`, `vault.files` (upload / replace / archive file) | Yes | Yes | **No (`42501`)** | No |
| `UPDATE` item `archived_at` (soft-archive / restore item) | Yes | **No (`42501`)** | **No** | No |
| `UPDATE` item `space` (`move_item_space`) | Yes | **No (`42501`)** | **No** | No |
| Manage `item_members` (`add` / `set_role` / `remove` non-owners) | Yes | **No** | **No** | No |
| Link / adjust / unlink `item_circles` | Yes* | **No** | **No** | No |
| Self-leave `item_members` | Yes (if not last) | Yes | Yes | No |

*\*Note on `item_circles`:*
- **`INSERT` (`link_circle`)** requires **document `owner`** (`my_item_access = 3`) **AND** active circle `write`/`owner` membership (`my_circle_access(circle) >= 2`), preventing non-members or read-only circle members from injecting items into someone else's circle.
- **`UPDATE` (`set_circle_access`)** requires **document `owner`** (`my_item_access = 3`).
- **`DELETE` (`unlink_circle`)** is allowed for **either** a **document `owner`** (even if they already left that circle) **or** an active **circle `owner`** (allowing circle curation without ever touching `item_members` or causing data loss for document owners).

---

### 2.3 Effective Access & Revocation Safety

#### Effective Access Formula
For any item `I` and acting user `U = context.acting_role()`:

```
role_rank('owner') = 3
role_rank('write') = 2
role_rank('read')  = 1
role_rank(other)   = 0

effective_access(I, U) = GREATEST(
  COALESCE(role_rank(item_members[I, U].role), 0),
  COALESCE(MAX over all active circles C linked in item_circles[I, C] where U in circle_members[C] of:
             LEAST(role_rank(circle_members[C, U].role), role_rank(item_circles[I, C].access))),
           0)
)
```

Key properties:
- A direct `owner` (`3`) or `write` (`2`) grant is never downgraded by a `'read'`-capped circle link (`GREATEST`).
- A circle link with `access = 'read'` caps even a circle `owner` to `1` (`LEAST(3, 1) = 1`).
- A circle link with `access = 'write'` gives a circle `owner` at most `2` (`LEAST(3, 2) = 2`) -- document ownership comes strictly from `item_members` (including `auto_co_own` stamping), never implicitly from circle ownership.
- Archiving a circle (`circles.archived_at IS NOT NULL`) immediately excludes it from `effective_access`.

#### Zero-Orphan Revocation Semantics, Space Reassignment & Canonical Lock Ordering
When user `U` is removed from (or leaves) circle `C` (`DELETE FROM context.circle_members WHERE circle = C AND member = U`):
1. **`item_members` is NEVER modified.** `U` keeps 100% of their personal docs and jointly-owned docs (e.g., if `bob` left `family`, he still co-owns every `home` doc and owns every personal `bob` doc).
2. **Auto-detach personal-only circle links (`AFTER DELETE` trigger on `context.circle_members`):**
   - Locks all candidate items linked to `C` with no remaining circle-member owner in canonical order (`ORDER BY item_id ASC FOR UPDATE`), then `DELETE`s those `item_circles` rows (recording `change_reason = 'Auto-detached after sole owner left circle'` in `context.audit_log`).
   - **Why auto-detach ONLY zero-remaining-owner links?** Prevents silent privacy leaks after `U` leaves `C` while preserving every doc jointly owned with someone still in `C`, with zero data loss for `U` (who keeps `owner` in `item_members`).
   - `manage_circle(action = "remove_member" | "leave")` returns `detached_item_count`.
3. **Reassigning stale `context.items.space` on `unlink_circle` or auto-detach (`AFTER DELETE` trigger on `context.item_circles`):**
   - Whenever `DELETE` on `context.item_circles` removes `(OLD.item_id, OLD.circle)` and the item's `context.items.space = OLD.circle` (excluding deletes already triggered by an explicit `UPDATE context.items SET space = ...`):
     - Reassign `context.items.space` to: (a) the alphabetically first remaining active linked circle in `context.item_circles`, or (b) the personal namespace of a remaining `owner` in `context.item_members` (preferring `created_by` if still an `owner`, else alphabetically first `owner`).
     - This prevents detached items from lingering in `context.catalog` / `search(p_space)` under the old circle or squatting on `idx_items_external_key(old_circle, external_key)`.
     - **Rare `external_key` collision guard:** If `item.external_key IS NOT NULL` and an active item already holds `(v_new_space, item.external_key)`, disambiguate cleanly to `left(item.external_key, 175) || ':detached:' || left(item.id::text, 8)` before updating `space`.
4. **Canonical Lock Ordering (Deadlock-Free):**
   - Every trigger and multi-table transaction MUST acquire row locks in strict canonical order:
     **`context.circles` (by `name ASC`) -> `context.items` (by `id ASC`) -> ACL join tables (`circle_members` -> `item_members` -> `item_circles`)**.
   - Specifically: `circle_members` `BEFORE UPDATE/DELETE` locks `context.circles (name) FOR UPDATE` before `AFTER DELETE` locks affected `context.items (ORDER BY id ASC) FOR UPDATE`; `item_circles` `BEFORE INSERT` locks `context.circles (circle) FOR SHARE` BEFORE `context.items (item_id) FOR SHARE`; `item_members` `BEFORE UPDATE/DELETE` locks `context.items (item_id) FOR UPDATE` only. Zero lock-order inversion anywhere.

---

### 2.4 History Privacy (`from_version` & `from_secret_version`) & Zero-Leak Audit

Sharing an existing document must NEVER leak pre-share drafts, pre-share diffs (`old_data`), or pre-share secret snapshots (`vault.secret_versions`).

#### Stamping Cutoffs at Share Time
A `BEFORE INSERT` `SECURITY DEFINER` trigger on BOTH `context.item_members` and `context.item_circles` (attached in Migration 07 **after** the backfill `INSERT`s complete -- so there is **zero** GUC/bypass branch in trigger code!):
1. On `item_circles`, locks `context.circles WHERE name = NEW.circle FOR SHARE` first (canonical lock order!), then locks `context.items WHERE id = NEW.item_id FOR SHARE` and stamps `NEW.from_version := item.version`.
2. Checks `vault.secrets WHERE item_id = NEW.item_id`:
   - If a secret row already exists at `s.version`, stamps `NEW.from_secret_version := s.version + 1` (so the newly added user can read the **current** secret via `vault.secrets`, but CANNOT see earlier pre-share versions OR the pre-share `change_reason`/`changed_fields` of `s.version` in `vault.secret_versions`; any post-share update `s.version + 1` becomes visible in `vault.secret_versions`).
   - If no secret exists yet, stamps `NEW.from_secret_version := 1` (so the first secret written after sharing is visible in `vault.secret_versions`).
3. Forces `NEW.added_by := context.acting_role()` and `NEW.added_at := now()`.
4. On `UPDATE`, keeps `from_version`, `from_secret_version`, `added_by`, and `added_at` immutable (and on `item_circles`, also keeps `item_id` and `circle` immutable; on `item_members`, also keeps `item_id` and `member` immutable).

#### Effective Cutoffs for User `U` on Item `I`
Computed strictly for `context.acting_role()` inside `SECURITY DEFINER` helpers (never accepting a caller-supplied user parameter):
- `context.my_item_from_version(p_item_id UUID) RETURNS INTEGER`:
  `MIN(from_version)` across `item_members` for `(p_item_id, U)` and all active `item_circles` for `p_item_id` where `U in circle_members`. Returns `NULL` if user has no access.
- `context.my_secret_from_version(p_item_id UUID) RETURNS INTEGER`:
  `MIN(from_secret_version)` across the same active grants.
- `context.my_item_added_at(p_item_id UUID) RETURNS TIMESTAMPTZ`:
  `MIN(added_at)` across the same active grants (used to hide pre-share file/ACL audit events).

#### Closing the `v(from_version).old_data` Pre-Share Diff Leak
Suppose `alice` drafts `v1..v4` privately, edits `v4 -> v5` (so `audit_log` row for `v5` stores `old_data = {"body": "<v4 private draft>"}`), and then shares `v5` with `bob` (`from_version = 5`).
If `context.audit_log` RLS naively allowed `item_version >= from_version`, then direct `psql` `SELECT old_data FROM context.audit_log WHERE item_version = 5` would expose `v4`'s private draft!

**Airtight `context.audit_log` `SELECT` RLS policy:**
```sql
CREATE POLICY rls_audit_log_select ON context.audit_log
  FOR SELECT
  USING (
    CASE
      -- Circle-level audit rows (item_id IS NULL, space holds circle name)
      WHEN table_name IN ('context.circles', 'context.circle_members') THEN
        context.my_circle_member_exists(space)

      -- Item content revisions: prevent leaking pre-share old_data on the share boundary version!
      WHEN table_name = 'context.items' THEN
        context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR item_version > context.my_item_from_version(item_id)
          OR (
            item_version = context.my_item_from_version(item_id)
            AND (old_data IS NULL OR COALESCE((old_data->>'redacted')::boolean, FALSE) = TRUE)
          )
        )

      -- Vault secrets audit (key names only; never values): requires vault USAGE + post-share secret version
      WHEN table_name = 'vault.secrets' THEN
        pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
        AND context.my_item_access(item_id) >= 1
        AND (
          context.my_secret_from_version(item_id) = 1
          OR COALESCE(item_version, 0) >= context.my_secret_from_version(item_id)
          OR (action = 'READ' AND changed_at >= context.my_item_added_at(item_id))
        )

      -- Vault files audit (metadata only; never bytes): requires vault USAGE + post-share timestamp
      WHEN table_name = 'vault.files' THEN
        pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
        AND context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR changed_at >= context.my_item_added_at(item_id)
        )

      -- Item ACL audit (item_members / item_circles): visible to item readers from their join time onward
      WHEN table_name IN ('context.item_members', 'context.item_circles') THEN
        context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR changed_at >= context.my_item_added_at(item_id)
        )

      ELSE FALSE
    END
  );
```
Trace all four cases:
1. **Original owner (`from_version = 1`):** sees full history `v1..vN` and all file/secret/ACL audit rows.
2. **Newly shared user (`from_version = 5`, unredacted `v5.old_data`):** reads current `v5` cleanly in `context.items`, sees **zero** `v1..v5` pre-share `old_data` in `context.audit_log`, and sees all post-share revisions `v6+` in both `context.audit_log` and `context.item_versions`.
3. **Space move (`v6` with `old_data = {"space": "alice", "redacted": true}`, `from_version = 6`):** sees `v6` in `context.audit_log` and `context.item_versions` with zero pre-share leak (preserving existing `tests/02_versioning_and_audit.sql` behavior 100%).
4. **Revoked user:** `my_item_access(item_id)` drops to `0`, immediately hiding all `context.items`, `vault.*`, and `context.audit_log` rows for that item.

#### Schema Updates to `context.audit_log`
- `ALTER TABLE context.audit_log ALTER COLUMN item_id DROP NOT NULL;`
- Extend `table_name` CHECK constraint to:
  `('context.items', 'vault.secrets', 'vault.files', 'context.circles', 'context.circle_members', 'context.item_members', 'context.item_circles')`.
- Add CHECK constraint:
  `(table_name IN ('context.circles', 'context.circle_members') AND item_id IS NULL) OR (table_name NOT IN ('context.circles', 'context.circle_members') AND item_id IS NOT NULL)`.
- Add `SECURITY DEFINER` audit triggers on `context.circles`, `context.circle_members`, `context.item_members`, and `context.item_circles` (logging `INSERT`, `UPDATE`, `DELETE`, skipping redundant automatic creator-bootstrap rows when `pg_trigger_depth() > 1` except for auto-detach on circle member removal which logs explicitly!). Never logs secrets or file bytes.
- Update `context.recent_changes` view title fallback to `COALESCE(i.title, a.new_data->>'title', a.old_data->>'title', 'circle:' || a.space)`.

---

## 3. PostgreSQL 18 RLS & Trigger Architecture (Recursion-Free & Oracle-Free)

### 3.1 Avoiding RLS Infinite Recursion & Cross-User Oracles

PostgreSQL raises `42P17` if RLS policies on `context.items` and `context.item_members` mutually query each other under invoker rights. We eliminate recursion completely with `STABLE SECURITY DEFINER` helper functions (`SET search_path = pg_catalog, context`):

- **Internal-only helpers (`REVOKE ALL FROM PUBLIC`  --  NEVER granted to app roles!):**
  - `context._item_access_for_role(p_item_id UUID, p_role TEXT) RETURNS SMALLINT`
  - `context._circle_access_for_role(p_circle TEXT, p_role TEXT) RETURNS SMALLINT`
  - Keeping the `p_role`-parameterized helpers non-callable by app roles eliminates any cross-user existence/access oracle (e.g. `bob` cannot probe whether `alice` owns a UUID).
- **Callable helpers (`GRANT EXECUTE` to app roles; always evaluate strictly for `context.acting_role()`):**
  - `context.my_item_access(p_item_id UUID) RETURNS SMALLINT` (`3=owner, 2=write, 1=read, 0=none`)
  - `context.my_item_access_name(p_item_id UUID) RETURNS TEXT` (`'owner' | 'write' | 'read' | NULL`)
  - `context.my_item_from_version(p_item_id UUID) RETURNS INTEGER`
  - `context.my_secret_from_version(p_item_id UUID) RETURNS INTEGER`
  - `context.my_item_added_at(p_item_id UUID) RETURNS TIMESTAMPTZ`
  - `context.my_circle_access(p_circle TEXT) RETURNS SMALLINT` (active circles only: `archived_at IS NULL`)
  - `context.my_circle_role(p_circle TEXT) RETURNS TEXT` (active circles only)
  - `context.my_circle_member_exists(p_circle TEXT) RETURNS BOOLEAN` (includes archived circles for `SELECT` on circle metadata & audit)
  - `context.item_current_space(p_item_id UUID) RETURNS TEXT` (gates strictly on `context._item_access_for_role(p_item_id, context.acting_role()) >= 1`; returns `NULL` if unauthorized -> zero cross-user space oracle!)

### 3.2 Solving the `INSERT ... RETURNING` RLS Ordering Trap & Exact ACL Table Policies

In PostgreSQL 18, `INSERT INTO context.items (...) RETURNING ...` evaluates BOTH `INSERT WITH CHECK` **and** `SELECT USING` policies (`WCO_RLS_INSERT_CHECK`) **before** `AFTER INSERT` triggers execute (`ExecARInsertTriggers`), and before `CommandCounterIncrement()` makes the new row visible to subqueries.

Because `trg_items_after_insert_acl` runs `AFTER INSERT` (so `item_members.item_id` remains a standard non-deferred FK compatible with `ON CONFLICT DO UPDATE`), we use an internal `acl_ready BOOLEAN` column on `context.items` and `context.circles`:
- `BEFORE INSERT` forces `NEW.acl_ready := FALSE`; `BEFORE UPDATE` keeps `NEW.acl_ready := OLD.acl_ready` for all direct user updates (`pg_trigger_depth() = 1`), so no user can ever forge `acl_ready = FALSE`.
- `AFTER INSERT` inserts the creator as `owner` into `item_members` / `circle_members` and immediately flips `acl_ready = TRUE` (stripped from `v_internal` so it causes zero version bump and zero audit row).
- Every committed row ALWAYS has `acl_ready = TRUE`, eliminating any callable bootstrap helper function, any existence oracle, and any post-leave ghost access!

```sql
-- context.items policies (per-command, zero recursion, zero oracle, safe INSERT ... RETURNING):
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
      -- Non-owner writers may edit body/tags on a directly-shared personal doc without changing `space`;
      -- `BEFORE UPDATE` trigger guarantees only a document `owner` can modify `space` itself.
      OR space = context.item_current_space(id)
    )
  );
```
- **Why `space = context.item_current_space(id)`?** Suppose `alice` owns a personal doc (`space = 'alice'`) and shares it directly with `bob` (`item_members(id, 'bob', 'write')`). When `bob` edits `body` (`space` stays `'alice'`), `bob` is neither `'alice'` nor in a circle `'alice'`. Using the caller-gated `SECURITY DEFINER` helper `context.item_current_space(id)` avoids policy self-recursion and leaks `NULL` to unauthorized callers while keeping `space` mutations strictly gated to document `owner`s.
- Meanwhile, in `BEFORE UPDATE` trigger `trg_items_before_write()`:
  - If `NEW.space IS DISTINCT FROM OLD.space`: requires `context.my_item_access(OLD.id) = 3` (document `owner`!), else `RAISE EXCEPTION ... USING ERRCODE = '42501', DETAIL = 'owner_access_required'`.
  - If `NEW.archived_at IS DISTINCT FROM OLD.archived_at`: requires `context.my_item_access(OLD.id) = 3` (document `owner`!), else `RAISE EXCEPTION ... USING ERRCODE = '42501', DETAIL = 'owner_access_required'`.
- And why is `(NOT acl_ready AND created_by = current_user)` 100% safe after `INSERT`?
  Because `AFTER INSERT` immediately flips `acl_ready = TRUE` within the same statement, and `BEFORE UPDATE` prevents any user from setting `acl_ready = FALSE`. If `alice` later adds `bob` as co-owner and voluntarily self-deassigns, `acl_ready` is `TRUE`, so `alice` immediately loses all access with zero ghost leak and zero callable oracle function!

#### Exact Per-Command RLS Policies for the 4 ACL Tables
```sql
-- 1. context.circles (NO DELETE grant; soft-archive only)
CREATE POLICY rls_circles_select ON context.circles
  FOR SELECT USING (context.my_circle_member_exists(name) OR (NOT acl_ready AND created_by = current_user));
CREATE POLICY rls_circles_insert ON context.circles
  FOR INSERT WITH CHECK (created_by = current_user);
CREATE POLICY rls_circles_update ON context.circles
  FOR UPDATE USING (context.my_circle_access_any(name) = 3)
  WITH CHECK (context.my_circle_access_any(name) = 3);

-- 2. context.circle_members (anti-self-promotion + co-owner protection + last-owner trigger)
CREATE POLICY rls_circle_members_select ON context.circle_members
  FOR SELECT USING (context.my_circle_member_exists(circle));
CREATE POLICY rls_circle_members_insert ON context.circle_members
  FOR INSERT WITH CHECK (context.my_circle_access(circle) = 3); -- active circle owner ONLY
CREATE POLICY rls_circle_members_update ON context.circle_members
  FOR UPDATE
  USING (
    (context.my_circle_access(circle) = 3 AND role <> 'owner')
    OR (member = current_user AND role = 'owner' AND context.my_circle_access(circle) = 3)
  )
  WITH CHECK (role IN ('owner', 'write', 'read'));
  -- Note: non-owners NEVER pass USING (so read/write members can NEVER self-promote via UPDATE);
  -- BEFORE UPDATE enforces immutability of (circle, member, joined_at), blocks modifying co-owners,
  -- and locks context.circles FOR UPDATE to block demoting the last owner.
CREATE POLICY rls_circle_members_delete ON context.circle_members
  FOR DELETE
  USING (
    (context.my_circle_access(circle) = 3 AND role <> 'owner')
    OR member = current_user
  );
  -- Note: BEFORE DELETE locks context.circles FOR UPDATE and blocks removing the last owner.

-- 3. context.item_members (identical Iron Ownership Rules for documents)
CREATE POLICY rls_item_members_select ON context.item_members
  FOR SELECT USING (context.my_item_access(item_id) >= 1);
CREATE POLICY rls_item_members_insert ON context.item_members
  FOR INSERT WITH CHECK (context.my_item_access(item_id) = 3);
CREATE POLICY rls_item_members_update ON context.item_members
  FOR UPDATE
  USING (
    (context.my_item_access(item_id) = 3 AND role <> 'owner')
    OR (member = current_user AND role = 'owner' AND context.my_item_access(item_id) = 3)
  )
  WITH CHECK (role IN ('owner', 'write', 'read'));
  -- Note: BEFORE UPDATE enforces immutability of (item_id, member, from_version, from_secret_version,
  -- added_by, added_at), blocks modifying co-owners, and locks context.items FOR UPDATE for last-owner guard.
CREATE POLICY rls_item_members_delete ON context.item_members
  FOR DELETE
  USING (
    (context.my_item_access(item_id) = 3 AND role <> 'owner')
    OR member = current_user
  );
  -- Note: BEFORE DELETE locks context.items FOR UPDATE and blocks removing the last owner.

-- 4. context.item_circles (doc owner + active circle write/owner on INSERT; immutable circle on UPDATE)
CREATE POLICY rls_item_circles_select ON context.item_circles
  FOR SELECT USING (context.my_item_access(item_id) >= 1);
CREATE POLICY rls_item_circles_insert ON context.item_circles
  FOR INSERT WITH CHECK (
    context.my_item_access(item_id) = 3
    AND context.my_circle_access(circle) >= 2
  );
CREATE POLICY rls_item_circles_update ON context.item_circles
  FOR UPDATE USING (context.my_item_access(item_id) = 3)
  WITH CHECK (context.my_item_access(item_id) = 3);
  -- Note: BEFORE UPDATE forces NEW.item_id := OLD.item_id, NEW.circle := OLD.circle,
  -- NEW.from_version := OLD.from_version, NEW.from_secret_version := OLD.from_secret_version,
  -- NEW.added_by := OLD.added_by, NEW.added_at := OLD.added_at (only `access` is mutable).
CREATE POLICY rls_item_circles_delete ON context.item_circles
  FOR DELETE USING (
    context.my_item_access(item_id) = 3
    OR context.my_circle_access(circle) = 3
  );
```

### 3.3 Split Vault RLS Policies & `vault.log_secret_read`

```sql
-- vault.secrets: read-only users can SELECT, NEVER INSERT/UPDATE
CREATE POLICY rls_vault_secrets_select ON vault.secrets
  FOR SELECT USING (context.my_item_access(item_id) >= 1);
CREATE POLICY rls_vault_secrets_insert ON vault.secrets
  FOR INSERT WITH CHECK (context.my_item_access(item_id) >= 2);
CREATE POLICY rls_vault_secrets_update ON vault.secrets
  FOR UPDATE USING (context.my_item_access(item_id) >= 2)
  WITH CHECK (context.my_item_access(item_id) >= 2);

-- vault.files: read-only users can SELECT (and vault.active_files inherits this), NEVER INSERT/UPDATE
CREATE POLICY rls_vault_files_select ON vault.files
  FOR SELECT USING (context.my_item_access(item_id) >= 1);
CREATE POLICY rls_vault_files_insert ON vault.files
  FOR INSERT WITH CHECK (context.my_item_access(item_id) >= 2);
CREATE POLICY rls_vault_files_update ON vault.files
  FOR UPDATE USING (context.my_item_access(item_id) >= 2)
  WITH CHECK (context.my_item_access(item_id) >= 2);

-- vault.secret_versions: append-only SELECT-only; respects both item access and from_secret_version!
CREATE POLICY rls_vault_secret_versions_select ON vault.secret_versions
  FOR SELECT
  USING (
    pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 1
    AND version >= context.my_secret_from_version(item_id)
  );
```

**Updated `vault.log_secret_read(p_item_id UUID, p_version INTEGER, p_space TEXT, p_keys TEXT[])`:**
- Runs `SECURITY DEFINER SET search_path = pg_catalog, context, vault`.
- Resolves `v_caller := context.acting_role()` (never `current_user`, which is `context` inside `SECURITY DEFINER`).
- Verifies:
  1. `pg_catalog.has_schema_privilege(v_caller, 'vault', 'USAGE')`
  2. `context._item_access_for_role(p_item_id, v_caller) >= 1`
  3. `p_space IS NOT NULL` and **either**:
     - Reading the current secret: `EXISTS (SELECT 1 FROM context.items i JOIN vault.secrets s ON s.item_id = i.id WHERE i.id = p_item_id AND s.version = p_version AND i.space = p_space)`, **or**
     - Reading a visible historical snapshot: `EXISTS (SELECT 1 FROM vault.secret_versions sv WHERE sv.item_id = p_item_id AND sv.version = p_version AND sv.space = p_space AND sv.version >= context._secret_from_version_for_role(p_item_id, v_caller))`.
     This guarantees a shared reader cannot forge `READ` audit entries for pre-share secret versions or arbitrary `p_space` values!
- Raises `42501` if any check fails; otherwise inserts the key-names-only `action = 'READ'` row into `context.audit_log`.

### 3.4 `context.items.space` Transition Sync (`move_item_space` & Direct `psql`)

When an owner runs `UPDATE context.items SET space = <new_space> WHERE id = <id>`:
1. `BEFORE UPDATE` (`trg_items_before_write`):
   - Verifies `context.my_item_access(OLD.id) = 3` (owner required).
   - Verifies `NEW.space = current_user OR context.my_circle_access(NEW.space) >= 2`.
2. `AFTER UPDATE` (`trg_audit_items`):
   - Dynamically checks `EXISTS (SELECT 1 FROM context.circles c WHERE c.name = NEW.space)` instead of hardcoded `('family', 'parents')`!
   - Moving into a circle -> redacts `old_data` (`{"space": OLD.space, "redacted": true}`); moving to a personal space -> redacts `new_data` (`{"space": NEW.space, "redacted": true}`).
3. `AFTER UPDATE` (`trg_items_after_space_change`, `SECURITY DEFINER`):
   - If `OLD.space` is a circle in `item_circles` for `NEW.id`, deletes `(NEW.id, OLD.space)` from `item_circles`.
   - If `NEW.space` is an active circle, inserts `(NEW.id, NEW.space, 'write', NEW.version, next_secret_ver)` into `item_circles` (`ON CONFLICT DO NOTHING`), and if `auto_co_own = TRUE`, stamps current owners of `NEW.space` into `item_members` as `'owner'` (at `NEW.version`, `next_secret_ver`, `ON CONFLICT (item_id, member) DO UPDATE SET role = 'owner' WHERE item_members.role <> 'owner'`).
   - Note: `OLD`'s existing owners in `item_members` are **never** removed by a space move.

---

## 4. Backwards Compatibility & Zero-Downtime Migration (`20261213000007_circles_and_item_acl.sql`)

### 4.1 What Stays Unchanged
- `context.items.space` stays `NOT NULL` with `idx_items_external_key (space, external_key) WHERE external_key IS NOT NULL AND archived_at IS NULL`.
- `src/sources/sync.rs` (IMAP email sync) continues inserting `space = owner_role` under `SET LOCAL ROLE <owner_role>` with **zero SQL changes** -- `AFTER INSERT` automatically stamps `item_members(id, owner_role, 'owner', 1, 1)`.
- `context.whoami()` keeps its exact return signature `(db_user TEXT, allowed_spaces TEXT[], can_access_vault BOOLEAN)`, now computing `allowed_spaces` as `ARRAY[current_user] || active circles from context.circle_members` (sorted & deduplicated). `src/db.rs` `boot_self_check` and `src/doctor.rs` continue working unchanged!
- `context.search(...)` keeps its exact signature and enhances `p_space` filtering to match **`i.space = p_space OR EXISTS (SELECT 1 FROM context.item_circles ic WHERE ic.item_id = i.id AND ic.circle = p_space)`**, so searching by circle name finds multi-circle linked documents too!
- `lifecontext_mcp` proxy role keeps **zero** grants on `context.*` and `vault.*`; per-user roles keep **zero** grants on `mcp.*` and `ingest.*`.

### 4.2 Generic, Deterministic Two-Pass Backfill Algorithm (Zero Hardcoded Usernames, Zero GUC Bypass)

Inside `migrations/20261213000007_circles_and_item_acl.sql` (wrapped in a single transaction by `sqlx` migrate), create the 4 tables first **without** attaching the `BEFORE INSERT` share-stamping triggers yet, execute the backfill below, assert zero orphans, and **then** attach all triggers and swap the RLS policies cleanly (so zero bypass GUC exists anywhere in trigger code):

1. **Discover existing `space_<name>` roles** from `pg_catalog.pg_roles` + `pg_catalog.pg_auth_members`, excluding system/proxy roles (`postgres`, `context`, `lifecontext_mcp`, `space_%`).
2. **Pass 1  --  Personal namespaces & `auto_co_own = TRUE` shared circles FIRST:**
   - **Personal namespace** (`EXISTS (SELECT 1 FROM pg_catalog.pg_roles u WHERE u.rolname = space_name)`):
     - No `context.circles` row created.
     - For every row in `context.items` (active AND archived) with `i.space = space_name`:
       insert `item_members(i.id, space_name, 'owner', 1, 1, i.created_by, i.created_at) ON CONFLICT DO NOTHING`.
   - **`auto_co_own = TRUE` shared circles** (`space_name IN ('home', 'parents')`, ordered strictly BEFORE Pass 2 via `ORDER BY (space_name IN ('home', 'parents')) DESC, space_name ASC` so `'family' < 'home'` never evaluates before `home` is populated!):
     - Insert `context.circles(name, description, auto_co_own = TRUE, created_by)`.
     - Every member of `space_<name>` gets `'owner'` in `context.circle_members`.
3. **Pass 2  --  Remaining (`auto_co_own = FALSE`) shared circles (e.g. `family`):**
   - Insert `context.circles(name, description, auto_co_own = FALSE, created_by)`.
   - Backfill `context.circle_members(circle, member, role, invited_by)`:
     - If an `auto_co_own = TRUE` circle (populated in Pass 1!) exists whose members are a non-empty strict subset of this circle's members -> those members get `'owner'`, remaining members get `'write'`.
     - Else if some (but not all) members have `has_schema_privilege(member, 'vault', 'USAGE')` -> vault-enabled members get `'owner'`, non-vault members (e.g. `kid_novault`) get `'write'`.
     - Else -> all members get `'owner'`.
   - **Verification across environments:**
     - **Multi-circle household (`home` + `family`):** Pass 1 populates `home` (`alice=owner, bob=owner`); Pass 2 sees `home subset of family` -> `family` gets `alice=owner, bob=owner, carol=write, dave=write`; personal namespaces `alice`, `bob`, `carol`, `dave` stay circle-free with personal ownership!
     - **Reference `docs/roles.sql` (`alice`, `bob` in `space_family`):** `family` -> `alice=owner, bob=owner`.
     - **Tests (`t_alice`, `t_bob` + `t_kid_novault`):** `t_family` -> `t_alice=owner, t_bob=owner, t_kid_novault=write`.
     - **Fresh DB (no `space_*` roles yet):** 0-row no-op.
4. **Pass 3  --  Backfill `context.item_circles` & `context.item_members` for all shared-circle items** (active AND archived):
   - Compute **history-safe cutoffs** so previously moved items NEVER expose pre-share history:
     - `v_from_ver := COALESCE((SELECT MIN(a.item_version) FROM context.audit_log a WHERE a.item_id = i.id AND a.table_name = 'context.items' AND a.space = i.space AND a.item_version IS NOT NULL), i.version)`
     - `v_from_sec_ver := COALESCE((SELECT MIN(sv.version) FROM vault.secret_versions sv WHERE sv.item_id = i.id AND sv.space = i.space), COALESCE((SELECT s.version + 1 FROM vault.secrets s WHERE s.item_id = i.id), 1))`
   - Insert `item_circles(i.id, circle_name, 'write', v_from_ver, v_from_sec_ver, i.created_by, i.created_at) ON CONFLICT DO NOTHING`.
   - Stamp `item_members` `owner`s:
     - If `auto_co_own = TRUE`: insert every `owner` of `circle_name` into `item_members` as `'owner'` (creator gets `(1, 1)`; other co-owners get `(v_from_ver, v_from_sec_ver)`).
     - If `auto_co_own = FALSE`: if `i.created_by` is a valid non-system role in `pg_roles`, insert `(i.id, i.created_by, 'owner', 1, 1)`; otherwise (e.g. legacy `postgres`/`context` seed) insert all `owner`s of `circle_name` as `'owner'`.
5. **Orphan guard assertion (before attaching triggers & swapping RLS):**
   ```sql
   DO $$
   DECLARE v_orphans BIGINT;
   BEGIN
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
   ```
6. **Attach all `BEFORE`/`AFTER` ACL & audit triggers, drop old `space_*` RLS policies, and install new ACL RLS policies** atomically in the same transaction. Existing `space_*` roles are left untouched (zero disruption; can be dropped in a later cleanup once production is verified).

### 4.3 Updated Grants (`docs/roles.sql` & Production Deploy Step)
Add for app roles (`alice, bob` in `docs/roles.sql`, and all login app roles in existing deployments):
```sql
GRANT SELECT, INSERT, UPDATE ON context.circles TO alice, bob;
GRANT SELECT, INSERT, UPDATE, DELETE ON
  context.circle_members,
  context.item_members,
  context.item_circles
TO alice, bob;
GRANT EXECUTE ON FUNCTION
  context.my_item_access(UUID),
  context.my_item_access_name(UUID),
  context.my_item_from_version(UUID),
  context.my_secret_from_version(UUID),
  context.my_item_added_at(UUID),
  context.my_circle_access(TEXT),
  context.my_circle_access_any(TEXT),
  context.my_circle_role(TEXT),
  context.my_circle_member_exists(TEXT),
  context.item_current_space(UUID),
  context.my_circles()
TO alice, bob;
```
`lifecontext_mcp` receives **ZERO** grants on any of these objects.

---

## 5. MCP Tool Design & Server Updates (`crates/lifecontext-mcp`)

All tool input schemas remain **flat `schemars 1` objects** (`additionalProperties: false`, zero top-level `oneOf`/`anyOf`/`allOf`) for Claude iOS and Grok iOS reliability.

### 5.1 Tool Inventory (12 Tools when `allow_secrets = true`; 10 otherwise)

| Tool | Annotations | Changes in RFC 0002 |
| --- | --- | --- |
| `orient` | `RO`, non-destructive, idempotent | Adds `circles: Vec<CircleSummary>` (each includes `name`, `role`, `auto_co_own`, `description`, `item_count`, `members: Vec<{member, role}>`) alongside `allowed_spaces`. |
| `search_items` | `RO`, non-destructive, idempotent | `space` matches primary `space` OR linked `item_circles.circle`; each `SearchHit` adds `my_access: "owner" \| "write" \| "read"`. |
| `get_item` | `RO`, non-destructive, idempotent | Adds `my_access`, `members: Vec<{member, role, from_version}>`, `circles: Vec<{circle, access, from_version}>`. |
| `save_item` | `RW`, non-destructive | On create: `space` defaults to caller's personal space (`auth.db_role`) if omitted; adds optional `circles: Option<Vec<String>>` (additional `'write'` circle links) and `co_owners: Option<Vec<String>>` (additional direct `owner`s). **Rejects `circles`/`co_owners` on `id`-update mode (`InvalidInput`), and applies them ONLY when `outcome == "created"` on `external_key` upsert** (never silently re-adding a co-owner who previously self-deassigned). On update: checks `my_item_access >= 2` -> `WriteAccessDenied` if `read`-only. |
| `move_item_space` | `RW`, destructive, idempotent | Kept for backwards compatibility; requires `my_item_access = 3` (`OwnerAccessRequired` otherwise); preserves pre-commit `confirm_share_secret` gate; triggers circle unlink/link + `auto_co_own` automatically. |
| `archive_item` | `RW`, destructive, idempotent | Item archive requires `my_item_access = 3` (`OwnerAccessRequired`); file archive requires `my_item_access >= 2` (`WriteAccessDenied`). |
| `get_file` | `RO`, non-destructive, idempotent | Unchanged (`my_item_access >= 1` via `vault.files` RLS). |
| `create_upload_link` | `RW`, non-destructive | Preflight enforces `context.my_item_access(item_id) >= 2` (`WriteAccessDenied` for `read`-only users BEFORE minting `/u/<tok>`). |
| `get_secret` | `RO`, non-destructive, idempotent | Unchanged wire contract; atomic `vault.log_secret_read` now works for direct shares and circle shares without requiring `space_*` roles. |
| `set_secret` | `RW`, non-destructive, idempotent | Preflight enforces `context.my_item_access(item_id) >= 2` (`WriteAccessDenied` for `read`-only users). |
| **`manage_circle`** *(NEW)* | `RW`, `destructive_hint=true`, `idempotent_hint=false` | Create/update/archive/unarchive circles and manage `circle_members` (`add_member`, `set_member_role`, `remove_member`, `leave`). |
| **`manage_item_access`** *(NEW)* | `RW`, `destructive_hint=true`, `idempotent_hint=false` | Manage direct `item_members` (`add_member`, `set_member_role`, `remove_member`, `leave`) and `item_circles` (`link_circle`, `set_circle_access`, `unlink_circle`) with pre-commit `confirm_share_secret` gate. |

### 5.2 New Tool Schemas

#### `manage_circle` Input (Flat)
```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["action", "circle", "reason"],
  "properties": {
    "action": {
      "type": "string",
      "enum": ["create", "update", "archive", "unarchive", "add_member", "set_member_role", "remove_member", "leave"]
    },
    "circle": { "type": "string" },
    "description": { "type": "string" },
    "auto_co_own": { "type": "boolean" },
    "member": { "type": "string" },
    "role": { "type": "string", "enum": ["owner", "write", "read"] },
    "reason": { "type": "string" }
  }
}
```
- **Output:** `{ circle, action, auto_co_own, description, archived_at?, members: [{member, role}], detached_item_count? }`.
- Reading circle membership stays 100% read-only inside `orient` so Claude iOS never prompts for confirmation just to list circle members.

#### `manage_item_access` Input (Flat)
```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["id", "action", "reason"],
  "properties": {
    "id": { "type": "string" },
    "action": {
      "type": "string",
      "enum": ["add_member", "set_member_role", "remove_member", "leave", "link_circle", "set_circle_access", "unlink_circle"]
    },
    "member": { "type": "string" },
    "role": { "type": "string", "enum": ["owner", "write", "read"] },
    "circle": { "type": "string" },
    "access": { "type": "string", "enum": ["write", "read"] },
    "confirm_share_secret": { "type": "boolean" },
    "reason": { "type": "string" }
  }
}
```
- **Archived-item guard:** On `add_member` or `link_circle`, reject archived items (`archived_at IS NOT NULL`) with `McpErrorCode::ItemArchived`.
- **Pre-commit secret confirmation gate:** On `add_member` or `link_circle`, if the caller has `vault` `USAGE` and `EXISTS (SELECT 1 FROM vault.secrets WHERE item_id = $1)` and `confirm_share_secret != Some(true)`, abort **before** writing and return `McpErrorCode::SecretShareConfirmationRequired`!
- **Output:** `{ item_id, action, my_access, members: [{member, role, from_version}], circles: [{circle, access, from_version}], has_attached_secret? }`.

### 5.3 Error Codes (`src/error.rs`)
Add four specific, non-leaking `McpErrorCode` variants mapped from SQLSTATE + `PgDatabaseError::detail()` / preflight checks:
- `WriteAccessDenied`  --  caller has `read` access only (`save_item`, `set_secret`, `create_upload_link`, `/u/<tok>` -> `403`, file archive).
- `OwnerAccessRequired`  --  caller has `read`/`write` only (`move_item_space`, `archive_item` on item, `manage_item_access`, `manage_circle` admin actions).
- `CannotModifyCoOwner`  --  Iron Ownership Rule: attempted to demote or remove another `owner`.
- `LastOwnerProtected`  --  Iron Ownership Rule: attempted to demote or remove the last `owner` of a circle or document.

### 5.4 `src/files/`, `src/sources/`, `src/doctor.rs` Impact Audit

| Component | Audit Finding | Required Change |
| --- | --- | --- |
| `src/files/routes.rs` `/f/{tok}` | Reads `vault.files` under `SET LOCAL ROLE <user>` (`FOR SELECT` RLS) | None -- works cleanly for `read`, `write`, and `owner`! |
| `src/files/routes.rs` `/u/{tok}` | Preflight only checked `context.active_items` + table `INSERT` grant | **Update preflight** to require `context.my_item_access(item_id) >= 2` (return `403 Forbidden` before streaming multipart body for `read`-only users). |
| `src/files/gc.rs` | Runs as `context` (table owner) over `vault.files` | None. |
| `src/sources/sync.rs` | Inserts `space = owner_role` under `SET LOCAL ROLE <owner_role>` | None -- `space = current_user` passes `rls_items_insert` and `AFTER INSERT` stamps `owner`! |
| `src/db.rs` `boot_self_check` | Checks `lifecontext_mcp` has zero `context`/`vault` grants + probes `context.whoami()` | None -- `context.whoami()` signature unchanged! |
| `src/doctor.rs` | Calls `boot_self_check` (`whoami()` per user in `mcp.users`) | Optionally verify `SELECT COUNT(*) FROM context.my_circles()` succeeds for every enabled user in `mcp.users` (catches missing `GRANT EXECUTE` on deploy!). |

### 5.5 `SERVER_INSTRUCTIONS` Guardrails (`src/mcp/mod.rs`)
Keep total length compact (`< 1800` chars) and add concise ACL guardrails:
- Never call `manage_circle` or `manage_item_access` unless explicitly asked by the user.
- Confirm with the user before adding an `owner` (co-owners cannot be removed by others -- self-deassign only) or sharing an item with `has_secret: true` (`confirm_share_secret: true`).

---

## 6. Verification & Rollout Plan

### 6.1 SQL Test Suites (`tests/`)
- **`tests/01_rls_and_isolation.sql`:** Update from `space_*` roles to circles + `item_members`; verify personal isolation, `read` vs `write` vs `owner` enforcement across `context.items`, `vault.secrets`, `vault.files`, `vault.secret_versions`, and `vault.log_secret_read` (confirming `read` user CANNOT `INSERT`/`UPDATE` `vault.secrets` or `vault.files` and CANNOT update/archive items).
- **`tests/02_versioning_and_audit.sql`:** Update to circles + `item_members`; verify `from_version` and `from_secret_version` hide pre-share drafts, pre-share `old_data` diffs, and pre-share `vault.secret_versions`; verify dynamic redaction on `space` moves into any circle (including `home`, not just `family`/`parents`).
- **`tests/03_search_and_views.sql`, `tests/04_mcp_proxy_role.sql`, and `docs/smoke_test.sql`:** Update transactional setup blocks (which run after all migrations in CI) from `space_*` role grants to `context.circles`/`circle_members` + new function/table grants so the entire CI SQL suite runs green against Migration 07.
- **New `tests/05_circles_and_ownership.sql`:**
  1. Circle creation makes creator `owner`; rejects circle name colliding with an existing user role.
  2. `auto_co_own = true` stamps current circle `owner`s as joint doc `owner`s on create and `'write'` link, NOT on `'read'` link, and NOT retroactively on older docs when a new circle owner is added.
  3. Iron Ownership Rules: owner A CANNOT demote/remove owner B on circle or doc (`42501`); last owner CANNOT self-demote/self-remove; voluntary self-deassign succeeds when `>= 2` owners exist and immediately revokes all ghost access (proving `created_by` grants zero post-leave access).
  4. Effective access lattice: `GREATEST(direct, MAX(LEAST(circle_role, link_access)))` across all 9 combinations + archived circle immediately revokes circle-mediated access.
  5. Removing a user from a circle preserves their `item_members` ownership while auto-detaching sole-owner links where no remaining circle member owns the doc.
  6. Migration 07 backfill test: seed legacy `space_*` roles + items + moved-item audit/secret history -> run Migration 07 -> assert zero orphans, exact roles, and zero pre-share history leak.

### 6.2 Rust Unit & Live PG 18 E2E Tests (`crates/lifecontext-mcp`)
- Flat-schema & annotation tests for all 12 tools (`manage_circle`, `manage_item_access`).
- `e2e_pg18.rs`: end-to-end test of `manage_circle`, `manage_item_access`, `confirm_share_secret` gate, `read`-only user blocked on `save_item` / `set_secret` / `create_upload_link` / `/u/<tok>`, co-owner protection (`CANNOT_MODIFY_CO_OWNER`, `LAST_OWNER_PROTECTED`), multi-circle `search_items`, and pre-share `get_item(version)` / `get_secret(version)` isolation.

### 6.3 Zero-Downtime Production Rollout
1. Take pre-migration `pg_dump` snapshot on the database host.
2. Deploy new `lifecontext` + `lifecontext-mcp` release binaries (`v2026.12.x`).
3. Run `lifecontext migrate` as `context` (applies `20261213000007_circles_and_item_acl.sql` atomically with orphan-guard assertion).
4. Apply new `GRANT`s on `context.circles`, `context.circle_members`, `context.item_members`, `context.item_circles`, and `context.my_*` helpers to all application roles (e.g. `alice, bob, carol, dave`; zero grants for `lifecontext_mcp`).
5. Restart `lifecontext-mcp.service` and run `lifecontext-mcp doctor` + live RLS verification for each application role (verifying non-`home` members still see `0` `home` or private items/files/secrets/versions and `home` co-owners co-own all `home` items).
