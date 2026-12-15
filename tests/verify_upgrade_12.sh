#!/usr/bin/env bash
set -euo pipefail

# Verify live upgrade from Migrations 01..11 (per-user PG roles) to Migration 12
# (SQL-managed context.users + static roles + fail-closed lifecontext.user_id RLS).

PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-postgres}"
PGPASSWORD="${PGPASSWORD:-postgres}"
OWNER_USER="${OWNER_USER:-context}"
OWNER_PASSWORD="${OWNER_PASSWORD:-context}"
LIFECONTEXT_BIN="${LIFECONTEXT_BIN:-./target/debug/lifecontext}"
UPGRADE_DB="${UPGRADE_DB:-context_upgrade_test}"

export PGPASSWORD

psql_admin() {
  psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -v ON_ERROR_STOP=1 "$@"
}

psql_owner() {
  PGPASSWORD="$OWNER_PASSWORD" psql -h "$PGHOST" -p "$PGPORT" -U "$OWNER_USER" -v ON_ERROR_STOP=1 "$@"
}

cleanup() {
  psql_admin -d postgres <<SQL >/dev/null 2>&1 || true
DROP DATABASE IF EXISTS "${UPGRADE_DB}" WITH (FORCE);
DROP ROLE IF EXISTS legacy_alice;
DROP ROLE IF EXISTS legacy_bob;
SQL
}
trap cleanup EXIT

cleanup

psql_admin -d postgres <<SQL
CREATE DATABASE "${UPGRADE_DB}" OWNER "${OWNER_USER}";
CREATE ROLE legacy_alice LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD 'alice';
CREATE ROLE legacy_bob   LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD 'bob';
\c "${UPGRADE_DB}"
CREATE EXTENSION pg_trgm;
CREATE EXTENSION unaccent;
SQL

# Apply strictly Migrations 01..11 (< 20261214000003) before seeding legacy state.
while IFS= read -r m; do
  ver="$(basename "$m" .up.sql)"
  ver="${ver%%_*}"
  if [[ "$ver" < "20261214000003" ]]; then
    psql_owner -d "$UPGRADE_DB" -f "$m" >/dev/null
  fi
done < <(find migrations -maxdepth 1 -type f -name '*.up.sql' | LC_ALL=C sort)

psql_owner -d "$UPGRADE_DB" <<'SQL'
GRANT USAGE ON SCHEMA context, vault TO legacy_alice;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA context, vault TO legacy_alice;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA context, vault TO legacy_alice;
GRANT USAGE ON SCHEMA context TO legacy_bob;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA context TO legacy_bob;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA context TO legacy_bob;

INSERT INTO mcp.users (rauthy_sub, db_role, enabled) VALUES
  ('legacy-sub-alice', 'legacy_alice', TRUE),
  ('legacy-sub-bob',   'legacy_bob',   TRUE);
INSERT INTO mcp.refresh_tokens (token_hash, family_id, rauthy_sub, db_role, client_id, scope, expires_at) VALUES
  (sha256('legacy-rt-1'::bytea), uuidv7(), 'legacy-sub-alice', 'legacy_alice', 'cli', 'lifecontext', now() + interval '7 days');

-- Seed legacy IMAP + Paperless sources, email/paperless triage, and ingest.audit_log
DO $$
DECLARE
  v_imap_id UUID := '01950000-0000-7000-8000-000000000001'::uuid;
  v_pl_id   UUID := '01950000-0000-7000-8000-000000000002'::uuid;
BEGIN
  INSERT INTO ingest.sources (id, owner_role, name, kind, config, credentials_enc, credentials_nonce, key_version) VALUES
    (v_imap_id, 'legacy_alice', 'Legacy IMAP', 'imap', '{"host":"imap.example.com","port":993}'::jsonb, '\x0102'::bytea, '\x0102030405060708090a0b0c'::bytea, 2),
    (v_pl_id,   'legacy_alice', 'Legacy Paperless', 'paperless', '{"base_url":"https://paperless.example.com"}'::jsonb, '\x0304'::bytea, '\x0c0b0a090807060504030201'::bytea, 2);
  INSERT INTO ingest.email_triage (owner_role, source_id, external_key) VALUES
    ('legacy_alice', v_imap_id, 'email:' || replace(v_imap_id::text, '-', '') || ':0123456789abcdef01234567'),
    ('legacy_alice', v_pl_id,   'paperless:' || replace(v_pl_id::text, '-', '') || ':42');
  INSERT INTO ingest.audit_log (owner_role, source_id, action, actor, details) VALUES
    ('legacy_alice', v_imap_id, 'source.created', 'sources-ui', '{"kind":"imap"}'::jsonb);
END $$;
SQL

# Seed pre-upgrade circle, items, vault secret, and vault file as legacy_alice
PGPASSWORD=alice psql -h "$PGHOST" -p "$PGPORT" -U legacy_alice -d "$UPGRADE_DB" -v ON_ERROR_STOP=1 <<'SQL'
DO $$
DECLARE
  v_priv_id UUID;
  v_fam_id  UUID;
BEGIN
  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES ('family', 'Legacy shared circle', FALSE);
  INSERT INTO context.circle_members (circle, member, role)
  VALUES ('family', 'legacy_bob', 'write');

  INSERT INTO context.items (space, title, body, tags)
  VALUES ('legacy_alice', 'Alice Private Passport', 'Personal doc', ARRAY['passport'])
  RETURNING id INTO v_priv_id;
  INSERT INTO vault.secrets (item_id, data)
  VALUES (v_priv_id, '{"number":"LEGACY-1234"}'::jsonb);
  INSERT INTO vault.files (item_id, filename, mime_type, external_uri, checksum)
  VALUES (v_priv_id, 'scan.pdf', 'application/pdf', 'paperless:doc/42', '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef');

  INSERT INTO context.items (space, title, body, tags)
  VALUES ('family', 'Family Lease', 'Shared lease', ARRAY['home'])
  RETURNING id INTO v_fam_id;
  INSERT INTO context.item_members (item_id, member, role)
  VALUES (v_fam_id, 'legacy_bob', 'read');
END $$;
SQL

PRE_ACL_AUDIT=$(psql_admin -d "$UPGRADE_DB" -tAc \
  "SELECT count(*) FROM context.audit_log WHERE table_name IN ('context.circle_members', 'context.item_members')")

"$LIFECONTEXT_BIN" roles-sql | psql_admin -d "$UPGRADE_DB" >/dev/null
psql_owner -d "$UPGRADE_DB" -f migrations/20261214000003_sql_users_and_admin.up.sql >/dev/null
"$LIFECONTEXT_BIN" roles-sql | psql_admin -d "$UPGRADE_DB" >/dev/null

psql_admin -d "$UPGRADE_DB" -v pre_acl_audit="$PRE_ACL_AUDIT" <<'SQL'
SELECT pg_catalog.set_config('my.pre_acl_audit', :'pre_acl_audit', false);

DO $$
DECLARE
  v_alice_id    UUID;
  v_bob_id      UUID;
  v_alice_vault BOOLEAN;
  v_bob_vault   BOOLEAN;
  v_cnt         INTEGER;
  v_pre_acl     INTEGER := current_setting('my.pre_acl_audit')::INTEGER;
  v_post_acl    INTEGER;
BEGIN
  SELECT id, can_access_vault INTO v_alice_id, v_alice_vault
  FROM context.users WHERE username = 'legacy_alice' AND enabled AND NOT is_admin;
  IF v_alice_id IS NULL OR NOT COALESCE(v_alice_vault, FALSE) THEN
    RAISE EXCEPTION 'FAIL: legacy_alice backfill id/vault flag mismatch';
  END IF;
  SELECT id, can_access_vault INTO v_bob_id, v_bob_vault
  FROM context.users WHERE username = 'legacy_bob' AND enabled AND NOT is_admin;
  IF v_bob_id IS NULL OR v_bob_vault IS DISTINCT FROM FALSE THEN
    RAISE EXCEPTION 'FAIL: legacy_bob backfill id/vault flag mismatch';
  END IF;
  IF pg_catalog.has_schema_privilege('legacy_alice', 'context', 'USAGE')
     OR pg_catalog.has_schema_privilege('legacy_alice', 'vault', 'USAGE')
     OR pg_catalog.has_schema_privilege('legacy_bob', 'context', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: legacy per-user PG roles retained schema privileges after Migration 12';
  END IF;
  SELECT count(*) INTO v_cnt
  FROM mcp.user_identities ui
  JOIN context.users u ON u.id = ui.user_id
  WHERE ui.issuer = '__legacy__' AND u.username IN ('legacy_alice', 'legacy_bob');
  IF v_cnt <> 2 THEN
    RAISE EXCEPTION 'FAIL: expected 2 __legacy__ identities, got %', v_cnt;
  END IF;
  SELECT count(*) INTO v_cnt FROM mcp.refresh_tokens WHERE user_id = v_alice_id;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: expected 1 migrated refresh token for legacy_alice, got %', v_cnt;
  END IF;
  SELECT count(*) INTO v_cnt FROM context.circle_members WHERE circle = 'family' AND user_id IN (v_alice_id, v_bob_id);
  IF v_cnt <> 2 THEN
    RAISE EXCEPTION 'FAIL: expected 2 migrated circle_members, got %', v_cnt;
  END IF;
  SELECT count(*) INTO v_cnt FROM context.item_members WHERE user_id IN (v_alice_id, v_bob_id);
  IF v_cnt < 3 THEN
    RAISE EXCEPTION 'FAIL: expected >=3 migrated item_members, got %', v_cnt;
  END IF;
  SELECT count(*) INTO v_cnt FROM ingest.sources
  WHERE owner_user_id = v_alice_id AND aad_owner = 'legacy_alice' AND kind IN ('imap', 'paperless');
  IF v_cnt <> 2 THEN
    RAISE EXCEPTION 'FAIL: expected 2 migrated sources (imap+paperless) preserving aad_owner, got %', v_cnt;
  END IF;
  SELECT count(*) INTO v_cnt FROM ingest.email_triage WHERE owner_user_id = v_alice_id;
  IF v_cnt <> 2 THEN
    RAISE EXCEPTION 'FAIL: expected 2 migrated triage rows (email+paperless), got %', v_cnt;
  END IF;
  SELECT count(*) INTO v_cnt FROM ingest.audit_log WHERE owner_user_id = v_alice_id;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: expected 1 migrated ingest.audit_log row, got %', v_cnt;
  END IF;
  SELECT count(*) INTO v_post_acl
  FROM context.audit_log
  WHERE table_name IN ('context.circle_members', 'context.item_members');
  IF v_post_acl <> v_pre_acl THEN
    RAISE EXCEPTION 'FAIL: Migration 12 emitted spurious ACL audit rows (% -> %)', v_pre_acl, v_post_acl;
  END IF;
END $$;

-- Verify post-upgrade fail-closed RLS under lifecontext.user_id + username rename
BEGIN;
DO $$
DECLARE
  v_alice_id UUID;
  v_bob_id   UUID;
  v_cnt      INTEGER;
BEGIN
  SELECT id INTO v_alice_id FROM context.users WHERE username = 'legacy_alice';
  SELECT id INTO v_bob_id   FROM context.users WHERE username = 'legacy_bob';

  PERFORM pg_catalog.set_config('role', 'lifecontext_vault', true),
          pg_catalog.set_config('lifecontext.user_id', v_alice_id::text, true);
  SELECT count(*) INTO v_cnt FROM context.items;
  IF v_cnt <> 2 THEN
    RAISE EXCEPTION 'FAIL: post-upgrade alice expected 2 visible items, got %', v_cnt;
  END IF;
  SELECT count(*) INTO v_cnt FROM vault.secrets;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: post-upgrade alice expected 1 visible secret, got %', v_cnt;
  END IF;

  PERFORM pg_catalog.set_config('role', 'lifecontext_user', true),
          pg_catalog.set_config('lifecontext.user_id', v_bob_id::text, true);
  SELECT count(*) INTO v_cnt FROM context.items;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: post-upgrade bob expected 1 visible item, got %', v_cnt;
  END IF;

  RESET ROLE;
  UPDATE context.users SET username = 'legacy_alice_renamed' WHERE id = v_alice_id;
  SELECT count(*) INTO v_cnt FROM context.items WHERE space = 'legacy_alice_renamed';
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: post-upgrade rename did not sync personal space';
  END IF;
  SELECT count(*) INTO v_cnt FROM ingest.sources
  WHERE owner_user_id = v_alice_id AND aad_owner = 'legacy_alice';
  IF v_cnt <> 2 THEN
    RAISE EXCEPTION 'FAIL: post-upgrade rename mutated ingest.sources.aad_owner';
  END IF;
END $$;
ROLLBACK;
SQL

echo "Live upgrade 01..11 -> 12 verification OK."
