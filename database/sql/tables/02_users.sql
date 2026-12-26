-- People, how they sign in, and their sessions.

CREATE TABLE context.users (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  username text NOT NULL UNIQUE,
  display_name text DEFAULT '' NOT NULL CHECK (char_length(display_name) <= 120),
  enabled boolean DEFAULT true NOT NULL,
  tokens_valid_after timestamptz DEFAULT '-infinity' NOT NULL,
  created_at timestamptz DEFAULT now() NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL,
  merged_into_user_id uuid REFERENCES context.users(id) ON DELETE RESTRICT,
  limit_new_agents boolean DEFAULT false NOT NULL,
  CONSTRAINT chk_context_users_no_self_merge CHECK (merged_into_user_id IS NULL OR merged_into_user_id <> id),
  CONSTRAINT users_username_check CHECK (
    username ~ '^[a-z][a-z0-9_]*$'
    AND char_length(username) <= 63
    AND username !~~ 'space_%'
    AND username !~~ 'pg_%'
    AND (username NOT IN ('postgres', 'context', 'myctx_app', 'myctx_mcp', 'myctx_user', 'myctx_vault', 'public'))
  )
);
CREATE INDEX idx_context_users_enabled ON context.users (id) WHERE enabled;
COMMENT ON TABLE context.users IS
  'SQL-managed user accounts with immutable UUIDv7 id, renameable unique username, enabled flag, tokens_valid_after cutoff, and optional merged_into_user_id tombstone. Runtime proxy reads solely via mcp.users_ro; account lifecycle operations run offline via CLI.';

CREATE TABLE mcp.user_identities (
  issuer text NOT NULL CHECK (btrim(issuer) <> '' AND issuer = btrim(issuer)),
  subject text NOT NULL CHECK (btrim(subject) <> '' AND subject = btrim(subject)),
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE RESTRICT,
  email text DEFAULT '' NOT NULL CHECK (char_length(email) <= 320),
  created_at timestamptz DEFAULT now() NOT NULL,
  last_login_at timestamptz,
  email_verified boolean DEFAULT false NOT NULL,
  tokens_valid_after timestamptz,
  PRIMARY KEY (issuer, subject)
);
CREATE INDEX idx_mcp_user_identities_user_id ON mcp.user_identities (user_id);
CREATE INDEX idx_mcp_user_identities_verified_email ON mcp.user_identities (lower(btrim(email)))
  WHERE email_verified AND email <> '';
COMMENT ON TABLE mcp.user_identities IS
  'External OIDC (issuer, subject) -> context.users(id) bindings. myctx_mcp holds SELECT ONLY; mutations pass through SECURITY DEFINER RPCs.';

CREATE TABLE mcp.user_invites (
  token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  id uuid DEFAULT uuidv7() NOT NULL UNIQUE,
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE RESTRICT,
  created_by text NOT NULL CHECK (btrim(created_by) <> ''),
  created_by_user_id uuid REFERENCES context.users(id) ON DELETE RESTRICT,
  starter_circles text[] DEFAULT '{}' NOT NULL,
  expires_at timestamptz NOT NULL,
  redeemed_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz DEFAULT now() NOT NULL,
  allowed_issuer text,
  expected_email text,
  CONSTRAINT user_invites_check CHECK (redeemed_at IS NULL OR revoked_at IS NULL)
);
CREATE INDEX idx_mcp_user_invites_expires ON mcp.user_invites (expires_at)
  WHERE redeemed_at IS NULL AND revoked_at IS NULL;
CREATE INDEX idx_mcp_user_invites_user_id ON mcp.user_invites (user_id)
  WHERE redeemed_at IS NULL AND revoked_at IS NULL;
COMMENT ON TABLE mcp.user_invites IS
  'Single-use SHA-256 hashed onboarding invites for binding external OIDC identities to context.users(id). myctx_mcp holds SELECT ONLY; creation/revocation/redemption pass through SECURITY DEFINER RPCs.';

CREATE TABLE mcp.web_sessions (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  token_hash bytea NOT NULL CHECK (octet_length(token_hash) = 32) UNIQUE,
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  identity_issuer text NOT NULL CHECK (btrim(identity_issuer) <> ''),
  identity_subject text NOT NULL CHECK (btrim(identity_subject) <> ''),
  upstream_sid text,
  csrf_secret bytea NOT NULL CHECK (octet_length(csrf_secret) = 32),
  authenticated_at timestamptz NOT NULL,
  eligibility_checked_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL,
  idle_expires_at timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  user_agent text DEFAULT '' NOT NULL CHECK (char_length(user_agent) <= 256),
  created_at timestamptz DEFAULT now() NOT NULL,
  CONSTRAINT web_sessions_check CHECK (idle_expires_at <= absolute_expires_at)
);
CREATE INDEX idx_mcp_web_sessions_expires ON mcp.web_sessions (absolute_expires_at);
CREATE INDEX idx_mcp_web_sessions_identity ON mcp.web_sessions (identity_issuer, identity_subject)
  WHERE revoked_at IS NULL;
CREATE INDEX idx_mcp_web_sessions_upstream_sid ON mcp.web_sessions (identity_issuer, upstream_sid)
  WHERE upstream_sid IS NOT NULL AND revoked_at IS NULL;
CREATE INDEX idx_mcp_web_sessions_user_active ON mcp.web_sessions (user_id, last_seen_at DESC)
  WHERE revoked_at IS NULL;
COMMENT ON TABLE mcp.web_sessions IS
  'Durable sliding Console BFF sessions keyed by SHA-256 hashed opaque session tokens. Accessed solely by myctx_mcp.';

CREATE TABLE mcp.auth_transactions (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  tx_hash bytea NOT NULL CHECK (octet_length(tx_hash) = 32) UNIQUE,
  purpose text NOT NULL,
  provider_id text NOT NULL CHECK (btrim(provider_id) <> ''),
  state_hash bytea NOT NULL CHECK (octet_length(state_hash) = 32) UNIQUE,
  nonce text NOT NULL CHECK (btrim(nonce) <> ''),
  pkce_verifier text NOT NULL CHECK (btrim(pkce_verifier) <> ''),
  return_to text DEFAULT '/' NOT NULL,
  invite_token_hash bytea CHECK (invite_token_hash IS NULL OR octet_length(invite_token_hash) = 32),
  link_user_id uuid REFERENCES context.users(id) ON DELETE CASCADE,
  require_fresh_auth boolean DEFAULT false NOT NULL,
  created_at timestamptz DEFAULT now() NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  CONSTRAINT auth_transactions_purpose_check CHECK (purpose IN ('login', 'invite', 'link', 'reauth'))
);
CREATE INDEX idx_mcp_auth_transactions_expires ON mcp.auth_transactions (expires_at);
COMMENT ON TABLE mcp.auth_transactions IS
  'Durable single-use OIDC PKCE / invite / identity-link / fresh-reauth transactions bound to browser cookies. Accessed solely by myctx_mcp.';

CREATE TABLE mcp.logout_token_jtis (
  issuer text NOT NULL CHECK (btrim(issuer) <> ''),
  jti text NOT NULL CHECK (btrim(jti) <> ''),
  expires_at timestamptz NOT NULL,
  created_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (issuer, jti)
);
CREATE INDEX idx_mcp_logout_token_jtis_expires ON mcp.logout_token_jtis (expires_at);
COMMENT ON TABLE mcp.logout_token_jtis IS
  'Replay-defense cache for OIDC Back-Channel Logout token JTIs. Accessed solely by myctx_mcp.';

CREATE TABLE mcp.auth_audit_log (
  id bigserial PRIMARY KEY,
  occurred_at timestamptz DEFAULT now() NOT NULL,
  user_id uuid REFERENCES context.users(id) ON DELETE SET NULL,
  action text NOT NULL CHECK (btrim(action) <> '' AND char_length(action) <= 64),
  actor text NOT NULL CHECK (btrim(actor) <> '' AND char_length(actor) <= 128),
  provider_id text CHECK (provider_id IS NULL OR char_length(provider_id) <= 64),
  session_id uuid,
  details jsonb DEFAULT '{}' NOT NULL CHECK (jsonb_typeof(details) = 'object')
);
CREATE INDEX idx_mcp_auth_audit_log_user_time ON mcp.auth_audit_log (user_id, occurred_at DESC, id DESC);
-- Show a document's owner who read its secrets. Reads through an agent are in the reader's own log,
-- which the owner cannot open. The name that the reader gave the agent stays private.
CREATE INDEX idx_mcp_auth_audit_log_secret_reads ON mcp.auth_audit_log (COALESCE(details ->> 'document_id', details ->> 'item_id'), occurred_at DESC)
  WHERE action = 'secret.read';
COMMENT ON TABLE mcp.auth_audit_log IS
  'Append-only always-on security lifecycle audit log (independent of [sources].enabled). myctx_mcp holds SELECT and INSERT only.';
