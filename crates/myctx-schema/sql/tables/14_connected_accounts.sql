-- Mailboxes, Paperless servers and password managers that people connected.

-- The server works on connected accounts as the person who owns them. Its own login has no direct access.
CREATE TABLE ingest.connected_accounts (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  name context.connected_account_name NOT NULL,
  kind context.connector_kind NOT NULL,
  config jsonb NOT NULL CHECK (jsonb_typeof(config) = 'object'),
  enabled boolean DEFAULT true NOT NULL,
  last_sync_at timestamptz,
  last_success_at timestamptz,
  next_sync_at timestamptz,
  last_sync_count integer DEFAULT 0 NOT NULL CHECK (last_sync_count >= 0),
  consecutive_errors smallint DEFAULT 0 NOT NULL CHECK (consecutive_errors >= 0),
  last_error text,
  created_at timestamptz DEFAULT now() NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL,
  owner_user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE RESTRICT,
  -- The password or token, encrypted for this connected account, its owner and its server.
  login context.sealed_value NOT NULL,
  -- For all assistants without a setting of their own, also for those that come later.
  assistant_access context.account_access DEFAULT 'ask' NOT NULL,
  -- When the person saw that assistants can also change mails. Missing for an account from before that, until they open
  -- its page. For a new one the page for connecting says it.
  changes_explained_at timestamptz DEFAULT now(),
  -- A request may use any revision since the last change of settings, login, owner or enabled flag.
  requests_since timestamptz DEFAULT '-infinity' NOT NULL,
  -- When the person saw that assistants may upload files and ask to move items to the trash.
  account_changes_explained_at timestamptz DEFAULT now(),
  -- Only a change of login lets the worker try again. A person can still ask for a sync.
  login_refused boolean DEFAULT false NOT NULL,
  -- Only after the owner set up sending. A new setup has a new ID.
  mail_setup_id uuid CHECK (mail_setup_id IS null OR kind = 'imap')
);
CREATE INDEX idx_ingest_connected_accounts_due ON ingest.connected_accounts (next_sync_at NULLS FIRST) WHERE enabled;
CREATE UNIQUE INDEX uq_ingest_connected_accounts_owner_name ON ingest.connected_accounts (owner_user_id, lower(name));
ALTER TABLE ingest.connected_accounts ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.connected_accounts IS
'Mailboxes, Paperless servers and password managers of a person. Row rules limit access to the owner.';

-- The assistants with a setting of their own for a connected account. It wins over the one of the account.
CREATE TABLE context.agent_accounts (
  user_id uuid NOT NULL,
  agent_id context.agent_id NOT NULL,
  connected_account_id uuid NOT NULL REFERENCES ingest.connected_accounts (id) ON DELETE CASCADE,
  access context.account_access NOT NULL,
  PRIMARY KEY (user_id, agent_id, connected_account_id),
  CONSTRAINT agent_accounts_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
  REFERENCES context.agents (user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX agent_accounts_connected_account ON context.agent_accounts (connected_account_id);
ALTER TABLE context.agent_accounts ENABLE ROW LEVEL SECURITY;

CREATE TABLE ingest.sync_places (
  connected_account_id uuid NOT NULL REFERENCES ingest.connected_accounts (id) ON DELETE CASCADE,
  part context.sync_part NOT NULL,
  place jsonb NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (connected_account_id, part)
);
ALTER TABLE ingest.sync_places ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.sync_places IS
'How far the sync came in each part of a connected account, such as a folder. Only the crate of its system reads the place.';

-- Who syncs a connected account, and until when.
CREATE TABLE ingest.sync_claims (
  connected_account_id uuid PRIMARY KEY REFERENCES ingest.connected_accounts (id) ON DELETE CASCADE,
  ticket uuid NOT NULL,
  expires_at timestamptz NOT NULL
);
ALTER TABLE ingest.sync_claims ENABLE ROW LEVEL SECURITY;

CREATE TABLE ingest.password_lists (
  connected_account_id uuid PRIMARY KEY REFERENCES ingest.connected_accounts (id) ON DELETE CASCADE,
  -- Encrypted for this connected account, its owner and its server, like the login.
  list context.sealed_value NOT NULL,
  read_at timestamptz DEFAULT now() NOT NULL
);
ALTER TABLE ingest.password_lists ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.password_lists IS
'What the items of a password manager are called, encrypted. It holds no secrets of the items.';

-- It can open the vault together with the answer of the phone, so it must not get into the write-ahead log and its
-- backups. After a crash the table is empty, and the person is asked again.
CREATE UNLOGGED TABLE ingest.password_sign_ins (
  connected_account_id uuid NOT NULL REFERENCES ingest.connected_accounts (id) ON DELETE CASCADE,
  sign_in context.sealed_value NOT NULL,
  ends_at timestamptz NOT NULL,
  polled_at timestamptz,
  -- The secret that an assistant asked for and the person allowed. Without it, the phone was asked for the list.
  request_id uuid REFERENCES context.action_requests (id) ON DELETE CASCADE,
  CONSTRAINT password_sign_ins_one UNIQUE NULLS NOT DISTINCT (connected_account_id, request_id)
);
CREATE INDEX password_sign_ins_request ON ingest.password_sign_ins (request_id);
ALTER TABLE ingest.password_sign_ins ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.password_sign_ins IS
'A password manager that waits until the person approves on their phone. It stays out of the write-ahead log.';

CREATE TABLE ingest.email_triage (
  connected_account_id uuid NOT NULL REFERENCES ingest.connected_accounts (id) ON DELETE CASCADE,
  external_key context.external_key NOT NULL,
  dismissed_at timestamptz DEFAULT now() NOT NULL,
  owner_user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE RESTRICT,
  PRIMARY KEY (connected_account_id, external_key),
  CONSTRAINT chk_ingest_triage_external_key CHECK (
    external_key ~ '^email:[0-9a-f]{32}:[0-9a-f]{24}$'
    AND external_key ~~ (('email:' || replace(connected_account_id::text, '-', '')) || ':%')
    OR external_key ~ '^paperless:[0-9a-f]{32}:[0-9]{1,12}$'
    AND external_key ~~ (('paperless:' || replace(connected_account_id::text, '-', '')) || ':%')
  )
);
CREATE INDEX idx_ingest_email_triage_owner_key ON ingest.email_triage (owner_user_id, external_key);
CREATE INDEX idx_ingest_email_triage_owner_connected_account
ON ingest.email_triage (owner_user_id, connected_account_id);
ALTER TABLE ingest.email_triage ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.email_triage IS
'Per-user hash-only triage state (dismissed/skipped feed items). Stores only connected-account-bound email:<connected_account32>:<hash24> or paperless:<connected_account32>:<doc_id> keys (zero subject, sender, title, or body). Row rules limit access to the owner.';

CREATE TABLE ingest.mail_changes (
  id uuid PRIMARY KEY,
  connected_account_id uuid NOT NULL REFERENCES ingest.connected_accounts (id) ON DELETE CASCADE,
  -- The entry in context.audit_log. Missing for what the person did.
  call_id uuid,
  action context.mail_action NOT NULL,
  state context.mail_change_state DEFAULT 'unknown' NOT NULL,
  changed_at timestamptz DEFAULT now() NOT NULL,
  -- Until then myctx may still do it. Missing once the result is saved.
  runs_until timestamptz,
  -- Missing for a draft, and after 90 days.
  external_key context.external_key,
  -- For a move back: the move to the archive that it takes back, if myctx knows it. Two copies of a mail have one key.
  undoes uuid,
  -- The folder, the ID and the subject of the mail, or the subject and the addresses of a draft, encrypted for this
  -- row. Missing after 90 days.
  sealed context.sealed_value
);
CREATE INDEX mail_changes_key ON ingest.mail_changes (connected_account_id, external_key);
CREATE INDEX mail_changes_call ON ingest.mail_changes (call_id);
CREATE INDEX mail_changes_undoes ON ingest.mail_changes (undoes);
ALTER TABLE ingest.mail_changes ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.mail_changes IS
'Mails that myctx moved in a mailbox and drafts that it saved there, each saved before the mail server is asked. Row rules limit access to the owner of the connected account.';

CREATE TABLE ingest.file_changes (
  id uuid PRIMARY KEY,
  connected_account_id uuid NOT NULL REFERENCES ingest.connected_accounts (id) ON DELETE CASCADE,
  call_id uuid NOT NULL,
  state context.file_change_state DEFAULT 'unknown' NOT NULL,
  runs_until timestamptz,
  -- A local version for an upload, an import key for a move to the trash. Keep no copy of the file or its title.
  version_id uuid,
  agent_id context.agent_id,
  external_key context.external_key,
  CHECK ((version_id IS NOT null) = (agent_id IS NOT null)),
  CHECK (num_nonnulls(version_id, external_key) = (runs_until IS NOT null)::integer)
);
CREATE INDEX file_changes_account ON ingest.file_changes (connected_account_id);
CREATE INDEX file_changes_call ON ingest.file_changes (call_id);
ALTER TABLE ingest.file_changes ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.file_changes IS
'What happened to each file in the connected account. Save the attempt before asking the other server.';

CREATE TABLE ingest.audit_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at timestamptz DEFAULT now() NOT NULL,
  owner_role text NOT NULL,
  connected_account_id uuid,
  action context.audit_action NOT NULL,
  actor text NOT NULL CHECK (btrim(actor) <> ''),
  auth_key_id text,
  session_jti text,
  enc_key_id text,
  details jsonb DEFAULT '{}' NOT NULL CHECK (jsonb_typeof(details) = 'object'),
  owner_user_id uuid REFERENCES context.users (id) ON DELETE RESTRICT
);
CREATE INDEX idx_ingest_audit_log_owner ON ingest.audit_log (owner_role, occurred_at DESC);
CREATE INDEX idx_ingest_audit_log_owner_user_id ON ingest.audit_log (owner_user_id, occurred_at DESC);
CREATE INDEX idx_ingest_audit_log_connected_account ON ingest.audit_log (connected_account_id, occurred_at DESC)
WHERE connected_account_id IS NOT null;
ALTER TABLE ingest.audit_log ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.audit_log IS
'Append-only audit log for connected account authentication, connected account mutations, and sync runs with non-secret key/session attribution. The server can only add entries; never logs passwords, cookies, or ciphertext.';

CREATE TABLE mcp.setup_drafts (
  digest context.token_hash PRIMARY KEY,
  owner_id uuid NOT NULL REFERENCES context.users (id) ON DELETE CASCADE,
  payload jsonb NOT NULL,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  CONSTRAINT setup_drafts_check CHECK (expires_at > issued_at)
);
CREATE INDEX setup_drafts_owner ON mcp.setup_drafts (owner_id, issued_at);
CREATE INDEX setup_drafts_expiry ON mcp.setup_drafts (expires_at);
ALTER TABLE mcp.setup_drafts ENABLE ROW LEVEL SECURITY;
