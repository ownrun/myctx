-- Assistants, what they may do without asking, and the records that limited ones can reach.

-- Access limits belong to a sign-in and OAuth registration. Display names,
-- token refreshes and approvals never change the limits. The level is for ordinary records. The
-- sign-in must allow it too.
CREATE TABLE context.agents (
  user_id uuid NOT NULL,
  agent_id context.agent_id NOT NULL,
  default_name context.agent_name,
  custom_name context.agent_name,
  issuer context.stored_oidc_issuer,
  subject context.oidc_subject,
  client_id text,
  fallback_name boolean DEFAULT false NOT NULL,
  last_seen timestamptz,
  selected_only boolean DEFAULT false NOT NULL,
  level context.record_level DEFAULT 'edit' NOT NULL,
  access_revision bigint DEFAULT 0 NOT NULL,
  -- When the person denied its last 5 requests. With 5 in a day it cannot ask for a day.
  denials timestamptz[] DEFAULT '{}' NOT NULL,
  -- Whether it may use the mailboxes and Paperless servers of the person.
  use_connected_accounts boolean DEFAULT false NOT NULL,
  -- Whether it may find logins in the password managers of the person.
  use_passwords boolean DEFAULT false NOT NULL,
  CONSTRAINT agent_names_pkey PRIMARY KEY (user_id, agent_id),
  CONSTRAINT agent_names_user_id_fkey FOREIGN KEY (user_id) REFERENCES context.users (id) ON DELETE CASCADE,
  CONSTRAINT agent_identity CHECK (
    issuer IS null AND subject IS null AND client_id IS null AND default_name IS NOT null
    OR coalesce(issuer, '') <> ''
    AND coalesce(subject, '') <> ''
    AND coalesce(client_id, '') <> ''
    AND (client_id = 'external-as') = (default_name IS null)
  ),
  CONSTRAINT agents_use_connected_accounts CHECK (
    NOT use_connected_accounts OR NOT selected_only AND client_id IS DISTINCT FROM 'external-as'
  ),
  CONSTRAINT agents_use_passwords CHECK (
    NOT use_passwords OR NOT selected_only AND client_id IS DISTINCT FROM 'external-as'
  )
);
CREATE UNIQUE INDEX agent_names_default ON context.agents (user_id, lower(default_name));
CREATE UNIQUE INDEX agent_names_custom ON context.agents (user_id, lower(custom_name));
ALTER TABLE context.agents ENABLE ROW LEVEL SECURITY;

-- Bounded, private initialization hints. No question or visible
-- registration is created just because an MCP client initialized.
CREATE TABLE context.agent_hints (
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE CASCADE,
  agent_id context.agent_id NOT NULL,
  binding text NOT NULL,
  reported_name context.agent_name NOT NULL,
  seen_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  PRIMARY KEY (user_id, agent_id, binding)
);
CREATE INDEX agent_hints_recent ON context.agent_hints (user_id, seen_at DESC);
ALTER TABLE context.agent_hints ENABLE ROW LEVEL SECURITY;

-- Observations are for the Console only. Never combine permissions from
-- different bearers to authorize a request. Do not store tokens or nonces.
CREATE TABLE context.agent_scopes (
  user_id uuid NOT NULL,
  agent_id context.agent_id NOT NULL,
  scopes text[] NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (user_id, agent_id, scopes),
  CONSTRAINT agent_scopes_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
  REFERENCES context.agents (user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE
);
ALTER TABLE context.agent_scopes ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.agent_records (
  user_id uuid NOT NULL,
  agent_id context.agent_id NOT NULL,
  record_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, agent_id, record_id),
  CONSTRAINT agent_records_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
  REFERENCES context.agents (user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE
);
ALTER TABLE context.agent_records ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.agent_circles (
  user_id uuid NOT NULL,
  agent_id context.agent_id NOT NULL,
  circle context.circle_name NOT NULL,
  PRIMARY KEY (user_id, agent_id, circle),
  CONSTRAINT agent_circles_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
  REFERENCES context.agents (user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE,
  CONSTRAINT agent_circles_circle_user_id_fkey FOREIGN KEY (circle, user_id)
  REFERENCES context.circle_members (circle, user_id) ON DELETE CASCADE
);
ALTER TABLE context.agent_circles ENABLE ROW LEVEL SECURITY;
