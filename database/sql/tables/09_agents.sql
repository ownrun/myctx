-- Assistants, and the documents that limited ones can reach.

-- Access limits belong to a sign-in and OAuth registration. Display names,
-- token refreshes and individual secret decisions never change the limits.
CREATE TABLE vault.agents (
  user_id uuid NOT NULL,
  agent_id text NOT NULL,
  default_name text,
  custom_name text,
  issuer text,
  subject text,
  client_id text,
  fallback_name boolean DEFAULT false NOT NULL,
  last_seen timestamptz,
  selected_only boolean DEFAULT false NOT NULL,
  files_enabled boolean DEFAULT true NOT NULL,
  access_revision bigint DEFAULT 0 NOT NULL,
  CONSTRAINT agent_names_pkey PRIMARY KEY (user_id, agent_id),
  CONSTRAINT agent_names_user_id_fkey FOREIGN KEY (user_id) REFERENCES context.users(id) ON DELETE CASCADE,
  CONSTRAINT agent_names_custom_name_check CHECK (
    char_length(custom_name) >= 1
    AND char_length(custom_name) <= 80
    AND custom_name = btrim(custom_name)
    AND custom_name !~ '[[:cntrl:]]'
  ),
  CONSTRAINT agent_identity CHECK (
    issuer IS NULL AND subject IS NULL AND client_id IS NULL AND default_name IS NOT NULL
    OR COALESCE(issuer, '') <> ''
        AND COALESCE(subject, '') <> ''
        AND COALESCE(client_id, '') <> ''
        AND (client_id = 'external-as') = (default_name IS NULL)
  )
);
CREATE UNIQUE INDEX agent_names_default ON vault.agents (user_id, lower(default_name));
CREATE UNIQUE INDEX agent_names_custom ON vault.agents (user_id, lower(custom_name));
ALTER TABLE vault.agents ENABLE ROW LEVEL SECURITY;

-- Bounded, private initialization hints. No secret request or visible
-- registration is created just because an MCP client initialized.
CREATE TABLE vault.agent_hints (
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  agent_id text NOT NULL,
  binding text NOT NULL,
  reported_name text NOT NULL CHECK (octet_length(reported_name) >= 1 AND octet_length(reported_name) <= 80),
  seen_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  PRIMARY KEY (user_id, agent_id, binding)
);
CREATE INDEX agent_hints_recent ON vault.agent_hints (user_id, seen_at DESC);
ALTER TABLE vault.agent_hints ENABLE ROW LEVEL SECURITY;

-- Observations are for the Console only. Never combine permissions from
-- different bearers to authorize a request. Do not store tokens or nonces.
CREATE TABLE vault.agent_scopes (
  user_id uuid NOT NULL,
  agent_id text NOT NULL,
  scopes text[] NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (user_id, agent_id, scopes),
  CONSTRAINT agent_scopes_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
    REFERENCES vault.agents(user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE
);
ALTER TABLE vault.agent_scopes ENABLE ROW LEVEL SECURITY;

CREATE TABLE vault.agent_documents (
  user_id uuid NOT NULL,
  agent_id text NOT NULL,
  document_id uuid NOT NULL REFERENCES context.documents(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, agent_id, document_id),
  CONSTRAINT agent_documents_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
    REFERENCES vault.agents(user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE
);
ALTER TABLE vault.agent_documents ENABLE ROW LEVEL SECURITY;

CREATE TABLE vault.agent_circles (
  user_id uuid NOT NULL,
  agent_id text NOT NULL,
  circle text NOT NULL,
  PRIMARY KEY (user_id, agent_id, circle),
  CONSTRAINT agent_circles_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
    REFERENCES vault.agents(user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE,
  CONSTRAINT agent_circles_circle_user_id_fkey FOREIGN KEY (circle, user_id)
    REFERENCES context.circle_members(circle, user_id) ON DELETE CASCADE
);
ALTER TABLE vault.agent_circles ENABLE ROW LEVEL SECURITY;
