-- Groups of people who share documents.

CREATE TABLE context.circles (
  name text PRIMARY KEY,
  description text DEFAULT '' NOT NULL CHECK (char_length(description) <= 500),
  auto_co_own boolean DEFAULT false NOT NULL,
  created_by text DEFAULT context.acting_user() NOT NULL,
  created_at timestamptz DEFAULT now() NOT NULL,
  archived_at timestamptz,
  acl_ready boolean DEFAULT false NOT NULL,
  CONSTRAINT circles_name_check CHECK (
    name ~ '^[a-z][a-z0-9_-]*$'
    AND char_length(name) <= 63
    AND name !~~ 'space_%'
    AND name !~~ 'pg_%'
    AND (name NOT IN ('postgres', 'context', 'myctx_app', 'myctx_mcp', 'myctx_user', 'myctx_vault', 'public'))
  )
);
ALTER TABLE context.circles ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.circle_members (
  circle text NOT NULL REFERENCES context.circles (name),
  role text NOT NULL CHECK (role IN ('owner', 'write', 'read')),
  invited_by text DEFAULT context.acting_user() NOT NULL,
  joined_at timestamptz DEFAULT now() NOT NULL,
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE RESTRICT,
  PRIMARY KEY (circle, user_id)
);
CREATE INDEX idx_circle_members_user_id ON context.circle_members (user_id, circle);
ALTER TABLE context.circle_members ENABLE ROW LEVEL SECURITY;
