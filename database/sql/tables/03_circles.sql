-- Groups of people who share documents.

CREATE TABLE context.circles (
  name context.circle_name PRIMARY KEY,
  description context.short_description DEFAULT '' NOT NULL,
  auto_co_own boolean DEFAULT false NOT NULL,
  created_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  created_at timestamptz DEFAULT now() NOT NULL,
  archived_at timestamptz,
  acl_ready boolean DEFAULT false NOT NULL
);
ALTER TABLE context.circles ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.circle_members (
  circle context.circle_name NOT NULL REFERENCES context.circles (name),
  role context.acl_role NOT NULL,
  invited_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  joined_at timestamptz DEFAULT now() NOT NULL,
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE RESTRICT,
  PRIMARY KEY (circle, user_id)
);
CREATE INDEX idx_circle_members_user_id ON context.circle_members (user_id, circle);
ALTER TABLE context.circle_members ENABLE ROW LEVEL SECURITY;
