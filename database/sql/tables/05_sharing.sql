-- Who a record is shared with: people directly, or circles.
-- added_at decides which earlier versions they see.

CREATE TABLE context.record_members (
  record_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  role context.acl_role NOT NULL,
  added_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  added_at timestamptz DEFAULT now() NOT NULL,
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE RESTRICT,
  PRIMARY KEY (record_id, user_id)
);
CREATE INDEX record_members_user ON context.record_members (user_id, record_id);
ALTER TABLE context.record_members ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.record_circles (
  record_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  circle context.circle_name NOT NULL REFERENCES context.circles (name),
  access context.circle_access DEFAULT 'write' NOT NULL,
  added_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  added_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (record_id, circle)
);
CREATE INDEX record_circles_circle ON context.record_circles (circle, record_id);
ALTER TABLE context.record_circles ENABLE ROW LEVEL SECURITY;
