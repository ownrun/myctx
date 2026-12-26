-- Who a document is shared with: people directly, or circles.

CREATE TABLE context.document_members (
  document_id uuid NOT NULL REFERENCES context.documents (id),
  role text NOT NULL CHECK (role IN ('owner', 'write', 'read')),
  from_version integer DEFAULT 1 NOT NULL CHECK (from_version >= 1),
  from_secret_version integer DEFAULT 1 NOT NULL CHECK (from_secret_version >= 1),
  added_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  added_at timestamptz DEFAULT now() NOT NULL,
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE RESTRICT,
  PRIMARY KEY (document_id, user_id)
);
CREATE INDEX idx_document_members_user_id ON context.document_members (user_id, document_id);
ALTER TABLE context.document_members ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.document_circles (
  document_id uuid NOT NULL REFERENCES context.documents (id),
  circle text NOT NULL REFERENCES context.circles (name),
  access text DEFAULT 'write' NOT NULL CHECK (access IN ('write', 'read')),
  from_version integer DEFAULT 1 NOT NULL CHECK (from_version >= 1),
  from_secret_version integer DEFAULT 1 NOT NULL CHECK (from_secret_version >= 1),
  added_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  added_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (document_id, circle)
);
CREATE INDEX idx_document_circles_circle ON context.document_circles (circle, document_id);
ALTER TABLE context.document_circles ENABLE ROW LEVEL SECURITY;
