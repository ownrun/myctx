-- Typed links between documents.

CREATE TABLE context.document_links (
  from_id uuid NOT NULL REFERENCES context.documents (id),
  to_id uuid NOT NULL REFERENCES context.documents (id),
  relation text NOT NULL CHECK (relation ~ '^[a-z][a-z0-9_]{0,31}$'),
  note text DEFAULT '' NOT NULL CHECK (char_length(note) <= 500),
  created_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  created_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (from_id, to_id, relation),
  CONSTRAINT document_links_check CHECK (from_id <> to_id)
);
CREATE INDEX idx_document_links_to_id ON context.document_links (to_id, relation, from_id);
ALTER TABLE context.document_links ENABLE ROW LEVEL SECURITY;
