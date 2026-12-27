-- Typed links between records. The relation "attachment" goes from a document to a file.

CREATE TABLE context.record_links (
  from_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  to_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  relation context.link_relation NOT NULL,
  note context.short_description DEFAULT '' NOT NULL,
  created_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  created_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (from_id, to_id, relation),
  CONSTRAINT record_links_other CHECK (from_id <> to_id)
);
CREATE INDEX record_links_to ON context.record_links (to_id, relation, from_id);
CREATE INDEX record_links_attached ON context.record_links (from_id, created_at DESC, to_id DESC)
WHERE relation = 'attachment';
ALTER TABLE context.record_links ENABLE ROW LEVEL SECURITY;
