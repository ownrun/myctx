-- The worker found these files by searching all files of each person. Its start fills the table.
CREATE TABLE context.file_text_work (
  record_id uuid PRIMARY KEY REFERENCES context.records (id) ON DELETE CASCADE,
  ready_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  lease uuid UNIQUE,
  reader uuid
);
CREATE INDEX file_text_work_ready ON context.file_text_work (ready_at, record_id);
ALTER TABLE context.file_text_work ENABLE ROW LEVEL SECURITY;
