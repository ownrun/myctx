-- Storage used by each person.

CREATE TABLE context.quota_objects (
  kind text NOT NULL CHECK (kind IN ('content_bytes', 'file_bytes')),
  object_id uuid NOT NULL,
  user_id uuid,
  PRIMARY KEY (kind, object_id)
);
ALTER TABLE context.quota_objects ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.quota_usage (
  user_id uuid,
  resource text NOT NULL,
  used bigint NOT NULL CHECK (used >= 0),
  period_start timestamp without time zone,
  CONSTRAINT quota_usage_user_id_resource_key UNIQUE NULLS NOT DISTINCT (user_id, resource),
  CONSTRAINT quota_usage_resource_check CHECK (
    resource IN ('documents', 'content_bytes', 'file_bytes', 'embedding_bytes')
  )
);
ALTER TABLE context.quota_usage ENABLE ROW LEVEL SECURITY;
