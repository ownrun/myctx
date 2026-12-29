-- Storage used by each person.

-- Who pays for what: the ID of a record for its title and text, and the ID of a version for its contents. If several
-- versions of a file have the same contents, only one of them is here.
CREATE TABLE context.quota_objects (
  kind context.quota_resource NOT NULL CHECK (kind IN ('content_bytes', 'file_bytes')),
  object_id uuid NOT NULL,
  user_id uuid,
  PRIMARY KEY (kind, object_id)
);
ALTER TABLE context.quota_objects ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.quota_usage (
  user_id uuid,
  resource context.quota_resource NOT NULL,
  used bigint NOT NULL CHECK (used >= 0),
  period_start timestamp without time zone,
  CONSTRAINT quota_usage_user_id_resource_key UNIQUE NULLS NOT DISTINCT (user_id, resource)
);
ALTER TABLE context.quota_usage ENABLE ROW LEVEL SECURITY;
