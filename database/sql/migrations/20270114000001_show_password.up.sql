-- A request to the phone is for the list of a password manager, or for the one secret that an assistant asked for.
ALTER TABLE ingest.password_sign_ins
DROP CONSTRAINT password_sign_ins_pkey,
ADD COLUMN request_id uuid REFERENCES context.action_requests (id) ON DELETE CASCADE,
ADD CONSTRAINT password_sign_ins_one UNIQUE NULLS NOT DISTINCT (plugin_id, request_id);
CREATE INDEX password_sign_ins_request ON ingest.password_sign_ins (request_id);
