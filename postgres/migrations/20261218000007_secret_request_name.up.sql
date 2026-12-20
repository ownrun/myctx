-- Capture the display hint at request time. Keep it out of client identity,
-- grant matching and the audit log. Older requests have no recorded name.
ALTER TABLE vault.secret_approvals ADD COLUMN reported_name text
  CHECK (octet_length(reported_name) BETWEEN 1 AND 80);
ALTER TABLE vault.secret_approvals ALTER COLUMN reported_name
  SET DEFAULT nullif(current_setting('myctx.reported_name', true), '');
