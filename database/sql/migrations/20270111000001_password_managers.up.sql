-- Bitwarden and Vaultwarden.
ALTER DOMAIN context.plugin_kind DROP CONSTRAINT plugin_kind_check;
ALTER DOMAIN context.plugin_kind ADD CONSTRAINT plugin_kind_check
CHECK (value IN ('imap', 'paperless', 'bitwarden'));

CREATE TABLE ingest.password_lists (
  plugin_id uuid PRIMARY KEY REFERENCES ingest.plugins (id) ON DELETE CASCADE,
  list context.sealed_value NOT NULL,
  read_at timestamptz DEFAULT now() NOT NULL
);
ALTER TABLE ingest.password_lists ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.password_lists IS
'What the items of a password manager are called, encrypted. It holds no secrets of the items.';

CREATE UNLOGGED TABLE ingest.password_sign_ins (
  plugin_id uuid PRIMARY KEY REFERENCES ingest.plugins (id) ON DELETE CASCADE,
  sign_in context.sealed_value NOT NULL,
  ends_at timestamptz NOT NULL,
  polled_at timestamptz
);
ALTER TABLE ingest.password_sign_ins ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.password_sign_ins IS
'A password manager that waits until the person approves on their phone. It stays out of the write-ahead log.';

COMMENT ON TABLE ingest.plugins IS
'Mailboxes, Paperless servers and password managers of a person. Row rules limit access to the owner.';
