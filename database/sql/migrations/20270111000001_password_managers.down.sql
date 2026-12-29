-- The older server has no password managers. Delete them in the console first, or this fails.
DROP TABLE ingest.password_sign_ins;
DROP TABLE ingest.password_lists;

ALTER DOMAIN context.plugin_kind DROP CONSTRAINT plugin_kind_check;
ALTER DOMAIN context.plugin_kind ADD CONSTRAINT plugin_kind_check CHECK (value IN ('imap', 'paperless'));

COMMENT ON TABLE ingest.plugins IS
'Mailboxes and Paperless servers of a person. Row rules limit access to the owner.';
