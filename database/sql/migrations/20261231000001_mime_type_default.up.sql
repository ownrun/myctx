-- The check of the column refuses an empty text, so the default could never be stored.
ALTER TABLE vault.files ALTER COLUMN mime_type DROP DEFAULT;
