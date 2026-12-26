-- Give the text of a document a type that holds its limit. A longer text stops the upgrade.
CREATE DOMAIN context.document_body AS text CHECK (char_length(value) <= 250000);
ALTER TABLE context.documents ALTER COLUMN body TYPE context.document_body;
