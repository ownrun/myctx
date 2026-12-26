CREATE DOMAIN app.name AS text CHECK (VALUE ~ '^[a-z][a-z0-9_-]{0,63}$');
CREATE DOMAIN app.color AS text CHECK (VALUE IN ('red', 'green'));
CREATE DOMAIN app.lower AS text CHECK (VALUE = lower(VALUE));
CREATE DOMAIN app.nickname AS text CHECK (VALUE <> '');
CREATE DOMAIN app.changing AS text CHECK (VALUE <> '');
CREATE DOMAIN app.reader AS text CHECK (VALUE <> '');
CREATE TABLE app.items (
  name app.name NOT NULL CHECK (name <> 'admin'),
  note text,
  code text CHECK (code <> ''),
  owner text REFERENCES app.people (name)
);
ALTER TABLE app.items ADD COLUMN later text;
