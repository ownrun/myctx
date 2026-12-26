CREATE DOMAIN app.name AS text CHECK (VALUE ~ '^[a-z][a-z0-9_-]{0,63}$');
CREATE DOMAIN app.color AS text CHECK (VALUE IN ('red', 'green'));
CREATE DOMAIN app.lower AS text CHECK (VALUE = lower(VALUE));
CREATE TABLE app.items (
  name app.name NOT NULL,
  note text,
  code text CHECK (code <> ''),
  owner text CHECK (owner <> '') REFERENCES app.people (name)
);
