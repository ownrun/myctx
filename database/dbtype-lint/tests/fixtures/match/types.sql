CREATE DOMAIN app.word AS text CHECK (VALUE ~ '^[a-z][a-z0-9_]*$');
CREATE DOMAIN app.store_name AS app.word
  CHECK (char_length(VALUE) <= 32)
  CHECK (VALUE NOT IN ('inline'));
CREATE DOMAIN app.title AS text
  CHECK (char_length(VALUE) BETWEEN 1 AND 20)
  CHECK (VALUE !~ '[[:cntrl:]]')
  CHECK (VALUE !~ '^[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]')
  CHECK (VALUE !~ '[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]$');
CREATE DOMAIN app.order_code AS varchar(5) CHECK (VALUE ~ '^[A-Z][0-9]*$');
CREATE DOMAIN app.role AS text CHECK (VALUE IN ('read', 'read_write'));
CREATE TYPE app.mood AS ENUM ('very-happy', 'sad');
-- Without a rule, a type says that the column takes any text. It needs no Rust type.
CREATE DOMAIN app.free_text AS text;
CREATE DOMAIN app.positive AS bigint CHECK (VALUE > 0);

CREATE TABLE app.items (
  code app.order_code NOT NULL,
  store app.store_name NOT NULL,
  title app.title NOT NULL,
  roles app.role[] NOT NULL CHECK (cardinality(roles) < 5),
  mood app.mood,
  body app.free_text,
  size bigint CHECK (size > 0),
  parent text REFERENCES app.items (code)
);
