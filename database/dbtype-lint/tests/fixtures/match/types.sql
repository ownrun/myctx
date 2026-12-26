CREATE DOMAIN app.word AS text CHECK (VALUE ~ '^[a-z][a-z0-9_]*$');
CREATE DOMAIN app.store_name AS app.word
  CHECK (char_length(VALUE) <= 32)
  CHECK (VALUE NOT IN ('inline'));
CREATE TABLE app.items (
  store app.store_name NOT NULL,
  title text NOT NULL,
  role text CHECK (role IN ('read', 'read_write')),
  body text,
  size bigint CHECK (size > 0),
  CONSTRAINT items_title_check CHECK (
    char_length(title) BETWEEN 1 AND 20
    AND title !~ '[[:cntrl:]]'
    AND title !~ '^[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]'
    AND title !~ '[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]$'
  )
);
