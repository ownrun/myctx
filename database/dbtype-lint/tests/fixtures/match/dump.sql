\restrict example
SET standard_conforming_strings = on;

CREATE DOMAIN app.word AS text
	CONSTRAINT word_check CHECK ((VALUE ~ '^[a-z][a-z0-9_]*$'::text));

ALTER DOMAIN app.word OWNER TO app;

CREATE DOMAIN app.store_name AS app.word
	CONSTRAINT store_name_check CHECK ((char_length((VALUE)::text) <= 32))
	CONSTRAINT store_name_check1 CHECK (((VALUE)::text <> 'inline'::text));

CREATE DOMAIN app.title AS text
	CONSTRAINT title_check CHECK (((char_length(VALUE) >= 1) AND (char_length(VALUE) <= 20)))
	CONSTRAINT title_check1 CHECK ((VALUE !~ '[[:cntrl:]]'::text))
	CONSTRAINT title_check2 CHECK ((VALUE !~ '^[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]'::text))
	CONSTRAINT title_check3 CHECK ((VALUE !~ '[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]$'::text));

CREATE DOMAIN app.order_code AS character varying(5)
	CONSTRAINT order_code_check CHECK (((VALUE)::text ~ '^[A-Z][0-9]*$'::text));

CREATE DOMAIN app.role AS text
	CONSTRAINT role_check CHECK ((VALUE = ANY (ARRAY['read'::text, 'read_write'::text])));

CREATE TYPE app.mood AS ENUM (
    'very-happy',
    'sad'
);

ALTER TYPE app.mood OWNER TO app;

CREATE TABLE app.items (
    store app.store_name NOT NULL,
    roles app.role[] NOT NULL
);

ALTER TABLE app.items OWNER TO app;
ALTER TABLE ONLY app.items
    ADD CONSTRAINT items_pkey PRIMARY KEY (store);
ALTER TABLE app.items ENABLE ROW LEVEL SECURITY;

\unrestrict example
