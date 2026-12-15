-- Exercise the stories in a disposable, migrated database and discard the data.
\set ON_ERROR_STOP on
BEGIN;
\ir stories.sql
ROLLBACK;
