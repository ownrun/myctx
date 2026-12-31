# Keep the current SQL in files, migrate only tables and data

**Accepted.** Built

**Changed on 2026-12-31:** the SQL files are in the crate that loads them. Before, they were in `database/sql/`.

## 1. Context

PostgreSQL decides who can read or change a record
([decision 0011](0011-database-boundary.md)). The rules were spread over all
migrations. A later migration replaced a function, renamed it or edited its text
in place, so the current version of a rule was in no file. To review a rule you
had to build a database and read it there. Grants had their own layers of
functions, each calling the one before.

## 2. Decision

All SQL of the database is in the folder `sql/` of `myctx-schema`. The files in
`tables/` and `rules/` have the same names, one for each topic.

- **[`rules/`](../../crates/myctx-schema/sql/rules/) has the current rules**: functions,
  policies, triggers, views and grants. Edit them in place. Nothing in the
  database depends on how a rule looked before.
- **[`migrations/`](../../crates/myctx-schema/sql/migrations/) changes tables and data.** One
  baseline replaces the migrations before it.
- **[`tables/`](../../crates/myctx-schema/sql/tables/) shows the tables as they are now.** It is
  for reading and never runs on an installation.
- **Tests are next to what they test.** `rules/05_sharing.sql` has its tests in
  `rules/05_sharing.tests/`. They need their own folder, because the server
  embeds every SQL file that is directly in `rules/`.

A [test](../../crates/myctx-schema/tests/upgrades.rs) builds one database from the
migrations and one from `tables/`, loads the rules into both and compares them
with a [query](../../crates/myctx-schema/sql/helpers/list_objects.sql) that lists all
objects and stored rows. It names each table, column, check or rule that differs.
So a migration cannot forget to update `tables/`, and `tables/` cannot show
something that no migration creates. New files need no registration. Another test
reverts each migration and expects the state from before it.

`myctx db migrate` removes the old rules, runs new migrations and loads the rules
of its version, all in one transaction. If anything fails, the database stays as
it was. If neither the migrations nor the rules changed, it leaves the rules
alone. The database records which rules it has, and the server starts only on its
own.

## 3. Alternatives

- **Write only the rules as files and keep all migrations.** Old migrations
  create and drop rules themselves. They would clash with the files, and undoing
  one would bring back old rules.
- **Generate migrations from the files.** The tool would have to understand all
  that we use, such as grants and row rules. A mistake there can open access.
- **Write a snapshot of the database to a file in CI.** Readable, but nobody edits
  it, so a change still has to be written as a migration that replaces a function.

## 4. Consequences

- A change to a rule is a normal diff in one file and needs no migration.
- A change to a table needs a migration and the same change in `tables/`.
- The types of text columns are in `tables/` too. PostgreSQL checks a type before a
  trigger runs, so a trigger cannot clean up such a value. The server does that.
- A migration cannot use the rules, because they are gone while it runs. The
  functions that columns call are part of the tables.
- An upgrade locks all tables until it ends. The server is stopped then anyway.
- After `myctx db revert` only the owner has access, until the older version loads
  its rules with `myctx db migrate`.
- The comparison does not show how a migration treats existing data. A migration
  that rewrites data needs its own test.
- PostgreSQL does not look up the tables that a PL/pgSQL function uses until it
  runs. Only a test that calls the function finds a wrong name.
- The roles must exist before the first migration.
- An upgrade starts from v0.2.0 or later. [`myctx-schema`](../../crates/myctx-schema/src/upgrade.rs)
  refuses an older database, which has to go through v0.2.0 first. So the code for
  databases from before the baseline is gone.
