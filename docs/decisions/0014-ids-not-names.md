# Decide by ID, not by a name someone typed

**Accepted.** People are built. Circles, spaces and tags are not.

## 1. Context

The database recorded who made a change by their username. A person can change
their name, and someone else can take the old one, so the history could show the
wrong person. The administrator was recorded as `context` or `postgres` in the
same columns. To keep people from posing as the administrator, those names and
all that begin like them were reserved. A list like this is easy to get wrong: it
also refused `spaceship`, and it had to be the same in SQL and Rust.

People and circles are not database roles, so nothing else needs these names to be
special.

## 2. Decision

A name is for people to read and type. The database links and decides by ID.

- **Whoever made a change is recorded by the ID of their account.** An empty value
  means that it was not a person: the administrator or the server. `actor_app`
  names the program.
- **There are no reserved names.** A name still has to have the right form, and a
  person and a circle cannot share one.
- **Names are looked up when they are shown**, so a renamed person has their
  current name everywhere, also in old history.

Later, in separate changes:

1. Spaces and circles get an ID, and documents point to it. A name is looked up
   once, when a request comes in.
2. The tags `no-embed` and `travel` change how a document is treated, and some
   document keys contain the source of an import. These become columns.

## 3. Alternatives

- **Extend the list of reserved names.** Every new role or special word would need
  another entry, and a name that somebody already has could not be added.
- **Mark names that are not people, such as `@admin`.** Still text with a special
  meaning, which every reader has to know.
- **Store both the ID and the name.** The name would go out of date.

## 4. Consequences

- The [migration](../../crates/myctx-schema/sql/migrations/20261228000001_people_by_id.up.sql)
  finds the person who had a name at the time of the change, from the renames in the
  audit log. A name that belongs to nobody moves to the reason of the change. An open
  invite from such a name is revoked, because it would count as one from the
  administrator.
- The data inside old audit entries keeps the names from then.
- An account that made a change cannot be deleted. Disable it instead, as before.
- The API and MCP tools return an empty name for the administrator and the server.
  Before, they returned `context` or the name of the program.
