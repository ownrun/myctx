# Set up the database once, then leave the administrator out

**Accepted.** `setup.sql` and bootstrap no longer call anything `myctx_owner` owns, and owner commands require its login. Bootstrap logs in as the owner first, keeps no marker and sends hashed passwords. The server requires its exact schema. `setup.sql` is the one definition of the setup. `db check` and the server share [one access check](../../crates/myctx-schema/sql/check.sql). Verified remote connections are not built

## 1. Context

myctx needs its own PostgreSQL roles, two extensions and a database owned by
`context`. The steps are written down several times: in `db bootstrap`, in
the Compose and demo scripts and in the setup guide.

Three things follow from this:

- After setup the administrator still connects to a database that `context`
  owns, to update roles, restore a backup or run bootstrap again. The owner
  can place functions there that then run as the administrator. `SET ROLE
  context` does not help, because such a function can switch back.
- `db bootstrap` keeps a "pending" or "ready" marker and disables the runtime
  login until migrations finish. The server itself does not check whether the
  schema matches its version, so an upgrade has no such protection.
- A remote database is used without verifying its certificate unless the
  operator asks for it.

## 2. Decision

**The administrator only works on an empty database.** The owner `myctx_owner` runs migrations and restores. The server and worker use `myctx_runtime`, which owns nothing.

| Step | Login | When |
| --- | --- | --- |
| Create roles and extensions, set passwords, hand over the database | `postgres` | Once |
| Migrate, grant, check and restore | `myctx_owner` | Every release |
| Serve and run the worker | `myctx_runtime` | Always |

[0026](0026-clean-up-in-the-worker.md#2-database-roles) renames the application roles and keeps the same two logins.

- **One definition.** `setup.sql` holds the roles, extensions, database owner
  and search path for every kind of installation. Running it again corrects
  them. It pins its own `search_path` and calls nothing that `myctx_owner` owns.
- **Real logins.** Owner commands require a session that logged in as
  `myctx_owner`. They refuse the administrator, also after `SET ROLE`.
- **Bootstrap logs in as the owner first.** If that works, it migrates and
  checks, and the administrator never connects. If the login is refused and an
  administrator password is set, it sets up the database in one transaction,
  but only if the database is empty and none of its roles exist.
  Otherwise it reports the wrong password. It never resets a password or
  enables a login that someone disabled.
- **No marker.** The owner of the database is the state.
- **The server requires its exact schema.** It refuses to start unless the
  applied migrations are the ones it was built with. The runtime login may
  read their versions, checksums and results, nothing else in that table.
- **One access check.** `db check` and the server share one check of the role
  attributes and memberships, the database owner and the right to create
  temporary objects or objects in `public`. A restored or hand-made database
  gets the same scrutiny as a new one.
- **Passwords are hashed before they are sent.** PostgreSQL receives a
  SCRAM-SHA-256 verifier. Treat it as a secret too.
- **Remote connections are verified.** Without an explicit `sslmode`, every TCP
  connection except loopback uses `verify-full`. This comes in two releases.
  The first sets the mode in every shipped template and warns when it is
  missing. The second changes the default.

## 3. Alternatives

- **One command for every installation.** On a systemd host each role is a
  separate system user without a password, so one process cannot log in as
  all of them. Those hosts run the same `setup.sql` and `db migrate`.
- **Keep the marker in a role comment.** It works on managed services, but only
  protects the first start and needs a second lookup for older installations.
- **Let a server run on a newer schema.** It would allow replacing instances one
  at a time, but some migrations break older servers. Upgrades stop the
  server first. If that must change, record the oldest compatible version.
- **Guess from the host name whether a connection is private.** Private names
  can contain dots and remote names can lack them.

## 4. Consequences

- Role changes, such as the connection limit, need the administrator. Make them
  while connected to the `postgres` database, not to `context`.
- `pgvector` belongs in the first setup. Adding it later is the one exception to
  the rule. Check first that `public` holds nothing unexpected.
- Databases restored or prepared by hand can use bootstrap for upgrades.
- An installation that stopped halfway under v0.1.8 keeps its login disabled.
  Bootstrap reports it and names the statement that enables it.
- Remote databases with a private certificate authority, such as Amazon RDS,
  need its certificate file.
- Services that only accept readable passwords, such as Neon, are not
  supported by bootstrap.
