# Let the worker clean up, and keep the owner for commands

**Proposed.** It changes [who cleans up in 0019](0019-standalone-files.md).

## 1. Why

The database has two logins. The server and the worker use `myctx_mcp`, which has few rights. Updates and management commands use `context`, the owner, for whom no access rule applies.

**Only the daily clean-up does not fit.** `myctx gc` runs each day without a person, but as the owner:

- The login of the owner has to be on the server all the time, if it has a password.
- With [a key from outside](0025-key-from-outside.md), nobody is there each day to bring the key for it.
- On a host, it runs with the right to open every file on the machine.
- On Railway it cannot reach the files. They stay until a person deletes them by hand.

## 2. Decision

**What runs all the time has few rights. The rights of the owner exist only while a command runs.**

| | Login | Rights | Reads `config.toml` | Key, if the config is encrypted |
| --- | --- | --- | --- | --- |
| Server | `myctx_mcp` | Those of one person for each request | Yes | At each start |
| Worker | `myctx_mcp` | Those of one person, or its own few for queues and the clean-up | Yes, the same | At each start, at its own address |
| Commands for the database, such as `db migrate`, `users` | `context` | The owner | No | None |
| Commands for the server, such as `doctor`, `gc` | `myctx_mcp` or none | Those of the server | Yes | `--key-file` |
| Commands for both, such as `migrate-blobs` | `context` | The owner | Yes | `--key-file` |

### 2.1 The two logins

- **`db_url` in `config.toml` is the login of the server. `DATABASE_URL` is the login of the owner.** Neither replaces the other. The server and the worker do not read `DATABASE_URL`.
- **The login of the owner is never in `config.toml`,** also not in the encrypted part. Otherwise the server would open it at each start.
- **Where PostgreSQL runs on the same machine, the owner needs no password.** PostgreSQL checks the user of the system. Elsewhere a person gives the command `DATABASE_URL_FILE`, which can be `/dev/stdin`.
- **The setup job of the one-click installations keeps the password of the owner,** because it updates the database by itself. The server and the worker do not get it.
- **A command that uses both stops if they are not the same database.** Otherwise it could mix a copy with the real one. Today nothing checks that. The command takes a lock through one login and looks for it through the other.

### 2.2 The clean-up

**The worker cleans up once a day,** and so does `myctx serve --with-worker`. The service `gc` in the Compose files and the systemd timer go away. `myctx gc` stays for a person, for example with `--dry-run`. It does the same with the login of the server.

**PostgreSQL decides what goes.** `myctx_mcp` gets no right to delete rows. It may call these functions, and the role for requests may not:

| Function | What it does |
| --- | --- |
| Empty the trash | Removes records and versions whose days are over. It checks the date itself |
| Renew what came from the texts | Makes the list of words again, and the samples that PostgreSQL keeps of texts |
| Forget unused contents | Removes the entries of stored contents that no record uses |
| List the copies in use | Names all of them, also those of uploads that are not finished. It does not say who uses them |
| Note the unused copies | Saves when the clean-up first saw that nothing uses a copy, and names those that may go |

- **The list must be complete,** so the function reads past the access rules. If it fails or names a store that the server does not know, nothing is deleted. This check exists today.
- **A copy goes 24 hours after the clean-up first saw that nothing uses it,** if still nothing does. This also holds for a copy that another one replaced, and for one that the database never knew. `keep_unused` in `[files]` makes the time longer, never shorter.
- **What protects an upload today stays:** no copy goes that is younger than 24 hours or `multipart_session_ttl`. The note in PostgreSQL decides which copies are old enough, and the store still compares the date of the copy directly before it deletes.
- **So a backup needs no lock against the clean-up,** if it ends within 24 hours after its dump started. Keys, the config and the commands that move files still must not change anything during a backup.
- **Only one clean-up runs at a time,** and never beside a command that moves files. Both take the same lock in PostgreSQL. PostgreSQL also saves when the last run ended, so a restart does not start another one. After an error, it tries again in an hour.
- **`clean_up = false` in `[worker]` turns it off.** The guide for restoring uses it. An older database does not know newer files and has an older trash, so the first run could remove what the person wants to get back.

## 3. What it risks

**Somebody who takes over the server can empty the trash at once, and not only once a day.** That is little more than today. They can already act for each person, delete a record with no days in the trash, and delete stored files. Only a backup helps against that, as today.

**They still cannot become the owner.** So they cannot change the access rules, remove entries of the audit log, or plant something in the database that survives a new server.

## 4. Alternatives

- **One login that can also take the role of the owner.** One password less where the owner has one. But whoever takes over the server, or injects one query, can become the owner and change the database for good. #124 closed a hole that allowed this.
- **One role for everything.** Many queries of myctx check no access themselves, because PostgreSQL does it. As the owner, they would return the records of everybody.
- **The login of the owner in the config, in a part with a key of its own.** Then a person has two keys to keep.
- **A login of its own for the clean-up.** One more secret that has to be on the server all the time.
- **The clean-up stays a program of its own, with the login of the server.** Then a third program waits for the key at each start, and on Railway it still cannot reach the files.

## 5. Consequences

- **An existing server only has to remove the old clean-up service** or timer. If it stays, `myctx gc` stops with an error where it has no config.
- **On a host, the clean-up no longer needs the right to open every file.** The other commands for both still do. [#943](https://github.com/ownrun/myctx/issues/943) is about them.
- **Who runs `myctx serve` without a worker has no clean-up.** The Trash page says that records are overdue, as today.
- **The clean-up also works on Railway,** if the process with the volume runs the worker.
- **A file stays one or two days longer** after its record is gone.
- **Old rows leave the files of the database later.** Today `myctx gc` runs `VACUUM`, which a function cannot do. PostgreSQL does it by itself, if nobody turned that off.

## 6. Building it

1. The functions, each with a test that the server can do nothing else with it. One test has files of several people, and none of them may go.
2. `myctx gc` with the login of the server, the 24 hours, `keep_unused` and the lock. Tests: an open upload, a copy that the database does not know, and a dump that is taken before a clean-up.
3. The daily run in the worker, and `clean_up`.
4. The check that both logins reach the same database.
5. Remove `gc` from the Compose files and the systemd units, and change the guides about permissions, backups and restoring.

**What was tried:** PostgreSQL 18 with the tables and rules of myctx, without records. With functions like the first four, the login of the server emptied the trash, renewed the words and samples, and removed an unused entry. It could not delete a row itself, become the owner, or call the functions in a request. The lock told the same database from a copy. Not tried: myctx itself, the notes, and large tables.
