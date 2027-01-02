# Lock in the database, and store files so that they need no lock

**Accepted.** The code works like this.

## 1. Context

Several people, servers and commands can change the same thing at the same moment.
The code protected them in different ways, and nothing said which one to use.

The one that did not fit was `.maintenance.lock`, a file in every encrypted local
store. Every upload, import and copy into such a store held it until the database
had saved the file, and `gc-blobs` held it alone while it deleted. So the code for
uploads, imports and web pages had to know how one kind of store works.
During a clean-up, uploads waited, and failed if it took too long.
Plain local stores and S3 had no such lock and lost nothing.

## 2. Decision

**What we know about a document is protected in PostgreSQL. Stored contents are
written so that they need no protection.**

| What | How it is protected |
| --- | --- |
| Circles, documents, files, approvals | A lock in one short database transaction |
| Slow work: a sync, a large upload, embeddings | A row that says who does it and until when |
| Stored contents | A new file for each upload, and a clean-up that leaves new files alone |
| A key file | The temporary file that replaces it |

### 2.1 In the database

- **Lock, then check again.** For example, Alice replaces `plan.pdf` while Bob removes
  it. Bob waits, sees that the version he chose is no longer current, and gets a conflict.
- **Always in the [same order](#order-of-locks).** In another order, two people can wait for
  each other, and PostgreSQL stops one of them. Name the tables in this order in `FOR SHARE OF` and `FOR UPDATE OF` too. If
  one statement could lock two tables in either order, use two statements.
- **A unique index is the safety net.** It also holds if some code forgets a lock.
- **A lock in memory may only save work**, such as loading the same sign-in keys twice. Another
  server does not see it.

#### Order of locks

A transaction takes only the locks it needs, and skips the rest:

| Order | What | Which one first, if there are several |
| --- | --- | --- |
| 1 | The upload link that is being used | |
| 2 | Stored contents | By checksum |
| 3 | What one person allows their assistants: questions, requests, answers and settings | |
| 4 | The account that an answered request names | |
| 5 | Circles | By name |
| 6 | Records | By ID |
| 7 | Versions of a record, then the rows that say what it was imported from | |
| 8 | Approvals | By ID |
| 9 | The row of a connected account, then who syncs it. The sync only adds new records while it holds the row | |
| 10 | The counter for stored bytes. One lock for the whole server | |
| 11 | Jobs for search by meaning | By model, then record |
| 12 | Jobs for the text of files | By record |

- **After saving a record, a transaction does nothing slow.** From then on it holds the counter, and every
  other save on the server waits for it. So contents are written to the file store before.
- To change several records, lock them all in one statement with `ORDER BY id`.
- An answer that allows a deletion takes lock 3 before 1. This is safe, because nobody who holds 1 waits for 3.
- The rows in `context.record_imports` need no lock of their own. Whoever writes them has locked or just added
  their document, and the daily clean-up deletes them with it. For a file they are only added.
- A save of several records takes 11 and 12 for each one in turn, so neither can always come first. This is safe,
  because whoever waits for a lock in 12 holds its record or no other lock. A worker that starts locks the records first,
  and ends its jobs in transactions of their own. A change of access makes jobs in 12 due after those in 11, and
  skips one that somebody else has.
- A few rare actions still take two of these locks in the other order. PostgreSQL then stops one of
  them, the answer says to try again, and nothing is lost: choosing records for an assistant while the daily clean-up removes
  one of them, deleting a document in the moment its upload link is used, removing one for good while the person allows a
  request about it, asking for a record while it is moved together with another one, saving a file, replacing it or
  going back to an earlier version while somebody uploads the same contents to this file, leaving a circle in the moment
  an owner removes the person, asking for a record while the person leaves its circle and somebody else takes away their
  access to it, remembering what a file was imported from while the clean-up removes that file, enrolling several people at
  once for semantic search while somebody saves several of their files, signing out in the moment an administrator disables
  or merges the account, adding a person to a circle or record while an administrator merges their account, and changing
  records of a circle when, while the change waits, somebody else puts one of them into the circle or lets the person write
  to it. If `myctx users merge` is the one that stops, run it again.

### 2.2 Slow work

Never hold a database lock or a connection while waiting for a mail server, a store or
a model. Save a claim with an end time, do the work, and check the claim in the
transaction that saves the result. If a server stops, another one takes over when
the claim ends.

Taking the claim of a sync changes the revision of the connected account. The sync compares that
revision when it loads the account and in each save, which also covers changes by the owner in the meantime.

### 2.3 Stored contents

- **Write a temporary file, then rename it.** Nobody sees half a file, and every
  upload has a new date.
- **The clean-up goes by age.** `gc-blobs` deletes only contents that no file uses and
  that are older than the [grace period](../../crates/myctx-admin/src/blobs/gc.rs). That is
  at least a day, much longer than the time from the rename until the database has
  saved the upload.
- **All kinds of stores follow the same rule**, so code outside a store does not
  need to know which one it uses.

### 2.4 Key files

Only `keys rewrap` replaces a file that others use. For key 1 it creates
`.gen-1.age.rewrap`, which fails if the file exists. Then it checks that the key file is still the one it
read, writes the new one and renames it over the old one. So the temporary file is
the lock, and the rename ends it. S3 does the same with a condition on the write.

If the command is stopped halfway, the temporary file can stay. The next `keys rewrap`
refuses, names the file and asks to delete it. The old key file still works.

New keys and new stores need no lock. Their files are published only if none exists.

## 3. Alternatives

- **Keep `.maintenance.lock`.** It protected uploads from a clean-up with a very short
  grace period, but only in one kind of store.
- **Hide the lock inside the store.** The store does not know when the database has
  saved the file, so the lock would end too early to help.
- **Use a database lock for the clean-up.** Each upload would hold a connection until its
  contents are written.
- **Lock the `keys` folder.** The lock ends by itself when a command crashes, but it is
  a second kind of lock for a case that almost never happens.

## 4. Consequences

- Uploads no longer wait for a clean-up or fail because of it.
- `gc-blobs --allow-short-grace` is safe only while nobody uploads or copies contents.
  That was already its rule. Encrypted local stores lost their extra protection.
- Two clean-ups can run at once. The second finds some contents already gone.
- An existing `.maintenance.lock` stays and does nothing, so going back to an older
  version works. That version does not open a store that was created without the file,
  until someone adds an empty one.
- Backups still must not run during maintenance. No lock ever covered that.

**[0026](0026-clean-up-in-the-worker.md#51-one-claim-per-database) proposes one claim in PostgreSQL** for clean-up, upload expiry and draining, file moves, verification and backups. It also explains [when a pending deletion prevents takeover](0026-clean-up-in-the-worker.md#52-a-deletion-can-outlive-its-ticket).

## 5. What is left

`.maintenance.lock` is gone since [#344](https://github.com/ownrun/myctx/pull/344). Its tests check
that a clean-up during an upload keeps the new contents, and that only one of several `keys rewrap`
at once succeeds.

The [order of locks](#order-of-locks) is the one of [decision 0019](0019-standalone-files.md). Tests
let two people change the same record, and let the clean-up run at the same time.
