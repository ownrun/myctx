# Lock in the database, and store files so that they need no lock

**Accepted.** Most of the code already works like this. [Section 5](#5-what-changes) lists what does not.

## 1. Context

Several people, servers and commands can change the same thing at the same moment.
The code protects them in different ways, and nothing says which one to use.

The one that does not fit is `.maintenance.lock`, a file in every encrypted local
store. Every upload, import and copy into such a store holds it until the database
has saved the file, and `gc-blobs` holds it alone while it deletes. So the code for
uploads, imports and web pages has to know how one kind of store works.
During a clean-up, uploads wait, and fail if it takes too long. The disk must support
file locks, which some network drives do not.
Plain local stores and S3 have no such lock and lose nothing.

## 2. Decision

**What we know about a document is protected in PostgreSQL. Stored contents are
written so that they need no protection.**

| What | How it is protected |
| --- | --- |
| Documents, circles, files, secrets, approvals | A lock in one short database transaction |
| Slow work: a sync, a large upload, embeddings | A row that says who does it and until when |
| Stored contents | A new file for each upload, and a clean-up that leaves new files alone |
| A key file | The temporary file that replaces it |

### 2.1 In the database

- **Lock, then check again.** For example, Alice replaces `plan.pdf` while Bob removes
  it. Bob waits, sees that the version he chose is no longer current, and gets a conflict.
- **Always in the same order:** circle, document, version of a file, entry. In
  another order, two people can wait for each other, and PostgreSQL stops one of
  them. Name the tables in this order in `FOR SHARE OF` and `FOR UPDATE OF` too. If
  one statement could lock two tables in either order, use two statements.
- **A unique index is the safety net.** It also holds if some code forgets a lock.
- **A lock in memory may only save work**, such as loading the same sign-in keys twice. Another
  server does not see it.

### 2.2 Slow work

Never hold a database lock or a connection while waiting for a mail server, a store or
a model. Save a claim with an end time, do the work, and check the claim in the
transaction that saves the result. If a server stops, another one takes over when
the claim ends.

### 2.3 Stored contents

- **Write a temporary file, then rename it.** Nobody sees half a file, and every
  upload has a new date.
- **The clean-up goes by age.** `gc-blobs` deletes only contents that no file uses and
  that are older than the [grace period](../../server/myctx-files/src/gc.rs). That is
  at least a day, much longer than the time from the rename until the database has
  saved the upload.
- **All kinds of stores follow the same rule**, so code outside a store does not
  need to know which one it uses.

### 2.4 Key files

Only `keys rewrap` replaces a file that others use. It creates `.gen-1.age.rewrap`,
which fails if the file exists. Then it checks that the key file is still the one it
read, writes the new one and renames it over the old one. So the temporary file is
the lock, and the rename ends it. S3 does the same with a condition on the write.

If the command is stopped halfway, the temporary file can stay. The next `keys rewrap`
refuses, names the file and asks to delete it. The old key file still works.

New keys and new stores need no lock. Their files are published only if none exists.

## 3. Alternatives

- **Keep `.maintenance.lock`.** It protects uploads from a clean-up with a very short
  grace period, but only in one kind of store.
- **Hide the lock inside the store.** The store does not know when the database has
  saved the file, so the lock would end too early to help.
- **Use a database lock for the clean-up.** Each upload would hold a connection until its
  contents are written.
- **Lock the `keys` folder.** The lock ends by itself when a command crashes, but it
  still needs a disk with file locks.

## 4. Consequences

- Uploads no longer wait for a clean-up or fail because of it.
- `gc-blobs --allow-short-grace` is safe only while nobody uploads or copies contents.
  That is already its rule. Encrypted local stores lose their extra protection.
- Two clean-ups can run at once. The second finds some contents already gone.
- An existing `.maintenance.lock` stays and does nothing, so going back to an older
  version works. That version does not open a store that was created without the file,
  until someone adds an empty one.
- Backups still must not run during maintenance. No lock ever covered that.

## 5. What changes

1. **Remove `.maintenance.lock`** from uploads, imports, `migrate-blobs`, `rotate-gen`,
   `gc-blobs`, `keys`, `doctor` and `local-qualify`. Before that, add two tests: a
   clean-up during an upload keeps the new contents, and of two `keys rewrap` at
   once, one is refused.
2. **Syncs** hold a connection for their lock.
   [#295](https://github.com/ownrun/myctx/pull/295) replaces it with a claim.
3. **The order of locks for files** comes with the entries in
   [#318](https://github.com/ownrun/myctx/pull/318), with tests in which two people change the same file.
