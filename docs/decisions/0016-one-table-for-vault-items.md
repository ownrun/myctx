# Keep files and secret fields in one table

**Proposed**

## 1. Context

A document can have files and secret fields. For the reader both are things in its
vault, and a secret file and a secret field need the same approval. The database
treats them as two unrelated things:

| | File | Secret field |
| --- | --- | --- |
| One row is | One version of one file | All fields of a document together |
| A change | Adds a row with a new ID | Rewrites the row, and copies all fields to a history table |
| An approval points to | The ID of the version | The field name and a version number of the whole document |
| Removing it | Archives it. It can be restored | Drops it from the row. The last field cannot be removed |
| Earlier versions for a new reader | From the version current at that moment | From the next saved version |
| Two people save at once | Each replaces an exact version | Compares the version of the whole document |

Each rule exists twice, in two forms. An approval must work out from the encrypted text which fields a save has changed. A save can replace
a version that the person never saw
([#252](https://github.com/ownrun/myctx/issues/252)).

## 2. Decision

The table `vault.items` replaces the tables `vault.files`, `vault.secrets` and
`vault.secret_versions`. An item is a file or a field, and one row is one version of it.

| Column | Meaning |
| --- | --- |
| `id`, `document_id`, `kind` | `kind` is `file` or `field` |
| `series_id`, `revision` | The versions of one item, counted from 1 |
| `name`, `description`, `is_secret` | A field is always secret |
| `replaced`, `archived_at` | A newer version exists. Not current since then |
| `created_by`, `created_at` | Who added this version, and when |
| `sha256`, `size_bytes`, `mime_type`, `external_uri` | Only for a file |
| `value` | Only for a field: the encrypted value |

### 2.1 Rules for both kinds

- **An ID is one exact version.** A change adds a row and marks the old one as replaced.
  Links and approvals use the ID. A trigger refuses any change to the kind, the value,
  the checksum and the name of a field, also in old versions. Today the server cannot
  write to the history of fields at all, so this needs its own test.
- **A save names the version it replaces**, or says that the item is new. If that is no
  longer true, the save is refused with a conflict. A form with several fields saves all
  of them or none.
- **Saving the same value again changes nothing**, so approvals stay. The server decrypts
  and compares, as today.
- **Removing an item archives it.** Its approvals end. It can be restored, unless another
  current field has its name.
- **A save locks the document** (`FOR NO KEY UPDATE`). Other saves, new shares and
  requests of assistants wait for it. This keeps the limits on fields exact, and a request
  never misses a field that is being saved.
- **A request for a field that does not exist can never be approved.** It ends when a
  field with that name is added or restored. The assistant gets the same answer as for a
  field that exists, as today.
- **The role on the document decides**, as today. Nothing here gives a person or an
  assistant a new right, except in [2.4](#24-what-changes-for-people).
- **One row rule protects secret items**: only the console opens them. An assistant
  needs an approval, which one function checks. A field gets the rules that a secret
  file has today.
- **Opening a secret item in the console is recorded.** Today only fields are. A viewer
  loads one file with many requests, so only the first one of a person in a short period
  counts. The route in the console records it before it sends the file, not the shared
  code that also reads files for search.
- **`allow_secrets` closes both kinds.** Today the console still opens secret files when
  it is off.

### 2.2 How code for files stays away from fields

`vault.files` stays as a view of the items that are files, with the column names of today.
It applies the row rules of the person who asks. Everything that is only about files keeps
using it: lists, counts, uploads, downloads, page text, embeddings, quotas and
`gc-blobs`. Only code for fields and the shared rules use `vault.items`. Without the view,
each of these places could show a field as a file.

The audit log records named columns of an item, never `value`. Each rule for reading the
log gets a case for `vault.items` and a test that denies access, because some of them allow
a table that they do not know.

### 2.3 What stays different

- **The value of a field stays in its row, encrypted with the key for secrets.** It never
  goes to `vault.blobs`: contents are found there by checksum, and the checksum of a
  short password can be guessed. It also shows who has the same password.
- **The contents of a file stay in a store.** Whether they are encrypted depends on the
  store, as in [decision 0003](0003-blob-encryption.md). A store on another host is
  always encrypted. For a local one it is a choice. **Secret** says who can open a file,
  not how it is stored.
- **A current field name is unique in its document.** An assistant asks by name. Files
  can share a name.
- **Only files count against the file quota.** Fields keep a limit on their number and
  size.

### 2.4 What changes for people

- A person who gets access to a document can also see the field values that were current
  at that moment, after they are replaced. They could open them that day. For files it
  is already so. **This also applies to people who have access already.**
  [The sharing guide](../sharing.md#what-new-members-can-see) promises that old values stay
  hidden, so it and the changelog must say this.
- The last field of a document can be removed, and a removed field can be restored.
- The history is per field, not per document.
- With `allow_secrets` off, the console no longer opens secret files.
- The owners of a document see who opened its secret files in the console.
- MCP tools keep their inputs and results.

### 2.5 Words

| Word | Meaning |
| --- | --- |
| Owner | Has the role `owner` on the document, and so controls its items |
| Creator | Added this version. Never changes, and gives no rights |
| Payer | Whose quota an item counts against. Starts as the creator |

An item has no owner of its own. The payer stays in `context.quota_objects`, because it
moves when two accounts are merged
([#218](https://github.com/ownrun/myctx/issues/218)) and the creator does not.

## 3. Upgrade

One migration, while the server is stopped:

1. **Stop if a value is not encrypted**, and say to run `db encrypt-secrets` of v0.1.10
   first. Nothing is changed.
2. **Rename `vault.files` to `vault.items` and add the missing columns.** The rows keep
   their IDs, so links, approvals, page text and search data stay valid.
3. **Turn each change of a field into a row.** `changed_fields` names the fields of a
   save. The encrypted text cannot be compared, because `db encrypt-secrets` wrote
   other text for the same value in each version. A field that was removed and added
   again starts a new series. Names stay byte for byte, because a value cannot be
   decrypted under another name. The stricter rules for file names do not apply to them.
4. **Point each "Always allow" to the row of its field.** Open requests and one-time
   approvals are deleted. They last only minutes, and the server is stopped.
5. **Replace `from_secret_version` with the date of access.** The rules for old entries of
   the audit log already need that date too.
6. **Check, then drop the old tables.** The current fields must be equal, each approval
   must have its item, and each earlier version must have the same fields as before.
   Otherwise the migration stops and changes nothing.

No value is decrypted, so the migration needs no key: a value is bound to its document
and field name, and both stay.

`myctx db revert` can rebuild the old tables, also after later changes. Who removed a
field comes from the audit log. `from_secret_version` becomes 1 + the last version saved
before the access began.

A prototype of steps 2 to 4 and 6 ran on sample data with replaced, removed and re-added
fields. All checks passed, both ways. Reading, adding, locking and changing files through
the view worked too, and a field could not be changed through it. Nothing ran on real data
or with the new row rules.

The SQL, the server, the API and the console change in one pull request, because the
version number of the whole document disappears from all of them.

## 4. Alternatives

- **A second table `vault.fields`, also with one row per version.** The closest
  alternative. It needs no view, code for files cannot meet a field, and both tables can call
  the same functions. But approvals need two targets, and policies, triggers, history and
  the audit log need two cases, each with its tests. That is how the two grew apart.
- **One table for the common part and one for each kind.** Every query needs a join, and
  PostgreSQL cannot easily ensure that the matching row exists.
- **Store a field as a small encrypted file.** One way to store everything, but reading a
  password would need the file store, and a checksum of it would be in the database.
- **Encrypt everything that is secret in one way, with the key for secrets.** The two
  keys protect different things: a store can be on another host, and has replaceable
  keys. Large files need to be read in parts.
- **Unlock secrets with an outside password manager at each read.** An assistant works
  when nobody is there to unlock it. Unlocking once when the server starts is possible
  later, because the server already reads its keys from files.

## 5. Consequences

- One set of row rules, one approval target, one history and one save. Functions that
  compare encrypted text, count document versions of secrets and copy all fields go away.
- A save stores only what changed. Today it stores every field again.
- Old entries of the audit log keep the names `vault.files` and `vault.secrets`. The rules
  still have a case for them.
- A field that is renamed needs a new value, because the old one is bound to its name.
- An older console does not work with the new API. It is part of the server, so a reload
  is enough.
- [Decision 0005](0005-secret-read-approvals.md) and
  [decision 0011](0011-database-boundary.md) describe approvals by field version and
  encrypted text that is compared. They get a link to this record.

## 6. Not part of this

- IDs for circles and spaces, as planned in [decision 0014](0014-ids-not-names.md).
- One start of access for documents too, instead of `from_version`.
- One format and replaceable keys for all encrypted values, including the passwords of
  sources.
- Removing contents that older versions kept in the database (`vault.blobs.data`).

## 7. Questions

1. Is it right that `allow_secrets` also closes secret files in the console? People who
   protected files with the setting off would have to turn it on, which needs a key.
2. Is it right that a new reader sees the field values from the moment they got access?
   The alternative is to hide a value as soon as it is replaced, for files too.
3. One table with a view for files, or two tables with the same shape? This record proposes
   one table.
