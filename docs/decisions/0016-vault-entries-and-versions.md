# Give files and secret fields one entry and exact versions

**Replaced** by [decision 0019](0019-standalone-files.md). There are no entries and no secret fields any
more, and a file has one name for all its versions. What stays is that a version never changes, and that
people see what was current when they got access. No release contains the entries.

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

A file or a secret field is an **entry**. What it contained at some point is a **version**.
Three tables replace `vault.files`, `vault.secrets` and `vault.secret_versions`:

| Table | One row is | Columns |
| --- | --- | --- |
| `vault.entries` | A file or a field of a document | `document_id`, `kind`, `name` of a field, `is_secret`, `archived_at` |
| `vault.file_versions` | One version of a file | `entry_id`, `revision`, `filename`, `description`, `mime_type`, `size_bytes`, `checksum`, `external_uri`, `replaced_at`, `created_by`, `created_at` |
| `vault.field_versions` | One version of a field | `entry_id`, `revision`, the encrypted `value`, `replaced_at`, `created_by`, `created_at` |

For example, Alice uploads `lease.pdf` and later replaces it with `lease-signed.pdf`. That is one
entry with two versions. Making it secret changes the entry, so it protects both.

The current version is the one without `replaced_at`. The database allows only one for each entry.
A version can only belong to an entry of its own kind, so the text of a page can never point to
a password.

### 2.1 Rules for both kinds

- **An ID is one exact version, and a version never changes.** Links, page text and approvals use
  this ID. The server can add versions, but has no right to change or delete one.
- **One write makes a version.** `vault.save_file` and `vault.save_field` add it, and a trigger
  ends the one before it. Half a change cannot happen.
- **A save names the version it replaces**, or says that the entry is new. If that is no
  longer true, the save is refused with a conflict. Two saves at the same moment cannot both
  win, because a revision exists only once. A form with several fields saves all
  of them or none.
- **Saving the same value again changes nothing**, so approvals stay. The server decrypts
  and compares, as today.
- **Removing an entry archives it**, with all its versions. Its approvals end. It can be
  restored, unless another current field has its name. The console restores a value: it becomes
  the current value of the field with that name.
- **Saving a field locks the document** (`FOR NO KEY UPDATE`). Other saves of fields, new shares and
  requests of assistants wait for it. This keeps the size limit for fields exact, and a request
  never misses a field that is being saved.
- **A request for a field that does not exist can never be approved.** It ends when a
  field with that name is added or restored. The assistant gets the same answer as for a
  field that exists, as today.
- **The role on the document decides**, as today. Nothing here gives a person or an
  assistant a new right, except in [2.4](#24-what-changes-for-people).
- **One row rule protects secret entries and their versions**: only the console opens them. An
  assistant needs an approval, which one function checks. A field gets the rules that a secret
  file has today.
- **Opening a secret entry in the console is recorded.** Today only fields are. A viewer
  loads one file with many requests, so only the first one of a person in a short period
  counts. The route in the console records it before it sends the file, not the shared
  code that also reads files for search.

### 2.2 How code for files stays away from fields

Everything that is only about files reads `vault.file_versions`, which has no fields: lists,
uploads, downloads, page text, embeddings, quotas and `gc-blobs`. Code for fields reads
`vault.field_versions`. Neither needs a view or a filter by kind.

The rules of the entry apply to its versions. A version is visible if its entry is, and if it was
current when the person got access or later. So "who can see this" is decided once.

The audit log records the entry, the version and named columns, never `value`. Each rule for
reading the log has a case for `vault.entries` and a test that denies access, because some of
them allow a table that they do not know.

### 2.3 What stays different

- **The value of a field stays in its row, encrypted with the key for secrets.** It never
  goes to `vault.blobs`: contents are found there by checksum, and the checksum of a
  short password can be guessed. It also shows who has the same password.
- **The contents of a file stay in a store.** Whether they are encrypted depends on the
  store, as in [decision 0003](0003-blob-encryption.md). A store on another host is
  always encrypted. For a local one it is a choice. **Secret** says who can open a file,
  not how it is stored.
- **A field name belongs to the entry and is unique among the current fields of its document.** An
  assistant asks by name. The name of a file belongs to the version, because each upload has its
  own, and files can share a name.
- **Only files count against the file quota.** Fields keep a limit on their total
  size.

### 2.4 What changes for people

- A person sees everything from the moment they got access, including the values that were
  current then and are replaced later. For files it is already so. For fields it is new.
  They could open those values that day. **This also applies to people who have access
  already.**
  [The sharing guide](../sharing.md#what-new-members-can-see) promises that old values stay
  hidden, so it and the changelog must say this.
- The last field of a document can be removed, and a removed field can be restored.
- The history is per field, not per document.
- The owners of a document see who opened its secret files in the console.
- MCP tools keep their inputs and results.

### 2.5 Words

| Word | Meaning |
| --- | --- |
| Entry | A file or a field, with all its versions. Not "item": old records of the audit log use `item_id` for a document |
| Owner | Has the role `owner` on the document, and so controls its entries |
| Creator | Added this version. Never changes, and gives no rights |
| Payer | Whose quota an entry counts against. Starts as the creator |

An entry has no owner of its own. The payer stays in `context.quota_objects`, because it
moves when two accounts are merged
([#218](https://github.com/ownrun/myctx/issues/218)) and the creator does not.

## 3. Upgrade

One migration, while the server is stopped:

1. **Stop if a value is not encrypted**, and say to run `db encrypt-secrets` of v0.1.10
   first. Nothing is changed.
2. **Rename `vault.files` to `vault.file_versions`**, and add an entry for each file. The rows keep
   their IDs, so links, approvals, page text and search data stay valid.
3. **Turn each change of a field into a version.** `changed_fields` names the fields of a
   save. The encrypted text cannot be compared, because `db encrypt-secrets` wrote
   other text for the same value in each version. A field that was removed and added
   again becomes a new entry. Names stay byte for byte, because a value cannot be
   decrypted under another name. The stricter rules for file names do not apply to them.
4. **Point each "Always allow" to the version of its field.** Open requests and one-time
   approvals are deleted. They last only minutes, and the server is stopped.
5. **Replace `from_secret_version` with the date of access.** The rules for old records of
   the audit log already need that date too.
6. **Check, then drop the old tables.** The current fields must be equal, each approval
   must have its entry, and each earlier version must have the same fields as before.
   Otherwise the migration stops and changes nothing.

No value is decrypted, so the migration needs no key: a value is bound to its document
and field name, and both stay.

`myctx db revert` can rebuild the old tables, also after later changes. Who removed a
field comes from the audit log. `from_secret_version` becomes 1 + the last version saved
before the access began.

The SQL, the server, the API and the console change in one pull request, because the
version number of the whole document disappears from all of them.

## 4. Alternatives

- **One table with one row per version of a file or a field.** This was accepted first and
  built. Facts about the whole entry, like **secret**, are copied to every version and kept equal
  by a trigger. Half of the columns are empty in each row, a view hides fields from the code for files,
  and a new version needs two writes. It is faster for long lists, because it needs no join.
- **Separate tables `vault.files` and `vault.fields`, each with its versions.** No join between the
  kinds, but removing, protecting, the history and the audit log need two forms. That is how the
  two grew apart.
- **Hide a value from a new reader as soon as it is replaced.** Fields work like this today.
  Readers would lose file versions they can open now, for little protection: they could
  already read the value. A password that matters is changed, not hidden.
- **Show readers only the current version.** Simple, but they would lose the whole history.
- **Store a field as a small encrypted file.** One way to store everything, but reading a
  password would need the file store, and a checksum of it would be in the database.
- **Encrypt everything that is secret in one way, with the key for secrets.** The two
  keys protect different things: a store can be on another host, and has replaceable
  keys. Large files need to be read in parts.
- **Unlock secrets with an outside password manager at each read.** An assistant works
  when nobody is there to unlock it. Unlocking once when the server starts is possible
  later, because the server already reads its keys from files.

## 5. Consequences

- One set of row rules for access, one history and one way to save. The two version tables have the
  same two rules, and tests cover both. Functions that compare encrypted text, count document
  versions of secrets and copy all fields go away.
- A save stores only what changed. Today it stores every field again.
- Queries read one table more. With 2,000 documents and 4,500 files, searches and lists take
  about 10 to 30% longer.
- Old records of the audit log keep the names `vault.files` and `vault.secrets`. The rules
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
