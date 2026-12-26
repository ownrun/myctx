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

Each rule exists twice, and most mistakes were in the second copy. An approval must
work out from the encrypted text which fields a save has changed. A save can replace
a version that the person never saw
([#252](https://github.com/ownrun/myctx/issues/252)).

## 2. Decision

`vault.items` replaces `vault.files`, `vault.secrets` and `vault.secret_versions`. An
item is a file or a field, and one row is one version of it.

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

- **An ID is one exact version.** Its contents never change. A change adds a row and
  marks the old one as replaced. Links and approvals use the ID.
- **A save names the version it replaces.** If that is no longer the current one, the
  save is refused. Two people can change two fields at the same time.
- **Removing an item archives it.** It can be restored, and its approvals end.
- **The role on the document decides**, as today. Nothing here gives a person or an
  assistant a new right, except in [2.3](#23-what-changes-for-people).
- **One row rule protects secret items**: only the console opens them. An assistant
  needs an approval, which one function checks. A field gets the rules that a secret
  file has today.
- **Every opening of a secret item in the console is recorded.** Today only fields are.
- **`allow_secrets` closes both kinds.** Today the console still opens secret files when
  it is off.

### 2.2 What stays different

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

### 2.3 What changes for people

- A person who gets access to a document can also see the field values that were current
  at that moment, after they are replaced. They could open them that day. For files it
  is already so.
- The last field of a document can be removed, and a removed field can be restored.
- The history is per field, not per document.
- With `allow_secrets` off, the console no longer opens secret files.
- The owners of a document see who opened its secret files in the console.
- MCP tools keep their inputs and results.

### 2.4 Words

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

1. **Rename `vault.files` to `vault.items` and add the missing columns.** The rows keep
   their IDs, so links, approvals, page text and search data stay valid.
2. **Turn each change of a field into a row.** `changed_fields` names the fields of a
   save. The encrypted text cannot be compared, because `db encrypt-secrets` wrote
   other text for the same value in each version. A field that was removed and added
   again starts a new series.
3. **Point each approval to the row of its field.** A request for a field that does not
   exist has no row and keeps the name. The assistant gets the same answer as for one
   that exists.
4. **Check, then drop the old tables.** The current fields must be equal, each approval
   must have its item, and each earlier version must have the same fields as before.
   Otherwise the migration stops and changes nothing.

No value is decrypted, so the migration needs no key: a value is bound to its document
and field name, and both stay.

`myctx db revert` can rebuild the old tables, also after later changes. Who removed a
field comes from the audit log.

A prototype of these steps ran on sample data with replaced, removed and re-added
fields. All checks passed, both ways. It did not run on real data.

The SQL, the server, the API and the console change in one pull request, because the
version number of the whole document disappears from all of them.

## 4. Alternatives

- **Keep two tables and give both the same rules.** Smaller now, but every later rule has
  to be written and tested twice, which is how they grew apart.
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
  for reading them stay.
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
