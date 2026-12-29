# Store contents once, apart from the files

**Accepted.** Since [decision 0019](0019-standalone-files.md), the tables are `context.blobs` and
`context.record_versions`, and **Replace** adds a version to the same file.

## 1. Context

Each file had its own copy of its contents, even when two people uploaded the same
one. The contents were in one of three places: in the file's database row, in a
plain folder by checksum, or in an encrypted store by a random address. Each place
had its own rules. Contents in the database could not be read in parts, the same
upload was refused in one store and accepted in another, and an import could add
a protected attachment again as an ordinary file
([#294](https://github.com/ownrun/myctx/issues/294)).

## 2. Decision

`vault.blobs` has one row for each SHA-256 checksum, with the size and the place of
the contents. A version in `vault.file_versions` points to it by checksum.

- **A file is still a person's own record.** Name, description, protection, versions
  and access belong to the file. Changing one file never changes another.
- **The place does not matter.** Only opening the contents looks at it. Lists, search,
  quotas, imports and permissions use the file and its checksum.
- **The contents of a file never change.** A replacement is a new file.
- **The newest upload becomes the shared copy.** It has just been written and checked,
  so it also repairs a copy that was lost. `gc-blobs` removes the old one.
- **Nobody learns that someone else has the same contents.** An upload is always sent and
  stored in full, everyone is charged the full size, and the API does not return
  addresses. A person can find contents only through a file that they can read.
- **New uploads always go to a store.** Contents that older versions kept in the database
  stay readable. `migrate-blobs --from database` moves them.

## 3. Alternatives

- **Refuse to store what is already there.** This saves an upload, but shows that
  somebody has the file.
- **Use the checksum as the address in encrypted stores.** The checksum would be readable
  in the bucket, and a rotated key could not write a second copy next to the first.
- **Share only within one person's files.** People in a household or team often store the
  same document, and this is the case that wastes space.
- **Compare parts of files.** Much more work, for files that are rarely almost the same.

## 4. Consequences

- One lost or damaged copy affects every file with these contents. Back up the stores,
  and run `verify-blobs` on encrypted ones.
- Whoever controls the server or the database can see which files are the same. They
  could before, by the checksum.
- When the same contents were stored more than once, the extra copies become unused. This
  happens in the upgrade and with each new upload to an encrypted store. Run `verify-blobs`
  before `gc-blobs` deletes them.
- The storage engine still knows nothing about files or people, as in
  [decision 0003](0003-blob-encryption.md).
