# RFC 0008: Optional Application-Encrypted Local Blob Stores

- **RFC:** 0008
- **Status:** Draft (Revision 2 -- Astra 6.3 Review Incorporated)
- **Date:** 2026-12-15
- **Applies to:** `lifecontext` (`crates/lifecontext-core`, `crates/lifecontext-files`, `crates/lifecontext`, `crates/lifecontext-console`, Svelte Console UI, `examples/config/config.toml`, `examples/integrations/restic/backup.sh`, `docs/operations.md`, `docs/architecture.md`)
- **Builds on:** [RFC 0001](0001-remote-mcp-server.md) (`LocalFsBlobStore`), [RFC 0003](0003-sql-users-oidc-and-admin.md) (4 static PG roles, `doctor`), [RFC 0006](0006-s3-blob-store.md) (`age 0.13` PQ KEK envelopes, SHA-256 commitments, `LCB2`, named stores, `external_size_bytes`, operations CLI)

---

## 1. Motivation, Scope & Architectural North Star

Self-hosted `lifecontext` deployments without external S3 object storage currently store attachments in plaintext on local disk under `<blob_dir>/sha256/<hh>/<jj>/<64-hex>` (`LocalFsBlobStore`). Operators running single-host VPSes, home servers, or encrypted-backup setups need optional application-layer encryption for local blob storage without adopting S3.

**North star:** One encrypted blob format, one key lifecycle, and multiple persistence backends. Local encrypted stores reuse RFC 0006's exact cryptography (`age 0.13` hybrid PQ `mlkem768x25519` Tier 1 envelopes, 32-byte SHA-256 commitments over the 74-byte preimage, Tier 2/3 `LCB2` 1 MiB `XChaCha20-Poly1305` records + 160-byte authenticated EOF footer), `StoreEncryptionConfig`, `StoreKeyRuntime`, `store:<name>/v1/<uuidv7>` URIs, and key lifecycle CLI.

### 1.1 Delivery Phases

| Phase | Scope | Delivered In |
| --- | --- | --- |
| **Phase 0** | Extract shared `LCB2` streaming/range/verification codec, `ImmutableObjectBackend`, `KeyEnvelopeBackend`, and 3-variant resolved `StoreConfig` (`LocalCas`, `LocalEncrypted`, `S3Encrypted`). Zero S3 behavior regressions. | This PR (Phases 0+1+2) |
| **Phase 1** | `LocalEncryptedBlobStore` + `LocalEncryptedAdminStore`, `.lifecontext-store` persistent marker, `rustix`-based descriptor-relative no-symlink FS ops, atomic no-replace publication + full directory `fsync`, per-operation shared / exclusive `.maintenance.lock` (`std::fs::File::try_lock*`), O(1) RAM streaming & authenticated `Range` reads. Zero PostgreSQL migrations. | This PR (Phases 0+1+2) |
| **Phase 2** | Full CLI parity (`keys init` + interrupted-init recovery + `inspect`, `keys rewrap --verify-identity`, `keys rotate-gen`, `verify-blobs`, `recover-blob --store`, `local-qualify`), coordinated identity-free local encrypted `gc-blobs` with safe timestamps and sorted incremental pagination, `migrate-blobs` checksum persistence + default `--verify`, strictly read-only `doctor` (+ `inline_threshold_bytes > 0` warning), mount-aware `/readyz` across all stores, Console single-shot attachment upload fallback, fail-closed `restic/backup.sh`, docs. | This PR (Phases 0+1+2) |
| **Phase 3** | Backend-independent resumable multipart uploads (`mcp.blob_uploads` paired migration + immutable per-attempt local `.uploads/<upload-id>/<part>/<attempt>.part` staging). | Follow-up PR |

---

## 2. Threat Model & Supported Filesystems

### 2.1 Honest Security Boundary

Encryption terminates in `lifecontext serve`, identical to [RFC 0006 Section 1.4](0006-s3-blob-store.md#14-explicit-non-goals--honest-security-boundary). Colocating encrypted Tier 1 envelopes (`keys/gen-<N>.age`) with ciphertext (`blobs/`) does not weaken confidentiality because security separates encrypted storage from private `age` identities and trusted `config.toml` commitments.

| Scenario | Protection |
| --- | --- |
| Stolen/exposed blob volume or snapshot (`blobs/` + `keys/` + `config.toml`), private identities stored separately | Protected (confidentiality + integrity) |
| PostgreSQL dump leaked alone | External blobs remain encrypted (DB metadata and any inline `BYTEA` rows remain exposed) |
| Offline tampering with `blobs/` or `keys/` while `config.toml` commitments remain intact | Detected via AEAD + SHA-256 commitments (availability not protected) |
| Full host disk image including plaintext identity file alongside blobs | No confidentiality guarantee |
| Live server / root RCE compromise | Not protected |
| TLS-terminating CDN / edge proxy | Observes HTTP plaintext in transit |

**Deployment hardening rules:**
- Deliver private `age` identities separately from `blob_dir` (e.g., `systemd` `LoadCredential=`, separate Docker secret/mount, `0400`/`0600` mode).
- `drop_store_identities()` zeroizes application-held copies after boot, but inline env vars or readable credential files remain accessible to a compromised process. Prefer `*_FILE` delivery and read-only `config.toml`.
- Mounting `keys/` read-only for `serve` (writable only for maintenance CLI) is supported and recommended; all key envelope temp files are staged inside `keys/` so separate `keys/` mounts never fail with `EXDEV`.
- **Inline `BYTEA` bypass:** When `files.inline_threshold_bytes > 0`, `upload.rs` and `lifecontext-sources` may store small files inline in PostgreSQL `BYTEA`, bypassing blob encryption. Default remains `0`; `doctor` MUST emit a prominent warning whenever `default_store` is encrypted and `files.inline_threshold_bytes > 0`.

### 2.2 Supported Filesystems

| Filesystem / Mount | Support Level | Notes |
| --- | --- | --- |
| Linux `ext4`, `XFS` | Supported (primary) | Qualified via `lifecontext local-qualify` |
| macOS `APFS` | Supported | Uses `rustix::fs::fcntl_fullfsync` (fallback to `fsync` only on `ENOTSUP`) |
| Docker named volumes on native Linux FS | Supported | Bind mounts supported when underlying FS qualifies |
| OverlayFS container writable layer | Discouraged | Not recommended for persistent production data |
| `NFS`, `SMB/CIFS`, `FUSE` / object-FS mounts | Unqualified (unsupported in v1) | Advisory locking, `linkat`, and `fsync` durability semantics vary widely |

---

## 3. Configuration Schema, Store Identity & Namespace Validation

### 3.1 TOML Configuration (100% Backwards Compatible)

Legacy `[files].blob_dir` and `[files.stores.<name>]` with `type = "local"` and NO `[files.stores.<name>.encryption]` continue to configure plaintext content-addressed storage (`blob:sha256/<64-hex>`). Adding `[files.stores.<name>.encryption]` configures an encrypted local store reusing `StoreEncryptionConfig` verbatim (`mode = "encrypted"`, `recipient_policy`, `recipients`, `store_id`, `active_gen`, `min_next_gen`, `generations`):

```toml
[files]
default_store = "local_enc"

# Optional legacy plaintext store kept for zero-downtime reads of existing blob:sha256/* rows
[files.stores.local]
type = "local"
blob_dir = "/var/lib/lifecontext/blobs"

[files.stores.local_enc]
type = "local"
blob_dir = "/var/lib/lifecontext/blobs-encrypted"

[files.stores.local_enc.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["age1pq1..."]
# Generated by `lifecontext keys --store local_enc init`:
# store_id = "..."
# active_gen = 1
# min_next_gen = 2
# [[files.stores.local_enc.encryption.generations]]
# id = 1
# commitment = "..."
```

- Omitting `[files.stores.<name>.encryption]` remains the only syntax for legacy plaintext `LocalCas`. `encryption.mode = "none"` stays reserved per [RFC 0006 Section 2.4](0006-s3-blob-store.md#24-deferred-unencrypted-mode-encryptionmode--none).
- **No dual-mode in-place directories:** Plaintext (`LocalCas`) and encrypted (`LocalEncrypted`) are distinct, immutable store formats. Never mix `sha256/` and `blobs/` in one store, never sniff file formats on read, and never fall back to plaintext on decryption failure.
- **Store multiplicity:** At most **one** `LocalCas` store (`blob:sha256/*` carries no store name), plus **0..N** `LocalEncrypted` and **0..N** `S3Encrypted` stores (`store:<name>/v1/<uuidv7>`). A fresh deployment with no legacy `blob:sha256/*` rows may name its encrypted local store `local`; adopting deployments with existing `blob:sha256/*` rows SHOULD add a distinct store such as `local_enc`.

### 3.2 Resolved 3-Variant `StoreConfig` (`crates/lifecontext-core/src/config.rs`)

Replace the 2-variant `StoreConfig` with explicit resolved variants separating backend, URI format, and encryption:

```rust
pub struct LocalCasConfig {
    pub blob_dir: PathBuf,
}

pub struct LocalEncryptedConfig {
    pub blob_dir: PathBuf,
    pub encryption: StoreEncryptionConfig,
}

pub enum StoreConfig {
    LocalCas(LocalCasConfig),
    LocalEncrypted(Box<LocalEncryptedConfig>),
    S3Encrypted(Box<S3StoreConfig>),
}
```

Required capability helpers and validation rules on `StoreConfig` and `FilesConfig`:
- `StoreConfig::encryption(&self) -> Option<&StoreEncryptionConfig>`
- `StoreConfig::local_root(&self) -> Option<&Path>`
- `StoreConfig::uses_legacy_cas(&self) -> bool`
- `StoreConfig::supports_resumable_uploads(&self) -> bool` (`true` only for writable `S3Encrypted` in Phases 0-2)
- `StoreConfig::is_writable(&self) -> bool` (`false` when `encryption().is_some_and(|e| e.recipient_policy == RecipientPolicy::LegacyReadOnly)`)
- `FilesConfig::legacy_cas_store(&self) -> Option<(&StoreName, &LocalCasConfig)>` (replaces ambiguous `local_store()` for CAS callers)
- `FilesConfig::local_stores(&self) -> impl Iterator<Item = (&StoreName, &Path, bool)>` (yields `(name, blob_dir, is_encrypted)` for `/readyz`, `doctor`, prerequisites)
- `FilesConfig::encrypted_store_names(&self) -> Vec<StoreName>` and `FilesConfig::encrypted_store(&self, name: &StoreName) -> Option<&StoreEncryptionConfig>`
- `FilesConfig::local_encrypted_store(&self, name: &StoreName) -> Option<&LocalEncryptedConfig>`
- `FilesConfig::s3_store_names(&self) -> Vec<StoreName>` (preserved strictly for S3 credential resolution; single-S3 `LIFECONTEXT_S3_*` fallback MUST still depend ONLY on `s3_store_names().len() == 1`, independent of encrypted local store count)
- Validate `lcb2_ciphertext_len(raw.max_blob_bytes).is_some()` for `LocalEncrypted` stores just as for `S3Encrypted` stores.
- Reject `!default_store_config.is_writable()` for BOTH `LocalEncrypted` and `S3Encrypted` with `recipient_policy = "legacy-read-only"`.
- Resolve `LIFECONTEXT_STORE_<UPPER_NAME>_IDENTITIES(_FILE)` > `LIFECONTEXT_BLOBS_IDENTITIES(_FILE)` for every store in `encrypted_store_names()`, and enforce `mode & 0o077 == 0` on all identity files. S3 credentials are loaded only for `S3Encrypted` stores.

### 3.3 Persistent `.lifecontext-store` Marker & Fail-Closed Matrix

Every `LocalEncrypted` root contains an immutable JSON marker file `<blob_dir>/.lifecontext-store` (`0600`) created atomically by `lifecontext keys --store <name> init` as the **final commit step** after `keys/gen-1.age` (and NEVER auto-created by `serve`):

```json
{
  "marker_version": 1,
  "format": "local-lcb2-v1",
  "store_id": "01950a1b-0000-7000-8000-000000000001",
  "initial_store_name": "local_enc",
  "created_at": "2026-12-15T00:00:00Z"
}
```

The marker is an operational identity safeguard (public metadata; never replaces SHA-256 commitments).

**Critical pre-mutation invariant:** Plaintext downgrade checks MUST execute **before any directory creation, `chmod`, probe write, or `.tmp` sweep** in BOTH `Config::verify_runtime_prereqs()` (`config.rs:2785-2789`) AND `LocalFsBlobStore::open()` (`blob_store.rs:52-59`), using `symlink_metadata` / `lstat` so even a dangling symlink named `.lifecontext-store`, `keys`, or `blobs` fails closed! Likewise, encrypted openers and `keys init` MUST fail closed before any mutation if `sha256` exists (including as a symlink).

| Condition | Required Behavior |
| --- | --- |
| `LocalEncrypted` config points to missing dir or dir without `.lifecontext-store` | Fail closed (blocks missing Docker mount / uninitialized root) |
| `LocalCas` config points to dir containing `.lifecontext-store`, `keys`, or `blobs` (including symlinks) | Fail closed BEFORE any mutation (blocks accidental `[encryption]` deletion / plaintext downgrade) |
| `LocalEncrypted` opener or `keys init` sees `sha256` (including symlink) | Fail closed BEFORE any mutation (also guards against Dockerfiles that pre-create `sha256/`) |
| `keys init` sees existing `.lifecontext-store` or `keys/gen-1.age` | Fail closed (NEVER overwrite existing marker or envelope, even with `--force`; see Section 5.5 for interrupted-init recovery) |
| Marker `marker_version != 1` or `format != "local-lcb2-v1"` | Fail closed |
| Marker `store_id != config.encryption.store_id` | Fail closed (blocks swapped volumes / mispointed GC) |
| Marker `initial_store_name != config store name` | **Destructive `gc-blobs`: FAIL CLOSED** (prevents store rename + name reuse from wiping live blobs). `serve` / `doctor` / `verify-blobs`: emit prominent warning (authoritative `store_id` match still required) |

### 3.4 Two-Stage Namespace Overlap Validation

`std::fs::canonicalize()` fails on nonexistent directories (e.g., pre-`keys init`) and misses aliases. Enforce two stages:

1. **Stage 1 (Config load in `config.rs`):**
   - Require `blob_dir.is_absolute()` for all `LocalEncrypted` stores (reject relative paths).
   - Normalize lexical components (`.`, `..`, trailing slashes) for all `LocalCas` and `LocalEncrypted` stores; resolve the deepest existing ancestor via `canonicalize()` and re-append remaining components.
   - Reject identical or nested paths (component-boundary prefix check; case-insensitive on macOS/Windows).
   - Reject duplicate `store_id` globally across ALL `LocalEncrypted` + `S3Encrypted` stores, alongside existing S3 `(endpoint, bucket, prefix)` overlap checks.
2. **Stage 2 (Store open / `keys init` / `gc-blobs` in `lifecontext-files`):**
   - Inspect `(st_dev, st_ino)` on the opened root directory descriptor AND every ancestor up to filesystem root across all configured local stores, rejecting identical or nested real directories even across symlinks or bind mounts where observable.

---

## 4. Phase 0: Shared Internal Architecture (`crates/lifecontext-files`)

Before implementing `LocalEncryptedBlobStore`, extract the cryptographic protocol logic out of `crates/lifecontext-files/src/s3_store.rs` so S3 and local share **one** audited implementation:

### 4.1 Shared `LCB2` Streaming & Verification Codec (`crates/lifecontext-files/src/lcb2_codec.rs`)

Extract from `s3_store.rs:238-704` and `734-1046`:
- `open_runtime_from_envelope_backend(...)`: Eagerly fetch every generation in `StoreEncryptionConfig.generations`, decrypt with `ParsedIdentities`, verify constant-time SHA-256 commitment, drop identities, construct `Arc<StoreKeyRuntime>`.
- `Lcb2StreamEncryptor`: Streaming chunk encryptor with 1-chunk final-record lookahead (`is_final` determination without knowing plaintext length upfront, O(1) RAM ~1-2 MiB, exact 0-byte empty-file handling, `max_bytes` enforcement, plaintext `Sha256` computation, 160-byte EOF footer sealing).
- `Lcb2AuthenticatedFooterCheck`: Validates `total_ct_len == lcb2_ciphertext_len(footer.plaintext_len)`, `expected_external_size`, and `expected_sha256` in constant time.
- `Lcb2StreamDecryptor`: Consumes a bounded ciphertext `AsyncRead` corresponding to `Lcb2RangePlan`, decrypts records `c_first..=c_last`, verifies exact upstream byte count (rejecting truncation and trailing junk), holds back the final plaintext record on full-span reads until computed `Sha256` matches both `footer.plaintext_sha256` and `expected_sha256`, and yields exact sliced plaintext bytes.
- `verify_lcb2_blob(...) -> Result<VerifiedBlobReport, AppError>`: Single-pass verification returning `VerifiedBlobReport` directly from the authenticated footer of the initial read session (eliminating the redundant second footer fetch currently in `s3_store.rs:288-290`).

### 4.2 Narrow Backend Interfaces (`crates/lifecontext-files/src/encrypted_store.rs`)

Avoid a fake generic "S3-over-filesystem" layer. Use two small, backend-appropriate abstractions:

1. **`EncryptedStore` enum (`S3(Arc<S3BlobStore>) | Local(Arc<LocalEncryptedBlobStore>)`)**:
   - S3 keeps its single-trip small-object fast path (`<= upload_cutoff_bytes`), `If-Match: <footer_etag>` ranged `GetObject`, and R2-compliant multipart `PutObject`/`UploadPart`.
   - Local uses a single open file descriptor (`OwnedFd` -> `File`) pinned across footer read + payload read, and direct streaming writes into `.tmp/<uuidv7>.part`.
   - Unified methods on `EncryptedStore`: `put_with_gen`, `verify_blob`, `encryption_config`, `key_runtime`, `store_name`, `store_id`.
2. **`KeyEnvelopeBackend` trait** (used by `keys init`, `keys inspect`, `keys rewrap`, `keys rotate-gen --init-only`, `doctor`):
   ```rust
   pub struct VersionedEnvelope {
       pub gen_id: u32,
       pub bytes: Vec<u8>,
       pub version: EnvelopeVersion, // S3 ETag or Local SHA-256 hex
   }

   pub trait KeyEnvelopeBackend: Send + Sync {
       fn list_generations(&self) -> BoxFuture<'_, Result<Vec<u32>>>;
       fn read_envelope(&self, gen_id: u32) -> BoxFuture<'_, Result<VersionedEnvelope>>;
       fn create_envelope_exclusive(&self, gen_id: u32, bytes: &[u8]) -> BoxFuture<'_, Result<EnvelopeVersion>>;
       fn replace_envelope_cas(
           &self,
           gen_id: u32,
           expected: &EnvelopeVersion,
           bytes: &[u8],
       ) -> BoxFuture<'_, Result<EnvelopeVersion>>;
       fn envelope_location(&self, gen_id: u32) -> String;
   }
   ```
   All cryptographic policy (`pq-required`, recipient validation, KEK generation, commitment computation, round-trip verification, monotonic `min_next_gen` allocation) lives once above `KeyEnvelopeBackend` in `blobs_cli.rs`.

---

## 5. Phase 1: `LocalEncryptedBlobStore` & Safe POSIX Semantics

### 5.1 Safe Descriptor-Relative Filesystem Layer (`rustix`)

Add `rustix = { version = "1", features = ["fs"] }` under `[target.'cfg(unix)'.dependencies]` in `crates/lifecontext-files/Cargo.toml` (and workspace `Cargo.toml`).
- **Verified suitability (`rustix 1.1.6`):** Dual-licensed `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` (passes `deny.toml`), 100% safe Rust wrappers compatible with workspace `unsafe_code = "forbid"`, covers `openat`, `mkdirat`, `linkat`, `renameat`, Linux `renameat_with(RenameFlags::NOREPLACE)`, `unlinkat`, `fstat`, `fchmod`, `Dir`, `fsync`, and Apple `fcntl_fullfsync`.
- **Trusted root dirfd (`SafeDir` wrapper):**
  - Root ancestor trust boundary: `<blob_dir>` must live under trusted host-owned parent directories; `<blob_dir>` itself is opened once with `OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC` (rejecting a symlink at `<blob_dir>`), and verified via `fstat` (`S_IFDIR`, mode `0700`). Record `(st_dev, st_ino)` of the pinned root fd for `/readyz` mount-replacement detection.
  - Enforce **single-component child names** on every descriptor-relative call (reject empty, `.`, `..`, or any `/`/`\0`).
  - Open child directories with `OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC` and verify `fstat` (`S_IFDIR`, mode `0700`).
  - Open untrusted candidate files (blobs, key envelopes, marker) with `OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC` so a planted FIFO cannot hang before `fstat` verifies `S_IFREG` (regular file).
  - Use `rustix::fs::Dir::read_from` (wrapping `fdopendir`/`readdir` on a trusted `OwnedFd`) for directory enumeration so listing and `unlinkat` never traverse symlinks.
  - Synchronization helper `sync_fd(fd)`: on macOS (`target_os = "macos"`), call `rustix::fs::fcntl_fullfsync(fd)` (falling back to `rustix::fs::fsync(fd)` only on `ENOTSUP`); on other Unix, call `rustix::fs::fsync(fd)`.

### 5.2 On-Disk Layout & Permissions

```text
<blob_dir>/                         0700
    .lifecontext-store              0600  (immutable JSON marker; staged as sibling in <blob_dir>)
    .maintenance.lock               0600  (permanent flock file; NEVER unlinked/replaced)
    keys/                           0700  (may be a separate read-only mount for `serve`)
        gen-1.age                   0600  (<= 64 KiB, age 0.13 PQ GenKekEnvelope; staged in keys/)
    blobs/                          0700
        <hh>/<jj>/<uuidv7>          0600  (LCB2 ciphertext; hh/jj = blob_id[14..16])
    .tmp/                           0700
        <uuidv7>.part               0600  (transient single-shot blob staging; same mount as blobs/)
```

**Same-filesystem staging rule:** Never hard-link across `.tmp/` -> `keys/` (a separate `keys/` mount would fail with `EXDEV`). Stage generation envelopes strictly inside `keys/` (`keys/.gen-<N>.age.<op>-<uuid>`) and stage `.lifecontext-store` strictly as a sibling inside `<blob_dir>/` (`<blob_dir>/.lifecontext-store.tmp-<uuid>`).

### 5.3 Immutable Atomic Publication (`put` & `put_with_gen`)

Do NOT copy `LocalFsBlobStore::put`'s `AlreadyExists` deduplication or plain `rename` fallback. Encrypted UUIDv7 objects MUST never overwrite or deduplicate:

1. Reject immediately if `recipient_policy == RecipientPolicy::LegacyReadOnly`.
2. Allocate fresh `BlobId::now_v7()` and fresh 32-byte OS CSPRNG `per_blob_dek`.
3. Create `.tmp/<uuidv7>.part` via `openat(tmp_fd, name, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::from_raw_mode(0o600))` wrapped in an RAII drop guard (`unlinkat` on error/cancel).
4. Stream plaintext through shared `Lcb2StreamEncryptor` (1 MiB records, O(1) RAM) into the open file, enforcing `max_bytes`, appending the 160-byte authenticated EOF footer.
5. `flush()` + `sync_fd(part_fd)` + close.
6. Ensure `blobs/<hh>/<jj>` via `mkdirat` (mode `0700`) relative to trusted `blobs_fd`. **Concurrent shard durability barrier:** `sync_fd(blobs_fd)` and `sync_fd(hh_fd)` even if `mkdirat` returned `EEXIST` (another concurrent writer may have created the shard dir and not yet finished syncing its parent).
7. **Atomic no-replace publish:**
   - Primary: `linkat(tmp_fd, part_name, jj_fd, blob_name, AtFlags::empty())`.
   - If `EEXIST`: fail closed with internal integrity error (never deduplicate or overwrite).
   - On Linux, if `linkat` returns `EOPNOTSUPP`/`EPERM`, fall back ONLY to `renameat_with(tmp_fd, part_name, jj_fd, blob_name, RenameFlags::NOREPLACE)` -- NEVER plain `renameat`. If no atomic no-replace primitive is supported, fail closed.
8. `sync_fd(jj_fd)` to make the new directory entry durable.
9. `unlinkat(tmp_fd, part_name, AtFlags::empty())` (if `linkat` was used), disarm RAII guard, and `sync_fd(tmp_fd)`.
10. Return `BlobPutResult { blob_ref: BlobRef::StoreV1 { store, blob_id }, sha256_hex, size_bytes: L_p, stored_size_bytes: Some(L_c) }`.

### 5.4 Authenticated Reads, `Range`, and `stat`

- Open `<blob_dir>/blobs/<hh>/<jj>/<uuidv7>` relative to trusted dirfds with `OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC`; verify `fstat` is a regular file and read exact `L_c = st_size`.
- Keep that **single open file descriptor** for both footer read and payload read (eliminating pathname swap races between footer and records; AEAD per-record tags still guard against in-place inode tampering).
- Seek to `L_c - 160`, read 160 bytes, authenticate via `open_lcb2_footer` + `Lcb2AuthenticatedFooterCheck` (`L_c == lcb2_ciphertext_len(L_p)`, `expected_external_size`, `expected_sha256`).
- `stat`: returns `BlobMeta { size_bytes: L_p, modified_at }`. (`HEAD` on Phase 1+ rows continues to make 0 disk reads using `vault.files.external_size_bytes`.)
- `open_range`: compute `plan_lcb2_range(L_p, start, end_inclusive)`, seek open fd to `plan.ct_start`, wrap `file.take(plan.expected_payload_bytes())` in shared `Lcb2StreamDecryptor` (full-span reads hold back the final record until whole-object SHA-256 matches both footer and `vault.files.checksum`; small full-span reads `<= upload_cutoff_bytes` may authenticate in memory before returning the stream).
- **Startup `.tmp/` hygiene:** Unlike `LocalFsBlobStore::open()`, do NOT sweep `.tmp/*.part` on startup solely by age (another process may own an active transfer). Orphan `.tmp/*.part` files are swept only under the exclusive `.maintenance.lock` during `gc-blobs`.

### 5.5 Locking Protocol, `keys init` Recovery & `keys rewrap`

**Explicit online locking contract (per-operation shared locks + exclusive maintenance locks):**
- Lock file: permanent `<blob_dir>/.maintenance.lock` (`0600`, NEVER unlinked or replaced).
- **Async lock ownership:** Every lock acquisition opens a fresh, independent `std::fs::File` fd via `SafeDir` (independent OFD/flock handle) and holds the owning `StoreLockGuard(File)` across `.await` points until dropped. Acquire via bounded `File::try_lock()` / `File::try_lock_shared()` with short async backoff (`tokio::time::sleep`) and bounded timeout (never call blocking `File::lock()` inside `spawn_blocking`, which cannot be cancelled on client disconnect or server shutdown!).
- **No nested lock acquisition:** Locks are acquired once at the operation boundary (never re-acquired by inner helpers). As an explicit cancellation-safety exception, `LocalEncryptedBlobStore::put`'s blocking publish closure acquires a non-blocking independent shared flock on `.maintenance.lock` (`try_lock_shared` on a fresh fd, failing closed if an exclusive maintenance lock is held) so a detached `spawn_blocking` publish cannot outlive the caller's outer shared lock guard if the async future is cancelled mid-publish; this is deadlock-free because an independent non-blocking shared flock never blocks on an outer shared lock. When an operation locks multiple local encrypted stores (e.g., `gc-blobs --all-stores`, `migrate-blobs` between two local encrypted stores), always acquire locks in deterministic ascending `StoreName` order to prevent deadlock.
- **Writers (shared lock held from staging through PostgreSQL commit):**
  - `StoreRegistry::acquire_write_lock(&self, store: &StoreName) -> Result<Option<StoreLockGuard>, AppError>` acquires a shared lock for `LocalEncrypted` stores (returns `Ok(None)` for S3 / `LocalCas`).
  - Every publication path writing to `LocalEncrypted` -- HTTP `/u/{tok}` & `/u/{tok}/raw`, Console `POST /api/content/items/{id}/files`, MCP `upload_file`, `lifecontext-sources` attachment ingest, `migrate-blobs` (destination), and `keys rotate-gen --from --to` -- MUST acquire the shared write lock BEFORE `BlobStore::put` and hold it until AFTER the PostgreSQL `vault.files` transaction commits (or rolls back)!
  - `serve` NEVER holds a process-lifetime shared lock (so online `gc-blobs`, `keys rewrap`, and backups run cleanly without restarting `serve`).
- **Maintenance (exclusive lock):** `gc-blobs`, `keys init`, `keys rewrap`, and `keys rotate-gen --init-only` acquire the exclusive lock BEFORE taking snapshots or mutating `keys/` / `blobs/`, and hold it through completion.

**`keys init` ordering & interrupted-init recovery:**
1. Pre-check BEFORE mutation: reject if `sha256` exists (including symlink).
2. Create `<blob_dir>` (`0700`, and `sync_fd` parent of newly created `<blob_dir>`), `keys/`, `blobs/`, `.tmp/` (`0700`), and `.maintenance.lock` (`0600`), then acquire exclusive `.maintenance.lock`.
3. **Under exclusive lock, recheck preconditions:**
   - Reject if `sha256` exists.
   - Reject if `.lifecontext-store` OR `keys/gen-1.age` already exists (NEVER overwrite or regenerate an existing envelope, even with `--force`!).
4. **Commit step A (`keys/gen-1.age` first):** Stage `keys/.gen-1.age.init-<uuid>` (`0600`), `sync_fd`, publish via `linkat` to `keys/gen-1.age` (fails on `EEXIST`), `sync_fd(keys_fd)`, unlink temp, `sync_fd(keys_fd)`.
5. **Commit step B (`.lifecontext-store` last -- initialization commit point):** Stage `<blob_dir>/.lifecontext-store.tmp-<uuid>` (`0600`), `sync_fd`, publish via `linkat` to `.lifecontext-store` (fails on `EEXIST`), `sync_fd(root_fd)`, unlink temp, `sync_fd(root_fd)`.
6. **Recovery for all 3 interrupted-init states:**
   - *Empty interrupted root* (dirs/lock exist, neither `keys/gen-1.age` nor `.lifecontext-store` exists): re-running `keys --store <name> init` succeeds cleanly.
   - *Envelope-only root* (`keys/gen-1.age` exists, `.lifecontext-store` missing -- crash between step 4 and step 5): operator runs `lifecontext keys --store <name> init --recover-existing --identity <path>`. Under exclusive lock, this decrypts `keys/gen-1.age` using a new bootstrap-only `decrypt_gen_kek_envelope_bootstrap()` helper in `crypto.rs` (since `decrypt_gen_kek_envelope_unpinned` at `crypto.rs:409` requires `expected_store_id`), verifies `gen_id == 1`, `version == 2`, `algorithm`, atomically writes the missing `.lifecontext-store` with that envelope's `store_id`, and prints the TOML snippet.
   - *Completed-but-unconfigured root* (both `keys/gen-1.age` and `.lifecontext-store` exist, operator lost terminal snippet): `lifecontext keys --store <name> inspect --gen 1 --identity <path>` (or `init --recover-existing --identity <path>`) verifies `marker.store_id == envelope.store_id` and prints the TOML snippet.
   - Reconstructed commitments are strictly trust-on-first-use operator output; neither `init --recover-existing` nor `inspect` may ever silently replace existing trusted pins in `config.toml`!

**`keys rewrap` local CAS & independent new-identity verification:**
- Keep `--identity <path>` strictly for selecting the **decryption** identity override (matching existing S3 CLI semantics).
- Add separate `--verify-identity <path>` (conflicts with `--skip-roundtrip-check`): when provided, verify the newly re-encrypted envelope decrypts using ONLY `--verify-identity` before writing/replacing (proving the new server identity independently decrypts the envelope rather than merely relying on a union containing old/recovery identities).
- Local `replace_envelope_cas` runs under exclusive `.maintenance.lock` (acquired once by the CLI command across the rewrap operation): reads current `keys/gen-<N>.age` (<= 64 KiB), asserts SHA-256 digest matches expected `EnvelopeVersion`, writes `keys/.gen-<N>.age.rewrap-<uuid>` (`0600`), `sync_fd`, atomically `renameat` over `keys/gen-<N>.age`, `sync_fd(keys_fd)`.
- Crash-resumable `--all`: each generation commits atomically; if `--all` crashes partway, re-running `keys rewrap --all` safely completes remaining generations. Document the staged 2-step multi-generation rewrap procedure in `docs/operations.md` (add new recipient -> `rewrap --all --verify-identity <new>` -> verify startup with new identity alone -> remove old recipient -> `rewrap --all --verify-identity <new>`).

---

## 6. Phase 2: GC, Migration, Diagnostics, Console Uploads & Backups

### 6.1 Identity-Free Local Encrypted GC (`LocalEncryptedAdminStore` + `gc.rs`)

- **No private `age` identities required:** `LocalEncryptedAdminStore` opens `<blob_dir>` via `SafeDir`, validates `.lifecontext-store` (`store_id == config.encryption.store_id` AND **`initial_store_name == configured store_name`** -- fail closed on mismatch!), and enumerates ONLY `blobs/<hh>/<jj>/<uuidv7>` (structurally excludes `keys/`, `.lifecontext-store`, `.maintenance.lock`, `.tmp/`, and any future `.uploads/`).
- **Correct lock & snapshot ordering (`gc.rs:158-310` refactor):**
  1. Prepare all targeted local admin handles BEFORE connecting to PostgreSQL (validating markers and namespace overlap).
  2. Acquire exclusive `.maintenance.lock` on all targeted `LocalEncrypted` stores in deterministic sorted `StoreName` order.
  3. Capture `cutoff_now = SystemTime::now()` and `gc_cutoff = cutoff_now.checked_sub(effective_grace)` **BEFORE** opening the PostgreSQL `REPEATABLE READ READ ONLY` snapshot.
  4. Snapshot `vault.files` (active + soft-archived) and non-terminal `mcp.blob_uploads` inside the single `REPEATABLE READ READ ONLY` transaction.
  5. Sweep unreferenced blobs and orphaned `.tmp/*.part` files while holding the exclusive lock(s), then release locks.
- **Sorted bounded incremental pagination:** Because `rustix::fs::Dir` / `readdir` order is arbitrary, walk shards `00..=ff` / `00..=ff` in sorted order; within each visited `<hh>/<jj>` shard, collect valid canonical lowercase UUIDv7 regular files matching `(hh, jj) == (bytes[14], bytes[15])` (skipping symlinks/non-regular files), **sort by UUID string**, filter entries strictly `> cursor` (`"<hh>/<jj>/<uuidv7>"`), and return at most `limit` entries with `next_cursor` set to the last returned key.
- **Strict timestamp safety (fixes `blob_store.rs:577` and `gc.rs:585` hazards):**
  - Convert `fstat` signed `st_mtime`/`st_ctime` seconds and platform nanoseconds with checked arithmetic (`Option<SystemTime>`, `None` on negative/overflow).
  - Compute `effective_ts = match (mtime, ctime) { (Some(m), Some(c)) => Some(m.max(c)), _ => None }` (require both valid; NEVER substitute `SystemTime::UNIX_EPOCH`!).
  - **Explicitly skip deletion** if `effective_ts` is `None` OR `effective_ts > cutoff_now` (future timestamp), **even when `effective_grace == Duration::ZERO`**! (Do NOT use `cutoff_now.duration_since(ts).unwrap_or(Duration::ZERO)` which wrongly treats future timestamps as age 0!)
  - Apply the exact same timestamp rules, `effective_grace`, and `--dry-run` reporting to `.tmp/*.part` orphan cleanup under `.maintenance.lock`.
- Update `gc.rs:366` (`validate_referenced_stores_against_config`) to accept any configured encrypted store (`LocalEncrypted` or `S3Encrypted`) for `store:<name>/v1/*` URIs, failing closed on unconfigured stores or invalid URIs.

### 6.2 Migration (`migrate-blobs` in `migrate.rs`)

- Supports all pairs across `LocalCas`, `LocalEncrypted`, and `S3Encrypted`.
- Replace all `from_is_local` / `registry.is_local()` assumptions in `migrate.rs` (including source URI prefix selection at `migrate.rs:431-475`: use `from_cfg.uses_legacy_cas()` to choose `"blob:sha256/"` vs `format!("store:{from_store}/v1/")`).
- Run `uq_vault_files_item_uri` preflight (`check_local_destination_preflight`) ONLY when `to_cfg.uses_legacy_cas()`.
- Hold the destination shared write lock (`StoreRegistry::acquire_write_lock(&to_store)`) around each row's `copy_and_verify_single_blob` + conditional PostgreSQL `UPDATE`.
- **Default `--verify` for plaintext -> encrypted migrations:** When `from_cfg.uses_legacy_cas()` and `to_cfg.encryption().is_some()`, perform full destination readback decryption + SHA-256 verification by default (unless `--no-verify` is explicitly passed).
- **Persist verified `checksum`:** When migrating a legacy `blob:sha256/<hex>` row whose `vault.files.checksum` is empty, persist `put.sha256_hex` into `checksum` alongside `external_uri` and `external_size_bytes` in the conditional `UPDATE vault.files`.
- Update `verify_destination_blob` (`migrate.rs:285-365`) to dispatch on `StoreRegistry::encrypted_store(store)` (supporting both `S3Encrypted` and `LocalEncrypted`).

### 6.3 CLI Parity, Strictly Read-Only `doctor`, `local-qualify`, and `/readyz`

- **CLI parity (`crates/lifecontext/src/main.rs` & `blobs_cli.rs`):**
  - `keys --store <name> init [--recover-existing] | inspect | rewrap [--verify-identity <path>] | rotate-gen`: works on both `LocalEncrypted` and `S3Encrypted` (`keys drain-uploads` and `s3-qualify` remain S3-only with clear error messages if pointed at local).
  - `verify-blobs --store <name> | --all-stores`: verifies all `LocalEncrypted` and `S3Encrypted` stores against `vault.files` (active + soft-archived).
  - `recover-blob --store <name> --blob-id <uuid> --output <path>`: works directly against both `LocalEncrypted` and `S3Encrypted` (zero PostgreSQL). Offline `--key-file --input` continues working unchanged.
- **`lifecontext local-qualify --store <name>` (new subcommand):** Explicitly runs mutation probes on a `LocalEncrypted` (or `LocalCas`) root: `0700` dir creation/permissions, `openat(O_NOFOLLOW)` symlink rejection, `File::try_lock()` / `try_lock_shared()` advisory lock, atomic no-replace `linkat` (`EEXIST` check) in both `blobs/` and `keys/`, `sync_fd` on file + directory, and cleanup. Works pre-init and post-init without requiring DB/OAuth/age identities.
- **Strictly read-only `doctor` (`crates/lifecontext/src/doctor.rs`):**
  - Fix existing read-only violation (`doctor.rs:325-334` writing `.doctor-probe-*`): `doctor` MUST NOT call mutating constructors (`LocalFsBlobStore::open`), MUST NOT call `verify_runtime_prereqs()`, and MUST NOT create, chmod, or write any file in any store!
  - Check `[3]` inspects every configured store:
    - `LocalCas`: verifies `root`, `sha256/`, `.tmp/` exist as non-symlink `0700` dirs and do NOT contain `.lifecontext-store`, `keys`, or `blobs`.
    - `LocalEncrypted`: verifies `root`, `keys/`, `blobs/`, `.tmp/` exist as non-symlink `0700` dirs, validates `.lifecontext-store` (`store_id` match; warns on `initial_store_name` mismatch), verifies identity file mode `0400`/`0600`, lists `keys/gen-*.age`, eagerly decrypts + commitment-verifies every allowlisted generation (zeroizing KEKs), warns on unlisted/out-of-range `gen-*.age`, and warns prominently if `default_store` is encrypted and `files.inline_threshold_bytes > 0`.
    - `S3Encrypted`: unchanged (plus `inline_threshold_bytes > 0` warning if default).
- **`/readyz` (`crates/lifecontext/src/server.rs:381-400`):**
  - Query `StoreRegistry` health across ALL configured local stores (not just the first `local_store()`): re-stat each configured local root path and assert `(st_dev, st_ino)` still matches the pinned root dirfd opened at boot (detecting unmounted or replaced volumes immediately!), and for `LocalEncrypted` verify `.lifecontext-store` is still readable with matching `store_id`. Cheap bounded check; never decrypts keys or calls S3.

### 6.4 Console Single-Shot Attachment Upload Fallback

Currently, `AttachmentPreviews.svelte:152-158` and `ContentReader.svelte:1161` hide the attachment uploader completely when `uploads.multipart_enabled` is false (all local stores). To make local encrypted stores first-class in the Web Console:

- **Backend (`crates/lifecontext-console/src/routes.rs` & `content.rs`):**
  - Extend `UploadCapabilitiesView` on `GET /api/me` with `single_shot_enabled: bool` (`true` whenever `default_store` is writable).
  - Add route `POST /api/content/items/{id}/files` (optional query `?replace_file_id=<uuid>`) mounted with:
    - `require_web_session_middleware` + `require_write_session(&state, &headers)` (same-origin + `X-CSRF-Token`, identical to Console multipart routes).
    - **Bounded route-scoped body limit (do NOT use `DefaultBodyLimit::disable()`):** `DefaultBodyLimit::max(max_blob_bytes.checked_add(256 * 1024))` (checked `usize::try_from`, capping framing overhead) PLUS independent exact `max_blob_bytes` file-byte enforcement inside the stream, preserving `413 Payload Too Large` on both Axum `MultipartRejection`/`MultipartError` and stream overflow.
    - `ConcurrencyLimitLayer::new(16)`, `TimeoutLayer` of `file_request_timeout_secs.max(360)`.
  - Handler contract:
    1. Parse optional `?replace_file_id=<uuid>` query parameter up front so BOTH item write authorization (`my_item_access >= 2`, vault privilege, item not archived) AND replacement preflight (`verify_upload_preflight` with `ReplaceMissingBehavior::Conflict`, matching `multipart.rs:958`) run BEFORE reading a single body byte!
    2. Acquire `state.transfer_semaphore` permit (`TRANSFER_SEMAPHORE_WAIT`).
    3. Stream `multipart/form-data` with strict field hygiene: accept strictly one `file` field plus optional `description` (<= 4 KiB) and `reason` (<= 4 KiB); reject unknown, duplicate, or malformed fields (`400`) and excess field count (> 4). Consume and validate the entire multipart form before committing to PostgreSQL.
    4. Accumulate >= 12 bytes of leading file content across fragmented chunks (rejecting 0-byte files with `400`), replay those exact prefix bytes once into the upload stream, and apply the **complete `multipart.rs:1608-1651` MIME & filename policy** (`extract_and_validate_filename`, `resolve_upload_mime`, `enforce_mime_extension`, and when `files.multipart_strict_mime_allowlist` is enabled require sniffed/resolved equality and strict allowlist match).
    5. Acquire the shared write lock on `default_store` (`StoreRegistry::acquire_write_lock`), stream directly through `state.blobs.put(...)` (O(1) RAM, bypassing `inline_threshold_bytes` so encrypted default stores never silently write Console uploads as plaintext `BYTEA`), and commit via `commit_staged_upload` (which preserves the transactional replacement recheck in `upload.rs:373-391`) under `with_user_tx` (`AUDIT_ACTOR_UI`) while still holding the shared write lock.
    6. Return `201 Created` serializing `UploadedFileResult` (exact JSON fields expected by TS `MultipartCompleteResponse`: `{ file_id, item_id, filename, mime_type, size_bytes, checksum, storage, replaced_file_id? }`) with `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.
    7. Return Console JSON error payloads compatible with `parseMultipartErrorPayload` (`{ "error": { "message": "...", "code": "..." } }`), including for Axum `Multipart` extractor rejections.
- **Frontend (`crates/lifecontext-console/ui/src/`):**
  - Update `UploadCapabilities` in `types.ts` with `single_shot_enabled?: boolean`.
  - Gate uploader visibility in `AttachmentPreviews.svelte` and `ContentReader.svelte` on `canUpload && canAccessVault && (uploadCapabilities?.multipart_enabled || uploadCapabilities?.single_shot_enabled)`.
  - In `AttachmentUploader.svelte`: when `uploads.multipart_enabled` is true, preserve the existing resumable multipart flow; when `multipart_enabled` is false and `single_shot_enabled` is true, submit a single `POST /api/content/items/{id}/files` `FormData` request with `X-CSRF-Token`. Hide Pause, Resume, and saved-session hints in single-shot mode; do NOT auto-retry after ambiguous completion; note in UI that cancelling an in-flight upload may not roll back an already-committed server write. Run `npm test && npm run check && npm run build` and commit updated `dist/`.

### 6.5 Fail-Closed Backups & Deployment Examples

- **`examples/integrations/restic/backup.sh`:**
  - Fix the silent data-loss trap where `backup.sh` only checks `${BLOB_DIR}/sha256` and succeeds silently if absent.
  - Derive every configured local store root from the resolved `config.toml` (add a small read-only helper subcommand `lifecontext backup-manifest` or validate explicit store roots against `config.toml`), validate every `.lifecontext-store` marker `store_id` and every pinned `keys/gen-<N>.age`, and **fail closed (non-zero exit)** if any expected root, marker, `keys/`, `blobs/`, `sha256/`, or `config.toml` is missing.
  - Back up the exact `${BACKUP_STAGING_DIR}/context.dump` file (not the whole staging directory), every required `sha256/` / `blobs/` / `keys/` / `.lifecontext-store`, and `config.toml`, explicitly excluding `.tmp/` and private `age` identities.
  - Coordinate backup exclusion with `gc-blobs`, `keys` maintenance, and config edits from BEFORE `pg_dump` through successful `restic backup` completion (preserve `T1 >= T`).
  - Document in `docs/operations.md` that on restore, operators recreate empty `0700` `.tmp/` and `0600` `.maintenance.lock` (or run `local-qualify` / `doctor`) before starting `serve`, and test full restore onto an isolated host using the offline recovery identity.
- **`examples/config/config.toml` & `docs/operations.md` / `docs/architecture.md`:**
  - Add commented `[files.stores.local_enc]` example in `examples/config/config.toml`.
  - Document local encrypted setup (`local-qualify`, `keys init`, `keys inspect`, `keys init --recover-existing`), staged 2-step multi-gen `keys rewrap --verify-identity`, migration & rollback (noting changing `default_store` does not reverse migration), and Docker/systemd credential separation (noting `examples/integrations/docker/Dockerfile` pre-creates `/var/lib/lifecontext/blobs/sha256`, so encrypted local stores must use a distinct directory such as `/var/lib/lifecontext/blobs-encrypted`).

---

## 7. Verification Matrix

All workspace checks in `AGENTS.md` (`cargo fmt`, `cargo clippy` default & `--no-default-features`, `cargo test` default & `--no-default-features`, `cargo deny check`, UI `npm test && npm run check && npm run build`) plus dedicated unit & live PostgreSQL 18 E2E coverage:
1. **Crypto & format interop:** Local-encrypted `LCB2` blobs decrypt identically via shared codec, `S3BlobStore` codec, and standalone offline `recover-blob --key-file --input`.
2. **Record boundaries & integrity:** 0-byte, 1-byte, exact 1 MiB, multi-MiB, cross-chunk `Range`, suffix `Range`, corrupted record/footer, truncated/extended file, mismatched `external_size_bytes`/`checksum`.
3. **Filesystem & marker safety:** Uninitialized dir fail-closed, plaintext-on-encrypted downgrade fail-closed BEFORE any mutation (including dangling symlinks for `.lifecontext-store`/`keys`/`blobs`), encrypted-init-on-`sha256/` fail-closed, mismatched `store_id` marker fail-closed, symlink at root / shard / blob / key rejected, FIFO `O_NONBLOCK` rejection, duplicate/nested `blob_dir` (lexical + symlink alias) rejected, `EEXIST` collision fails closed (no overwrite/dedup), `.tmp` cleanup on error/cancel.
4. **Key lifecycle & crash-point recovery:** `keys init` crash-point tests (empty interrupted root, envelope-only root -> `init --recover-existing`, completed-but-unconfigured root -> `inspect`), `keys rewrap` under `.maintenance.lock` with CAS mismatch rejection + `--verify-identity` independent verification + partial `--all` resume, `keys rotate-gen --init-only` + `--from --to`, `verify-blobs --all-stores`, `recover-blob --store`.
5. **Migration & coordinated GC:** `local <-> local_enc <-> s3` migrations with default `--verify`, legacy empty-checksum backfill, `uq_vault_files_item_uri` preflight on `--to local` (skipped on `--to local_enc`), identity-free `gc-blobs` failing closed on marker `initial_store_name` mismatch, concurrent GC vs publication lock serialization test, shuffled-directory sorted pagination test, zero-grace future & invalid timestamp skip tests, `.tmp/*.part` grace & `--dry-run` tests, strictly read-only `doctor` + `inline_threshold_bytes > 0` warning, `local-qualify`, mount-aware `/readyz` across multiple local stores.
6. **Console single-shot upload:** Authenticated `POST /api/content/items/{id}/files` (CSRF, same-origin, RLS write check, `can_access_vault`, `?replace_file_id` conflict preflight, bounded body limit + `413` on both framing & stream overflow, malformed/duplicate/unknown multipart field rejection, strict MIME policy parity, encrypted local storage, `UploadedFileResult` JSON + `parseMultipartErrorPayload`-compatible errors) + UI tests (`npm test && npm run check && npm run build`).
