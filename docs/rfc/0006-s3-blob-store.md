# RFC 0006: Application-Encrypted S3 Blob Store, Named Stores & Resumable Multi-GiB Uploads

- **RFC:** 0006
- **Status:** Draft (Revision 5)
- **Date:** 2026-12-15
- **Applies to:** `lifecontext` (`crates/lifecontext-core`, `crates/lifecontext-files`, `crates/lifecontext-sources`, `crates/lifecontext-console`, `crates/lifecontext-mcp`, Svelte Console UI, additive migrations for `vault.files.external_size_bytes` + `vault.active_files` and `mcp.blob_uploads` / `mcp.blob_upload_parts` + `mcp.check_file_published` + `context.assert_upload_publishable`, `deploy/`, and operator CLI)
- **Builds on:** RFC 0001 (`LocalFsBlobStore`, `/f/<tok>`, `/u/<tok>`, strict download CSP/MIME headers, offline `gc-blobs`), RFC 0002 (item ACLs & circles), RFC 0003 (SQL-managed `user_id` UUIDv7, 4 static PG roles, `context.grant_static_roles()`, `lifecontext-mcp doctor`, multi-provider env secret conventions)

---

## 1. Problem Statement, Goals & Non-Goals

### 1.1 Motivation

RFC 0001 introduced `LocalFsBlobStore` (`<blob_dir>/sha256/<hh>/<jj>/<64-hex>`) to keep attachments out of PostgreSQL `BYTEA` while preserving O(1) RAM streaming and native HTTP `Range` delivery. That design works cleanly for small deployments and mobile PDF/photo scans (`<= 95 MiB`), but hits four structural walls as households archive larger media (family videos, DICOM medical imaging archives, tax document bundles, encrypted backups, multi-hundred-MiB scans):

1. **Small VPS local disk exhaustion:** Self-hosters frequently run `lifecontext-mcp` on a 20-40 GiB VPS where local block storage is expensive and must not grow to hundreds of GiB of binary blobs.
2. **Reverse-proxy body ceilings:** Cloudflare Free/Pro enforces a hard **100 MiB** per-request HTTP body cap, and standard Caddy/Nginx reverse-proxy configs enforce similar single-request body limits and timeouts. A single `POST /u/{tok}` or `PUT /u/{tok}/raw` request cannot reliably upload a 2 GiB video or archive.
3. **Unresumable transfers on mobile/WAN networks:** A dropped Wi-Fi or cellular connection at 85% of a 1.5 GiB single-shot upload wastes all transferred bytes and forces a restart from byte 0.
4. **Trusting third-party object storage with family documents:** Storing raw passports, tax returns, medical records, and family archives on Cloudflare R2, Backblaze B2, or AWS S3 without client-side application encryption exposes sensitive personal documents to the storage provider, misconfigured bucket ACLs, or provider-side subpoenas/breaches.

### 1.2 Architecture Overview

```mermaid
flowchart LR
    Client["Web Console / Mobile Browser / CLI Agent"]
    Proxy["Edge Proxy (Caddy / Direct TLS / Optional Cloudflare 100 MiB cap)"]
    Server["lifecontext-mcp (Rust / workspace forbid unsafe_code)"]
    IdFile["LIFECONTEXT_BLOBS_IDENTITIES_FILE (owner-only, decrypted at boot & dropped)"]
    PG["PostgreSQL 18 (vault.files URI + external_size_bytes; mcp.blob_uploads)"]
    StoreA["Named S3 Store: myb2 (store:myb2/v1/<uuidv7>, LCB2)"]
    StoreB["Named S3 Store: my_r2 (store:my_r2/v1/<uuidv7>, LCB2)"]
    Local["Named Local Store: local (blob:sha256/<64-hex>)"]

    Client -->|"16 MiB multipart parts or Range GET"| Proxy
    Proxy -->|"HTTPS / Tailscale"| Server
    IdFile -.->|"age PQ identity (loaded at startup only; never in PG/TOML)"| Server
    Server -->|"RLS metadata + durable resumable upload state"| PG
    Server -->|"URI-routed read/write (default_store)"| StoreA
    Server -.->|"Permanent URI-routed coexistence"| StoreB
    Server -.->|"Permanent URI-routed coexistence"| Local
```

### 1.3 Design Goals

1. **Application-layer encryption before S3 egress (hybrid PQ by default):** Encrypt all blob payloads inside `lifecontext-mcp` before they leave the server using standardized primitives (`age` v1 with native `age 0.13` hybrid `ML-KEM-768+X25519` recipients by default, `XChaCha20-Poly1305`, and `HKDF-SHA256`) wrapped in the **`LCB2`** fixed-record + 160-byte authenticated-EOF-footer format. Keep **zero plaintext key material in PostgreSQL** (only a transient `gen_kek`-wrapped DEK ciphertext during in-flight uploads, cleared on completion/abort).
2. **Retry-safe, R2-compliant resumable multi-GiB uploads:** Support uploads up to configurable `files.max_blob_bytes` (e.g., 5 GiB+, scaling dynamically up to **625 GiB** at `K = 64` chunks/part in proxied mode under Cloudflare's 100 MiB cap) with O(1) RAM streaming per multipart part, zero local VPS disk spooling, strictly equal-size non-final S3 parts (100% Cloudflare R2 compliant), and **negligible AEAD nonce-collision probability (`< 2^-129`)** across part retries.
3. **Named remote stores & permanent URI-routed multi-backend coexistence:** Configure `1..N` named stores (`[files.stores.<name>]`, `rclone`-style) with `files.default_store` for new writes, while permanently serving reads across any combination of `store:<name>/v1/<uuidv7>`, legacy `blob:sha256/<64-hex>`, and inline `vault.files.data` (`BYTEA`) with zero dual-writes and no forced migration (`migrate-blobs` is strictly optional).
4. **Authenticated generation KEK provenance, explicit allowlists & clean key lifecycle:** Bind every encrypted store to an immutable `store_id` (UUIDv7), a durable monotonic `min_next_gen`, and an explicit `generations` allowlist carrying trusted SHA-256 KEK commitments in config. This blocks malicious S3 providers from forging or downgrading `keys/gen-<N>.age`, allows revoking a single compromised generation without bricking unrelated healthy generations, supports fast key rewrap via S3 `If-Match` CAS without touching blob bytes, and preserves standalone offline recovery via stock `age` CLI (`Go age >= 1.3` / `rage >= 0.13`) without PostgreSQL.
5. **O(1) HTTP `Range` decryption, persisted `external_size_bytes` & RFC 9110/0001 parity:** Persist plaintext `vault.files.external_size_bytes BIGINT` (and expose it on `vault.active_files`) in Phase 1 so listing items and `HEAD` requests need zero S3 calls and ranged seeks target the exact authenticated EOF footer offset, while preserving RFC 0001 / Console download security headers and fixing RFC 9110 Section 14.2 ranged `HEAD` compliance.
6. **Pragmatic, phased delivery with standard S3 signing:** Prototype standard S3 client libraries (`aws-sigv4` + `reqwest` / `object_store`) instead of maintaining an unaudited custom SigV4 stack, and deliver encryption + CLI recovery in Phase 1 before layering durable resumable multipart uploads in Phase 2 and advanced lifecycle operations in Phase 3.

### 1.4 Explicit Non-Goals & Honest Security Boundary

- **Honest server-side application encryption boundary (NOT browser end-to-end "zero-knowledge"):** Encryption terminates at the self-hosted `lifecontext-mcp` server. `lifecontext-mcp` holds active generation KEKs in process memory while serving so it can sniff magic bytes, enforce MIME/security headers, serve MCP `get_file(inline_image: true)`, and render Console text previews (`GET /api/content/files/{id}/text`). This protects data confidentiality and integrity at rest against the S3 storage provider, bucket misconfigurations, and database-only dumps -- it does **not** defend against a live root/RCE compromise of the `lifecontext-mcp` host itself.
- **TLS / reverse-proxy plaintext boundary:** Any TLS-terminating edge proxy placed in front of `lifecontext-mcp` (such as Cloudflare orange-cloud proxy) observes browser upload/download plaintext in transit. Operators seeking to exclude edge CDNs from the plaintext path should terminate TLS directly on their own host (e.g., Caddy with DNS-only records or Tailscale/WireGuard).
- **Cross-user deduplication on S3:** Deduplicating ciphertext across users leaks file existence (confirmation-of-a-file oracle) and content hashes to S3. Every S3 upload (and every migrated row) receives an independent random `UUIDv7` key and random 256-bit DEK.
- **Dual-writing the same file to multiple stores:** Each attachment lives in exactly one store (the active `default_store` at upload time). Multi-copy durability is achieved via S3 bucket versioning (where supported) and append-only offsite S3 mirroring (Section 7.5), not synchronous dual-write.
- **S3 Glacier/Tape archival tiers:** Configured S3 buckets are assumed to serve immediate `GetObject` latency (hot or instant-retrieval classes).
- **Deferred out of Phase 1-2:** Direct-to-S3 unencrypted transfers (`mode = "none"` with `direct_uploads` / `direct_downloads`), in-memory DEK LRU caching, `UploadPartCopy`, online `SIGHUP` hot reload, online `age-plugin-*` hardware subprocesses inside `serve`, and parallel encrypted uploads (BLAKE3) are explicitly deferred to Phase 3 or later RFCs.

---

## 2. Standardized Cryptographic Primitives & `LCB2` Record Framing

`LCB2` is a purpose-built blob container format constructed strictly from standardized, peer-reviewed cryptographic primitives (`age` v1 with hybrid `ML-KEM-768+X25519`, `XChaCha20-Poly1305`, `HKDF-SHA256`, `SHA-256`) implemented in audited Rust crates (`age = "0.13"`, `chacha20poly1305`, `hkdf`, `sha2`, `subtle`, `zeroize`). All workspace crates enforce `#![forbid(unsafe_code)]` (note that transitive cryptographic dependencies such as `ring` use audited C/assembly routines). Every `LCB2` framing rule will be backed by deterministic test vectors checked into the repository.

**Why a custom container format (`LCB2`) instead of raw `age` v1 or Tink Streaming AEAD:**
- Raw `age` v1 does not provide generation-level key lookup/rewrap without re-encrypting every object or binding an immutable `store_id`, `blob_id`, `plaintext_len`, and `plaintext_sha256` into chunk and footer authentication.
- Putting the authenticated metadata + `plaintext_sha256` + `wrapped_dek` into a **fixed 160-byte EOF footer** while encrypting fixed 1 MiB plaintext chunks with **per-record random 192-bit nonces** simultaneously solves: (a) **negligible nonce-collision probability on multipart part retries**, (b) **strictly equal-size non-final S3 parts for Cloudflare R2**, (c) **O(1) Range seek math**, (d) **authenticated `plaintext_len` and full-object `plaintext_sha256`**, and (e) **offline recovery without PostgreSQL**.

```text
Tier 1 (S3: <prefix>/keys/gen-<N>.age)
  Standard age v1 ciphertext encrypted to 1..=16 hybrid PQ recipients (age1pq1..., mlkem768x25519)
  Authenticated against trusted config: immutable store_id + explicit generations allowlist
  with SHA-256 commitment = SHA-256("lifecontext-gen-kek-v1" || store_id || gen_id_be32 || gen_kek)
    |-- decrypted ONCE at boot via LIFECONTEXT_STORE_<UPPER_NAME>_IDENTITIES_FILE or
    |   LIFECONTEXT_BLOBS_IDENTITIES_FILE (owner-only); private identities dropped/zeroized
    v
  Immutable StoreRuntime holding HashMap<gen_id, Zeroizing<[u8; 32]>> (gen_kek)
    |
    v
Tier 2 (S3: <prefix>/blobs/<hh>/<jj>/<uuidv7>, final 160 bytes = EOF Footer)
  Fixed 160-byte authenticated EOF Footer ("LCB2" ... "2BCL")
  wrapped_dek_and_hash[80] = XChaCha20-Poly1305(
      gen_kek, footer_nonce[24], AAD=footer[0..52], pt=per_blob_dek[32] || plaintext_sha256[32]
  )
  footer[0..52] authenticates: magic, version=2, chunk_log2=20, flags=0, store_id, gen_id,
                               blob_id, plaintext_len (plaintext_sha256 is ENCRYPTED, never cleartext to S3)
    |
    v
  32-byte per-blob root DEK (per_blob_dek, Zeroizing<[u8; 32]>)
  stream_key[32] = HKDF-SHA256(ikm=per_blob_dek, salt=blob_id[16], info="lifecontext-lcb2-stream-v1")
    |
    v
Tier 3 (S3: <prefix>/blobs/<hh>/<jj>/<uuidv7>, bytes 0..(L_c - 160))
  Sequence of fixed-chunk encrypted records (C = 1 MiB = 1_048_576 B; full record R = 1_048_616 B)
  Record i: [record_nonce: 24 B fresh OS CSPRNG][ciphertext: <= C bytes][tag: 16 B Poly1305]
  record_aad[45] = "LCB2" || store_id[16] || gen_id(u32 BE) || blob_id[16] || chunk_idx(u32 BE) || is_final(u8)
```

| Tier | Artifact & Location | Primitive | Key Lifetime / Scope | What Rotation Touches |
| --- | --- | --- | --- | --- |
| Tier 1 | `<prefix>/keys/gen-<N>.age` in S3 | `age` v1 (`age 0.13`, native `mlkem768x25519` hybrid PQ) | Server / recovery identity keys (verified against trusted `generations` allowlist + SHA-256 commitments) | Single ~1.7-3.7 KiB file via `If-Match` CAS (0 blob bytes) |
| Tier 2 | Final `160` bytes of each S3 blob (`LCB2` EOF Footer) | `XChaCha20-Poly1305` (256-bit key, 192-bit nonce) | 1 Generation KEK per generation `N`; 1 random root DEK per blob | New uploads use `active_gen`; old blobs stay readable while `gen_id` is in `generations` allowlist |
| Tier 3 | Bytes `0..(L_c - 160)` of each S3 blob | `HKDF-SHA256` subkey + `XChaCha20-Poly1305` per-record random 192-bit nonces | Per-blob `stream_key`, fresh 192-bit OS CSPRNG nonce per record/attempt, 45-byte AAD | Immutable ciphertext records; retries generate fresh nonces |

### 2.1 Tier 1 -- Generation KEK (`<prefix>/keys/gen-<N>.age`), Trusted Commitments & Hybrid PQ Default

Each key generation `N` (`N: u32`, `N >= 1`) is stored in the store's S3 bucket at `<prefix>/keys/gen-<N>.age` (or `keys/gen-<N>.age` when `prefix` is empty).

- **Crate & PQ standard pin:** Pin **`age = "0.13"`** (MSRV 1.87; native `age::pq::{Identity, Recipient}` shipped in `age 0.13.0`; no `post-quantum` Cargo feature and no `age::mlkem` module). `age::pq` is compiled unconditionally and uses `hpke::kem::XWingRejectNonContrib` (`mlkem768x25519` stanza tag, salt `age-encryption.org/mlkem768x25519`, per `c2sp.org/age`).
- **Hybrid PQ required by default (`recipient_policy = "pq-required"`):**
  - Personal vaults (passports, medical imaging, tax returns) are classic harvest-now-decrypt-later (HNDL) targets, and asymmetric decryption runs only once per generation at server boot.
  - All new encrypted S3 stores default to `recipient_policy = "pq-required"`, accepting only hybrid PQ recipients (`age1pq1...`, 1,959 chars each) and identities (`AGE-SECRET-KEY-PQ-1...`).
  - **Mixing classical and PQ recipients is STRICTLY FORBIDDEN:** Rust `age 0.13`'s `Encryptor::with_recipients` rejects mixed recipient sets with `IncompatibleRecipients { l_labels: {"postquantum"}, r_labels: {} }`, and including any classical X25519 recipient weakens the entire generation to classical security. Config validation MUST reject mixed classical/PQ recipient lists at startup and in all `keys` CLI subcommands.
  - **Optional legacy classical read-only migration (`recipient_policy = "legacy-read-only"`):** If an operator ever needs to read a pre-existing classical X25519 `age` generation during migration, `recipient_policy = "legacy-read-only"` permits decrypting pre-existing classical envelopes (requiring `#[allow(deprecated)]` around `age::x25519` under workspace `clippy -D warnings`). A store with `recipient_policy = "legacy-read-only"` is **strictly forbidden from acting as an active writer** (`default_store` or `keys init` / `keys rewrap` / `keys rotate-gen --init-only` target) and may only serve reads or act as the `--from` source of `migrate-blobs` / `rotate-gen`.
- **Honest cryptographic & interoperability caveats:**
  - **`age` v1 128-bit file-key caveat:** Even when wrapping a 256-bit `gen_kek` to a hybrid `ML-KEM-768+X25519` recipient, the `age` v1 envelope encrypts its payload under a random **128-bit file key** (~64-bit idealized Grover bound against a fault-tolerant quantum computer). Given the extreme sequential circuit depth of Grover's algorithm, this is practically acceptable for this threat model while protecting KEK encapsulation against Shor's algorithm (HNDL); however, RFC 0006 explicitly does **not** claim 128-bit post-quantum end-to-end symmetric security for the `age` v1 wrapper. Poly1305 128-bit tags and SHA-256 checksums remain sound in this threat model.
  - **Measured PQ envelope sizes:** Each `mlkem768x25519` stanza contributes ~1.5-1.6 KiB (1,120 B encapsulated key -> ~1,494 B base64 + stanza framing), plus shared `age` v1 header/MAC/payload overhead and `age 0.13`'s **unconditional** GREASE stanza (random 0-99 B body, adding ~30-170 B per encryption). On a fixed ~220-260 B JSON payload, encrypted envelope sizes range approximately **~1.7-1.9 KiB** for 1 PQ recipient, **~3.4-3.7 KiB** for 2 PQ recipients, and **~6.6-7.2 KiB** for 4 PQ recipients. Server/CLI envelope loaders bound `<prefix>/keys/gen-<N>.age` reads to `<= 64 KiB` and `<= 16` recipients to prevent DoS.
  - **Standardization & interop pinning:** NIST FIPS 203 standardizes ML-KEM; X-Wing (`draft-connolly-cfrg-xwing-kem`; `x-wing 0.1.1` implements draft-06) and `c2sp.org/age` PQ stanzas are not yet IETF RFCs. CI will run bidirectional interoperability tests between Rust `age 0.13` and upstream Go `age` (`>= 1.3`, with `1.4+` defaulting to PQ).
  - **Offline CLI version requirement:** Standalone decryption via `age -d -i /mnt/offline-usb/recovery.key gen-1.age` requires **Go `age >= 1.3`** or **`rage >= 0.13`** (older `age` binaries cannot parse `mlkem768x25519` stanzas).
- **Encrypted JSON payload inside `<prefix>/keys/gen-<N>.age`:**
  ```json
  {
    "version": 2,
    "store_id": "01950a1b-0000-7000-8000-000000000001",
    "gen_id": 1,
    "algorithm": "lcb2-xchacha20poly1305-v1",
    "created_at": "2026-12-15T00:00:00Z",
    "kek_b64": "<44-char standard base64 of 32-byte CSPRNG Generation KEK>"
  }
  ```
- **Trusted Generation KEK Commitments, Explicit Allowlist & Monotonic `min_next_gen`:**
  - Public-key `age` encryption provides confidentiality, **not** sender provenance: anyone knowing the public `recipients` (including a malicious S3 provider) could forge a valid `keys/gen-<N>.age` with a known `gen_kek` and trick the server into encrypting new uploads under the attacker's key.
  - To defeat forgery, substitution, rollback, and retired-ID reuse simultaneously, every encrypted S3 store configures:
    1. An immutable **`store_id`** (UUIDv7, minted once by `lifecontext-mcp keys --store <name> init`).
    2. An explicit **`generations`** allowlist of `{ id = <u32>, commitment = "<64-lowercase-hex>" }` entries.
    3. A pinned **`active_gen`** (`u32`), which MUST appear in `generations`.
    4. A durable monotonic **`min_next_gen`** (`u32`, validated `min_next_gen > max(id in generations)` with checked `u32` addition so `u32::MAX` exhaustion fails cleanly rather than wrapping), ensuring that even after a compromised generation `X` is pruned from `generations` and deleted from S3, `rotate-gen --init-only` allocates `max(min_next_gen, max_s3_gen + 1)` and can **never** reuse a retired `gen_id`. (For snapshot restore HWM safety, see Section 7.5.)
  - **Exact 74-byte commitment preimage:**
    ```text
    commitment = SHA-256(
        b"lifecontext-gen-kek-v1"        // 22 bytes (domain & suite tag)
        || store_id.as_bytes()[0..16]    // 16 bytes
        || gen_id.to_be_bytes()[0..4]    // 4 bytes
        || gen_kek[0..32]                // 32 bytes
    )
    ```
    *Note on algorithm agility:* The JSON envelope fields `version == 2` and `algorithm == "lcb2-xchacha20poly1305-v1"` are validated on decode and are not hashed inside the 74-byte commitment preimage; the domain tag `"lifecontext-gen-kek-v1"` binds this commitment format to `LCB2` (`XChaCha20-Poly1305`), and any future suite change MUST define a new domain tag (e.g., `"lifecontext-gen-kek-v2"`).
  - **Why commitments are strictly superior to numeric `[min_gen, active_gen]` intervals:**
    - **Blocks S3 KEK forgery:** Even with all public `recipients`, a malicious S3 provider cannot forge a `gen_kek` whose SHA-256 matches the operator-pinned `commitment` in `mcp.toml`.
    - **Survives `keys rewrap`:** Routine recipient rotation keeps the exact same `(store_id, gen_id, gen_kek)`, so the pinned `commitment` remains unchanged across `rewrap`.
    - **Supports selective revocation without bricking healthy generations:** If `gen 5` is compromised while healthy historical `gen 1..4` remain intact, the operator migrates `gen 5 -> gen 6` and removes ONLY `id = 5` from `generations`, leaving `1..4` and `6` readable.
- **Eager Startup Validation, Secret Precedence & Multi-Key Runtime (`StoreRuntime`):**
  - **Secret & identity precedence (matching `crates/lifecontext-core/src/config.rs:1520-1547`):**
    1. Within any `(VAR, VAR_FILE)` pair, **`*_FILE` takes precedence over inline `VAR`** when both are non-empty.
    2. For a store `<name>`, **per-store `LIFECONTEXT_STORE_<UPPER_NAME>_IDENTITIES(_FILE)` overrides shared `LIFECONTEXT_BLOBS_IDENTITIES(_FILE)`** (no implicit union across stores, preventing accidental cross-store key bleed).
    3. For CLI commands (`keys rewrap`, `keys rotate-gen`, `recover-blob`), **`--identity <path>` overrides** environment-configured identities for that invocation so break-glass recovery uses strictly the explicit identity file.
    4. File permission check enforces Unix `mode & 0o077 == 0` (owner-only permissions: permits `0400`, `0600`, or `0700`; recommend `0400` or `0600`). Identity files are bounded to `<= 64 KiB` and parsed identities are deduplicated.
    5. **Inline env var caveat:** When `*_FILE` is used, the file contents and parsed `age` identities are zeroized and dropped immediately after startup validation. When an inline `LIFECONTEXT_*_IDENTITIES` env var is used instead, the raw string remains in process environment memory (`/proc/<pid>/environ`) even after parsed keys are zeroized; production deployments SHOULD always use `*_FILE` (`0400`/`0600`).
  - **Eager boot validation & identity drop:** At startup (`lifecontext-mcp serve`), for every configured encrypted S3 store, the server fetches `<prefix>/keys/gen-<id>.age` for **EVERY** entry in `store.generations` (not just `active_gen`), decrypts each envelope, validates `version == 2`, `store_id == store.store_id`, `gen_id == id`, `algorithm == "lcb2-xchacha20poly1305-v1"`, exact 32-byte `kek_b64`, AND constant-time (`subtle::ConstantTimeEq`) equality against the pinned `commitment`. If ANY configured generation fails, startup fails closed immediately.
  - Once validated, the server publishes an immutable `Arc<StoreRuntime>` containing `store_id`, `active_gen`, and `HashMap<u32, Zeroizing<[u8; 32]>>` (`gen_keks`), and **immediately drops and zeroizes all parsed private `age` identities** before binding the HTTP listener. Result: zero asymmetric operations on request paths and zero cold-cache generation surprises after `rewrap`.
  - **Reload model:** `lifecontext-mcp serve` handles `SIGINT` and `SIGTERM` (`crates/lifecontext-mcp/src/main.rs:818-836`) and has no `SIGHUP` hot reload. **Phase 1-2 use Model A (controlled restart)** for all config/key transitions; optional Model B (atomic `ArcSwap<StoreRuntime>` with monotonic `runtime_epoch`, in-flight draining, and cross-process write-gen barrier) is deferred to Phase 3.

### 2.2 Tier 3 -- Fixed 1 MiB Encrypted Records with Per-Record Random 192-bit Nonces (`LCB2`)

Every S3 blob object inside a store lives at:

```text
<prefix>/blobs/<hh>/<jj>/<uuidv7>
```

where `<uuidv7>` is the canonical 36-character lowercase hyphenated RFC 9562 UUIDv7 (`blob_id`) and `<hh>/<jj>` are the lowercase hex encodings of the **last two random bytes** `blob_id.as_bytes()[14]` and `blob_id.as_bytes()[15]` (spreading objects uniformly across 65,536 prefixes instead of timestamp-correlated `blob_id[0..2]`).

Bytes `0..(L_c - 160)` consist of `num_chunks` sequential authenticated records:

- **Fixed constants (`LCB2` v2):**
  - Plaintext chunk size: **`C = 1_048_576` B** (`2^20` = 1 MiB, fixed for v2).
  - Maximum chunk count: **`MAX_CHUNKS = u32::MAX as u64 = 4_294_967_295`** (`chunk_idx` strictly in `0..num_chunks`, checked via `u32::try_from`, giving a maximum plaintext size of **`(2^32 - 1) * 1 MiB = 4 PiB - 1 MiB`**, `4_503_599_626_321_920 B`).
  - Per-record nonce length: `N = 24` B (fresh 192-bit OS CSPRNG per record, per upload attempt).
  - Poly1305 tag length: `T = 16` B.
  - Per-record overhead: **`O = N + T = 40` B**.
  - Full encrypted record length: **`R = C + O = 1_048_616` B**.
  - EOF Footer length: **`F = 160` B**.
- **Domain-separated stream key derivation (RFC 5869):**
  `per_blob_dek` (`Zeroizing<[u8; 32]>`) is strictly a root secret and is never used directly as a record AEAD key:
  ```text
  stream_key[0..32] = HKDF-SHA256(
      ikm  = per_blob_dek[0..32],
      salt = blob_id.as_bytes()[0..16],
      info = b"lifecontext-lcb2-stream-v1"
  )
  ```
- **Per-record wire layout (`0 <= chunk_idx < num_chunks`):**
  ```text
  [record_nonce: 24 B fresh OS CSPRNG] || [ciphertext: 0..=C bytes] || [poly1305_tag: 16 B]
  ```
- **Per-record Associated Data (`record_aad`, exact 45 bytes):**

  | Byte Offset | Length | Field | Value / Encoding |
  | --- | --- | --- | --- |
  | `0..4` | 4 B | `magic` | ASCII `"LCB2"` (`0x4C, 0x43, 0x42, 0x32`) |
  | `4..20` | 16 B | `store_id` | Raw 16-byte immutable store UUIDv7 |
  | `20..24` | 4 B | `gen_id` | `u32` BE |
  | `24..40` | 16 B | `blob_id` | Raw 16-byte blob UUIDv7 |
  | `40..44` | 4 B | `chunk_idx` | `u32` BE (`0 <= chunk_idx < num_chunks <= u32::MAX`; up to `4 PiB - 1 MiB`) |
  | `44..45` | 1 B | `is_final` | `u8` (`0x00` non-final, `0x01` final) |
  | **Total** | **45 B** | | `4 + 16 + 4 + 16 + 4 + 1 = 45` bytes exact |

- **Why per-record random 192-bit nonces eliminate multipart retry nonce-reuse exposure:**
  Deterministic counter nonces derived from `per_blob_dek` catastrophically break AEAD confidentiality and authenticity if a client retries Part `N` with different plaintext (e.g., a mutated local file or retry after an ambiguous S3 response). Because `LCB2` draws a **fresh 192-bit OS CSPRNG `record_nonce` for every record on every encryption attempt** under `XChaCha20-Poly1305`, retrying Part `N` with arbitrary plaintext has **negligible `(stream_key, nonce)` collision probability** (`< 2^-129` even across `2^32` records under one key). Binding `chunk_idx` and `is_final` in `record_aad` preserves chunk ordering, anti-truncation, and anti-extension protection (building on Hoang, Reyhanitabar, Rogaway, and Vizar's `STREAM` design while avoiding deterministic nonce-reuse fragility across retries).
- **Deliberate binding of `gen_id` in `record_aad`:** Routine key rotation (Playbook A) only rewraps `keys/gen-<N>.age` and leaves `gen_id` and blob bytes untouched, whereas compromise remediation (Playbook B) deliberately re-encrypts every affected blob with a fresh `blob_id` and `per_blob_dek` under the new generation.

### 2.3 Tier 2 -- Fixed 160-Byte Authenticated EOF Footer (`LCB2`) with Encrypted `plaintext_sha256`

Immediately following the final record (`chunk_idx = num_chunks - 1`, `is_final = 1`), every `LCB2` blob terminates with a fixed **160-byte authenticated EOF footer** (all multi-byte integers big-endian). Crucially, **`plaintext_sha256` is encrypted alongside `per_blob_dek` inside the AEAD payload** (never exposed in cleartext AAD), preventing the S3 provider from running known-file dictionary/confirmation attacks or cross-object duplicate correlation while preserving the exact 160-byte footer size:

| Byte Offset | Length | Field | Value / Encoding |
| --- | --- | --- | --- |
| `0..4` | 4 B | `magic` | ASCII `"LCB2"` (`0x4C, 0x43, 0x42, 0x32`) |
| `4..6` | 2 B | `version` | `u16` BE = `2` (`0x00, 0x02`) |
| `6..7` | 1 B | `chunk_log2` | `u8` = `20` (fixed `2^20 = 1_048_576` B for v2; any other value rejected) |
| `7..8` | 1 B | `flags` | `u8` = `0x00` (reserved; non-zero rejected by v2 readers) |
| `8..24` | 16 B | `store_id` | Raw 16-byte immutable store UUIDv7 (must equal configured `store.store_id`) |
| `24..28` | 4 B | `gen_id` | `u32` BE (must exist in configured `store.generations` allowlist) |
| `28..44` | 16 B | `blob_id` | Raw 16-byte UUIDv7 (must equal expected `blob_id` from `external_uri`) |
| `44..52` | 8 B | `plaintext_len` | `u64` BE (exact plaintext byte length `L_p`) |
| `52..76` | 24 B | `footer_nonce` | Fresh 192-bit OS CSPRNG nonce for `XChaCha20-Poly1305` |
| `76..156` | 80 B | `wrapped_dek_and_hash` | `XChaCha20-Poly1305(key=gen_kek, nonce=footer_nonce, aad=footer[0..52], pt=per_blob_dek[32] \|\| plaintext_sha256[32])` (64 B pt + 16 B tag) |
| `156..160` | 4 B | `footer_magic` | ASCII `"2BCL"` (`0x32, 0x42, 0x43, 0x4C`) |
| **Total** | **160 B** | | `4 + 2 + 1 + 1 + 16 + 4 + 16 + 8 + 24 + 80 + 4 = 160` bytes exact (`52 + 24 + 80 + 4 = 160`) |

**Footer verification rules on read:**
1. Verify exact 160 bytes received, `magic == b"LCB2"`, `footer_magic == b"2BCL"`, `version == 2`, `chunk_log2 == 20`, and `flags == 0`.
2. Assert `footer.store_id == store.store_id` and `footer.blob_id == expected_blob_id` (defeating cross-store and cross-blob ciphertext swap attacks).
3. Look up `gen_kek` for `footer.gen_id` in `StoreRuntime.gen_keks` (rejecting any generation not in the configured allowlist with a logged security error).
4. Decrypt `wrapped_dek_and_hash[80]` with `XChaCha20-Poly1305(gen_kek, footer_nonce, AAD = footer[0..52])`, recovering `per_blob_dek[0..32]` (into `Zeroizing<[u8; 32]>`) and `footer.plaintext_sha256[32..64]`. This cryptographically authenticates `magic`, `version`, `chunk_log2`, `flags`, `store_id`, `gen_id`, `blob_id`, `plaintext_len`, `per_blob_dek`, AND `plaintext_sha256` while keeping `plaintext_sha256` confidential from S3! Any authentication failure aborts immediately (`500`).
5. Verify `expected_L_c = lcb2_ciphertext_len(footer.plaintext_len)` equals the actual S3 object length `L_c`; when reading a `vault.files` row with non-NULL `external_size_bytes`, assert `footer.plaintext_len == external_size_bytes`; and when `vault.files.checksum` is non-empty, assert `hex(footer.plaintext_sha256) == vault.files.checksum` in constant time!

#### Exact Length Bijection & 0-Byte Empty File Rule

Let `L_p` be plaintext byte length and `L_c` be total S3 object byte length (`C = 1_048_576`, `O = 40`, `R = 1_048_616`, `F = 160`):

1. **0-byte empty file (`L_p == 0`):** Encoded as **1 final record** (`chunk_idx = 0`, `is_final = 1`, `24 B nonce + 0 B ct + 16 B tag = 40 B`) followed by the 160-byte EOF footer (`plaintext_sha256 = SHA-256(b"")`). Exact object size: **`L_c = 40 + 160 = 200` B**.
   *(Note: `lifecontext` upload routes currently reject 0-byte attachments with `400 Bad Request` per `crates/lifecontext-files/src/upload.rs:454`; defining the 0-byte wire format keeps `LCB2` total for crypto test vectors and future empty-file support.)*
2. **Non-empty file (`0 < L_p <= 4 PiB - 1 MiB`):**
   - `num_chunks = ((L_p - 1) / C) + 1`, with checked bound `num_chunks <= u32::MAX as u64`.
   - Records `0..num_chunks - 1` have exact plaintext length `C` (record length `R = 1_048_616` B) and `is_final = 0`.
   - Final record `num_chunks - 1` has plaintext length `last_pt_len = L_p - (num_chunks - 1) * C` (`1..=C` B, record length `last_rec_len = last_pt_len + 40`, `41..=R` B) and `is_final = 1`.
   - **No trailing empty record** when `L_p` is an exact non-zero multiple of `C` (e.g., `L_p = 1_048_576` has 1 record of `1_048_616` B with `is_final = 1` + 160 B footer -> `L_c = 1_048_776` B).
   - **Closed-form object size:**
     ```text
     lcb2_ciphertext_len(L_p):
       if L_p == 0 { 200 }
       else {
         num_chunks = ((L_p - 1) / 1_048_576) + 1
         L_p + num_chunks * 40 + 160
       }
     ```
3. **Exact inverse check on read (`(L_c, footer.plaintext_len)`):**
   - Reject immediately if `L_c < 200`, `footer.plaintext_len > (u32::MAX as u64) * C`, or `L_c != lcb2_ciphertext_len(footer.plaintext_len)`.
   - Compute `num_chunks = if L_p == 0 { 1 } else { ((L_p - 1) / C) + 1 }` and `last_rec_len = if L_p == 0 { 40 } else { (L_p - (num_chunks - 1) * C) + 40 }`.

#### Exact O(1) HTTP `Range` Decryption Math, Metadata-Only `HEAD` & Honest Threat Boundary

1. **Metadata-only `HEAD` (zero S3 calls when persisted size exists):**
   - When `vault.files.size_bytes` or `vault.files.external_size_bytes` is non-NULL (all Phase 1+ rows), `HEAD /f/{tok}/raw` and `HEAD /api/content/files/{id}` answer directly from PostgreSQL metadata with **zero S3 calls**, ignoring any incoming `Range` header per RFC 9110 Section 14.2 and returning `200 OK` with `Content-Length: <L_p>` and `Accept-Ranges: bytes`.
   - **Console `HEAD` branch (`crates/lifecontext-console/src/content.rs:2241-2268`):** Currently Console's file route runs `stat` and sniffs leading magic bytes before choosing inline vs attachment disposition; add an explicit `HEAD` branch *before* those blob reads that serves metadata-only `200 OK` with conservative `attachment` disposition (avoiding S3 reads on `HEAD` unless preview classification is persisted in a future migration).
   - Only legacy pre-migration rows where `external_size_bytes IS NULL` fall back to `BlobStore::stat` (fetching the 160-byte EOF footer via suffix range `Range: bytes=-160` or `HeadObject` + footer range).
   - **Ranged `HEAD` bug fix:** Fix `crates/lifecontext-files/src/routes.rs:490` and `509` (where `if is_head { StatusCode::PARTIAL_CONTENT.into_response() }` can return `206` to ranged `HEAD`), and verify Console's `GET` / implicit `HEAD` range route (`crates/lifecontext-console/src/content.rs:2273`, `crates/lifecontext-console/src/routes.rs:172-173`) follows the exact same RFC 9110 Section 14.2 rule.
2. **Trusted footer fetch with ETag binding (on `GET`):**
   - Compute `expected_L_c = lcb2_ciphertext_len(external_size_bytes)` deterministically (or fall back to `Range: bytes=-160` if `external_size_bytes IS NULL`).
   - Issue S3 `GetObject` with `Range: bytes={expected_L_c - 160}-{expected_L_c - 1}`.
   - **Strict S3 response validation:**
     - Expect HTTP `206 Partial Content`, `Content-Length == 160`, exact `160` body bytes, and `Content-Range` total `== expected_L_c`.
     - If S3 returns `416 Range Not Satisfiable` (corrupt/truncated object), map immediately to internal `500` integrity error (never leak a misleading `416` to the HTTP client).
     - If a non-compliant S3 proxy ignores `Range` and returns `200 OK`, abort with a logged protocol error rather than buffering an unbounded multi-GiB body.
     - Capture response `ETag` (`footer_etag`) and verify all EOF footer rules above (`footer.plaintext_len == external_size_bytes`, `hex(footer.plaintext_sha256) == vault.files.checksum`).
3. **Client HTTP `Range` evaluation (`parse_byte_range(&headers, L_p)`):**
   - **`If-Range` handling (RFC 9110 Section 13.1.5):** Because download routes intentionally omit strong `ETag`/`Last-Modified` validators (`Cache-Control: private, no-store`), any incoming `If-Range` header is treated as non-matching and served as a full `200 OK` response.
   - **Empty resource (`L_p == 0`) Range semantics (RFC 9110 Section 14.1.2 & Section 14.2):**
     - Explicit ranges (`bytes=0-0`) or zero-length suffix (`bytes=-0`) on a 0-byte resource are unsatisfiable -> return `416 Range Not Satisfiable` with `Content-Range: bytes */0` and make zero payload S3 requests.
     - A **nonzero suffix range** (e.g., `bytes=-100`) on a 0-byte resource selects the entire empty representation per RFC 9110 Section 14.1.2; under RFC 9110 Section 14.2, the server elects to ignore the range header and return an authenticated empty **`200 OK`** (`Content-Length: 0`) after authenticating record `0` (`is_final = 1`) and `footer.plaintext_sha256 == SHA-256(b"")`! Update `crates/lifecontext-files/src/security.rs:378-380` (`parse_byte_range`) accordingly.
   - **`ParsedRange::Unsatisfiable` (`start >= L_p` or `end < start`, or `bytes=0-0` / `bytes=-0` on `L_p == 0`):** Return `416 Range Not Satisfiable` with `Content-Range: bytes */<L_p>` and make zero payload S3 requests.
   - **`ParsedRange::None` on `L_p == 0`:** Fetch `Range: bytes=0-39` with `If-Match: <footer_etag>`, decrypt/authenticate record `0` (`is_final = 1`), verify `footer.plaintext_sha256 == SHA-256(b"")`, and return `200 OK` with `Content-Length: 0`.
   - **Full-span reads (`ParsedRange::None` on `L_p > 0`, OR any `206` Range whose record span covers ALL records `c_first == 0 && c_last == num_chunks - 1`, such as `bytes=0-` or single-record objects):**
     - **Small objects (`L_p <= upload_cutoff_bytes`, single-trip fast path):** Fetch the entire object (`expected_L_c <= lcb2_ciphertext_len(upload_cutoff_bytes)`) in 1 S3 `GetObject`, authenticate the trailing 160-byte EOF footer + every record + full `plaintext_sha256` against BOTH decrypted `footer.plaintext_sha256` and `vault.files.checksum` in bounded memory **before sending HTTP response headers**!
     - **Large streaming full-span reads (`L_p > upload_cutoff_bytes`):** Stream-hash decrypted plaintext with `Sha256` across records `0..num_chunks - 1`, and **hold back the final plaintext record (`idx == num_chunks - 1`)** until the final record decrypts, the exact upstream ciphertext byte count matches `expected_L_c - 160`, AND the computed `Sha256` matches **BOTH** decrypted `footer.plaintext_sha256` AND `vault.files.checksum`! Only on match release the final record's bytes; on mismatch, log a critical integrity alert and **abort/reset the HTTP stream strictly short of `Content-Length`** so HTTP/1.1 (`Content-Length` framing per RFC 9112 Section 6.3) and HTTP/2 clients reliably detect a truncated/aborted response rather than accepting spliced content. *(Honest limitation: for large streaming responses where earlier records were already flushed, prefix bytes already sent to the client cannot be recalled, though the transfer terminates in an explicit protocol error.)*
   - **Interior `ParsedRange::Satisfiable { start: P_start, end_inclusive: P_end }`:**
     - `c_first    = P_start / C`
     - `c_last     = P_end / C`
     - `skip_first = (P_start % C) as usize`
     - `take_last  = ((P_end % C) + 1) as usize`
     - S3 inclusive ciphertext range:
       - `ct_start = c_first * R`
       - `ct_end   = if c_last == num_chunks - 1 { expected_L_c - F - 1 } else { (c_last + 1) * R - 1 }`
     - Issue a single S3 `GetObject` with `Range: bytes={ct_start}-{ct_end}` AND **`If-Match: <footer_etag>`** (strictly binding the payload read to the exact same object version whose footer was authenticated; if S3 returns `412 Precondition Failed`, abort as integrity error). Validate HTTP `206`, `Content-Range`, `Content-Length == ct_end - ct_start + 1`, and exact streamed byte count.
     - For each `idx` in `c_first..=c_last`:
       - `is_final = u8::from(idx == num_chunks - 1)`
       - `expected_rec_len = if is_final == 1 { last_rec_len } else { R }`
       - Read exact `expected_rec_len` bytes: `nonce = rec[0..24]`, `ct_and_tag = rec[24..expected_rec_len]`.
       - Decrypt with `XChaCha20-Poly1305(stream_key, nonce, record_aad(store_id, gen_id, blob_id, u32::try_from(idx)?, is_final))`.
       - On any AEAD failure or premature EOF, abort the HTTP stream immediately (never yield unauthenticated bytes).
       - If `c_first == 0 && c_last == num_chunks - 1` (full-span `206`), hold back the final record until whole-object `Sha256` matches both `footer.plaintext_sha256` and `vault.files.checksum` as above!
       - Slice plaintext: `lo = if idx == c_first { skip_first } else { 0 }`, `hi = if idx == c_last { take_last } else { pt.len() }`, and yield `&pt[lo..hi]`.

**Honest partial-read vs full-read authentication guarantees (committed-content splicing boundary):**
- **Full-span `GET` (unranged or full-span `206`), small single-shot `GET`, and `lifecontext-mcp verify-blobs`:** Verify EVERY record `0..num_chunks - 1` (including `is_final = 1`), the authenticated 160-byte EOF footer, AND the full-object **`plaintext_sha256`** against both decrypted `footer.plaintext_sha256` and `vault.files.checksum`. Small objects (`L_p <= upload_cutoff_bytes`) verify completely before sending any bytes; large streaming reads hold back the final record and abort strictly short of `Content-Length` on mismatch (detecting malicious-storage retry-splicing, though already-flushed prefix records cannot be recalled).
- **Interior `Range` reads (`c_first > 0` or `c_last < num_chunks - 1`):** Authenticate every requested record's `(store_id, gen_id, blob_id, chunk_idx, is_final)` Poly1305 tag, `footer.plaintext_len`, `footer.plaintext_sha256 == vault.files.checksum`, and `ETag`/`If-Match` object identity before yielding any byte of that record. However, because an interior `Range` read does not download unread chunks outside `c_first..=c_last`, it cannot recompute whole-object `plaintext_sha256`. Consequently, **against a malicious storage provider** that retained a validly-MAC'd record from a superseded Phase 2 retry attempt of Part `N` (where the client retried Part `N` with mutated plaintext), splicing that single interior record into an interior `Range` read is only detected on a full-span `GET` or `verify-blobs`. *(Phase 1 single-shot uploads never re-encrypt mutated input -- retries replay identical buffered ciphertext -- so Phase 1 has zero retry-splicing surface.)*

**Boundary verification table (`C = 1_048_576`, `O = 40`, `R = 1_048_616`, `F = 160`):**

| Case | Plaintext `L_p` | Object `L_c` | Footer Range (`L_c-160..L_c-1`) | Client `Range` | `c_first..=c_last` | S3 Payload `Range` (`ct_start..=ct_end`) | Response |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Single byte | `10_485_760` (10 MiB) | `10_486_320` | `10486160-10486319` | `bytes=0-0` | `0..=0` (`is_final=0`) | `bytes=0-1048615` (`1_048_616 B`) | `206`, `1 B`, `bytes 0-0/10485760` |
| Cross-chunk | `10_485_760` (10 MiB) | `10_486_320` | `10486160-10486319` | `bytes=1048575-1048576` | `0..=1` (`is_final=0,0`) | `bytes=0-2097231` (`2_097_232 B`) | `206`, `2 B`, `bytes 1048575-1048576/10485760` |
| Suffix range | `2_500_000` | `2_500_280` | `2500120-2500279` | `bytes=-100` | `2..=2` (`is_final=1`) | `bytes=2097232-2500119` (`402_888 B`) | `206`, `100 B`, `bytes 2499900-2499999/2500000` |
| Exact 1 MiB | `1_048_576` | `1_048_776` | `1048616-1048775` | *(none)* | `0..=0` (`is_final=1`) | `bytes=0-1048615` (`1_048_616 B`) | `200`, `1_048_576 B` |
| Past EOF | `2_500_000` | `2_500_280` | `2500120-2500279` | `bytes=2500000-2500099` | n/a | *(none)* | `416`, `Content-Range: bytes */2500000` |
| 0-byte explicit | `0` | `200` | `40-199` | `bytes=0-0` or `bytes=-0` | n/a | *(none)* | `416`, `Content-Range: bytes */0` |
| 0-byte suffix | `0` | `200` | `40-199` | `bytes=-100` | `0..=0` (`is_final=1`) | `bytes=0-39` (`40 B` empty rec) | `200`, `Content-Length: 0` (RFC 9110 Section 14.1.2) |
| 0-byte GET | `0` | `200` | `40-199` | *(none)* | `0..=0` (`is_final=1`) | `bytes=0-39` (`40 B` empty rec) | `200`, `Content-Length: 0` |

### 2.4 Deferred Unencrypted Mode (`encryption.mode = "none"`)

In Phase 1 and Phase 2, every `type = "s3"` store operates strictly in `encryption.mode = "encrypted"`. Optional opt-in unencrypted mode (`encryption.mode = "none"`, for trusted private-LAN Garage/MinIO with optional direct presigned transfers) is deferred to Phase 3 (Section 8.3). When introduced, `mode = "none"` will never perform cross-user deduplication, will never allow silent downgrade from encrypted stores, and will explicitly document its unverified-checksum / non-CSP trade-offs.

---

## 3. Database, Named Stores, `vault.files` Integration & Durable Upload Tables

### 3.1 Named Store URI Scheme (`store:<name>/v1/<uuidv7>`), `external_size_bytes` & `vault.active_files`

Phase 1 adds one nullable column to `vault.files` (`external_size_bytes BIGINT`) and updates `vault.active_files` (appending `external_size_bytes` at the end to preserve view column order and `WITH (security_invoker = true)` per `migrations/20261213000001_init.sql:728-735`) so plaintext sizes are persisted for all blob backends with zero S3 calls on `get_item`, Console listing, or `HEAD`, and so `LCB2` readers know the exact trusted `expected_L_c = lcb2_ciphertext_len(external_size_bytes)` before contacting S3.

```sql
-- Phase 1 additive migration: migrations/<ts>_vault_files_external_size.sql
ALTER TABLE vault.files
  ADD COLUMN external_size_bytes BIGINT
    CHECK (external_size_bytes IS NULL OR external_size_bytes >= 0);

CREATE OR REPLACE VIEW vault.active_files
WITH (security_invoker = true) AS
SELECT
  id, item_id, filename, description, mime_type, external_uri,
  (data IS NOT NULL) AS has_data,
  size_bytes, checksum, created_by, created_at,
  external_size_bytes
FROM vault.files
WHERE archived_at IS NULL;
```

- `vault.files.size_bytes` remains `INTEGER GENERATED ALWAYS AS (octet_length(data)) STORED` (`NULL` for external blobs) for backwards compatibility; all Rust metadata structs and queries (`crates/lifecontext-files/src/routes.rs:372,438-456`, `crates/lifecontext-console/src/content.rs:646,1987,2085-2096`, `crates/lifecontext-mcp/src/mcp/tools.rs:86,570,854,2549`) are updated from `Option<i32>` to `Option<i64>` / `u64` using `COALESCE(size_bytes::BIGINT, external_size_bytes)` and falling back to `BlobStore::stat` only for pre-migration rows where `external_size_bytes IS NULL`.
- Multiple stores (`local`, `myb2`, `my_r2`, ...) coexist **permanently** via URI-based read routing, with zero dual-write and no forced migration:

| Storage Backend | `vault.files.data` | `vault.files.external_uri` | `vault.files.external_size_bytes` | `vault.files.checksum` | `FileStorageKind` | Console JSON `external_uri` |
| --- | --- | --- | --- | --- | --- | --- |
| Legacy inline `BYTEA` | Non-NULL (`<= 25 MiB`) | `NULL` | `NULL` (`size_bytes` populated) | Plaintext SHA-256 (trigger) | `Inline` | `None` |
| Local filesystem (default) | `NULL` | `blob:sha256/<64-hex>` | Plaintext `L_p` (`BIGINT`) | Plaintext SHA-256 (`64-hex`) | `Blob` | `None` (hidden) |
| Named S3 store (new) | `NULL` | `store:<name>/v1/<uuidv7>` | Plaintext `L_p` (`BIGINT`) | Plaintext SHA-256 (`64-hex`) | `Blob` | `None` (hidden) |
| External bookmarks (legacy) | `NULL` | `paperless:...` / `immich:...` | `NULL` | Optional | `External` | Exposed as-is |

- **Zero URI scheme collision:** `store:<name>/v1/<uuidv7>` cannot collide with `blob:sha256/<64-hex>`, `paperless:doc/<id>`, `immich:asset/<uuid>`, or `https://...`.
- **SQL wildcard safety:** Store names allow `_` (`^[a-z][a-z0-9_]{0,31}$`, banning `-` to prevent env-var collisions). All SQL queries filtering `vault.files.external_uri` by store prefix MUST use `starts_with(external_uri, 'store:' || $1 || '/v1/')` (or `LIKE ... ESCAPE '\'` with `_` and `%` escaped), **never** raw unescaped `LIKE 'store:<name>/v1/%'` where `_` acts as a SQL wildcard!

### 3.2 `BlobRef`, `StoreRegistry`, `BlobStoreAdmin` & Complete Codebase Integration

Replace raw `sha256_hex: &str` parameters across `lifecontext-core/src/types.rs` with a strongly typed `BlobRef`:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BlobRef {
    /// Legacy/local content-addressed blob: `blob:sha256/<64-lowercase-hex>`
    LocalSha256(Sha256Hex),
    /// Named remote store blob (v1 URI; payload format LCB2): `store:<name>/v1/<uuidv7>`
    StoreV1 {
        store: StoreName,
        blob_id: BlobId,
    },
}
```

- `BlobPutResult` carries `{ blob_ref: BlobRef, sha256_hex: Sha256Hex, size_bytes: u64 }`.
- `BlobStore::open_range` accepts `expected_plaintext_len: Option<u64>` and `expected_sha256: Option<Sha256Hex>` (supplied from `vault.files`) so `S3BlobStore` computes `expected_L_c` deterministically and validates `footer.plaintext_len` and `footer.plaintext_sha256` on every read.
- Separate admin/GC enumeration into a dedicated **paginated** `BlobStoreAdmin` trait (`list_objects_page(prefix, continuation_token) -> Result<ObjectPage>`, `delete_objects_batch(&[String])`) so `gc-blobs` never loads millions of keys into an unbounded `Vec<BlobEntry>`.
- `StoreRegistry` implements `BlobStore`: `put(...)` writes strictly to `stores[default_store]`; `stat` and `open_range` dispatch by `BlobRef` (`LocalSha256` -> single `local` store; `StoreV1` -> `stores[store]`).

**Complete repository integration inventory:**
1. **`crates/lifecontext-core/src/{config,validated,types}.rs`:**
   - `FilesConfig`, `StoreConfig`, `EncryptionConfig`, `GenerationPin`, `RuntimeSecrets`, validated types (`StoreName`, `BlobId`, `StoreId`, `StoreBlobUri`, `S3Bucket`, `S3Prefix`, `S3Region`, `GenerationCommitment`, `AgeRecipient`), `BlobRef`, `BlobStore`, `BlobStoreAdmin`.
   - **Remote-only local dir fix (`crates/lifecontext-core/src/config.rs:1311-1313`):** Skip unconditional `ensure_private_dir(&self.files.blob_dir)` / `sha256/` / `.tmp/` creation when no `type = "local"` store is configured so remote-only S3 deployments start cleanly without requiring a local blob directory!
2. **All 8 production `parse_blob_sha256_uri` call sites across 4 files** switch to `BlobRef::parse_uri(uri)`:
   - `crates/lifecontext-files/src/routes.rs` (1 site: `serve_download_raw` -- add `checksum` to the raw download SQL query at `routes.rs:439`, fix lines `490` & `509` ranged `HEAD` RFC 9110 Section 14.2 compliance, update metadata struct `size_bytes: Option<i64>` at `372,438-456`, and update upload routes at `1493..1667` to handle `BlobPutResult` + `external_size_bytes`)
   - `crates/lifecontext-files/src/gc.rs` (1 site: `run_gc_blobs`, upgraded to `BlobStoreAdmin` paginated listing + `starts_with` store filtering)
   - `crates/lifecontext-mcp/src/mcp/tools.rs` (3 sites: `resolve_file_storage`, `resolve_file_size`, `get_file` `inline_image`; update SQL projections at `tools.rs:835, 2529` and Rust types `Option<i32>` -> `Option<i64>`/`u64` at `86,570,854,2549`)
   - `crates/lifecontext-console/src/content.rs` (3 sites: `classify_file_for_ui` hiding BOTH `blob:sha256/*` and `store:*` from JSON `external_uri`, `get_api_content_file`, `get_api_content_file_text`; update SQL projections including `checksum` + `external_size_bytes` at `content.rs:1967-1968, 2205, 2482` and Rust types `Option<i32>` -> `Option<i64>`/`u64` at `646,1987,2085-2096`; add explicit zero-call `HEAD` branch before `content.rs:2241-2268`; verify `content.rs:2273` ranged GET/implicit-HEAD + preserve `resolve_content_file_mode` / `apply_content_file_headers` at `890-962`)
3. **`crates/lifecontext-console/src/routes.rs`:** Verify implicit `HEAD` range routing (`routes.rs:172-173`) and mount Phase 2 multipart endpoints (note: `console/routes.rs:4239` is a test-only `NoopBlobStore` helper, updated alongside test fixtures).
4. **`crates/lifecontext-sources/src/sync.rs`:** Update the 3 hardcoded `blob:sha256/` URI construction sites (`1644, 3095, 3714`) to `put.blob_ref.to_uri()` AND update the 3 file persistence SQL statements (`4545, 4863, 5931`) to persist `external_size_bytes = put.size_bytes as i64`.
5. **`crates/lifecontext-files/src/{blob_store,security,upload}.rs`:**
   - `blob_store.rs:109`: adapt `LocalFsBlobStore` to `BlobRef` (`BlobRef::LocalSha256`) and `BlobStoreAdmin`.
   - `security.rs:378-380`: align `parse_byte_range` empty-resource nonzero suffix range handling with RFC 9110 Section 14.1.2 / 14.2.
   - `upload.rs` (including line `311`): update `StagedUpload::Blob` to carry `blob_ref: BlobRef`, `sha256_hex: Sha256Hex`, `size_bytes: u64`; replace hardcoded `blob:sha256/{sha256_hex}` at line 311 with `blob_ref.to_uri()`; support optional preallocated `file_id: Option<Uuid>` in `CommitUploadParams` + `pg_advisory_xact_lock` serialization in Phase 2; persist `external_size_bytes` on insert.
6. **`crates/lifecontext-mcp/src/{main,server,doctor}.rs`:**
   - `main.rs` (including `213` and `498`): replace direct `LocalFsBlobStore::open` wiring with eager `StoreRegistry` startup (validating ALL configured generations before serving) + CLI subcommands (`keys`, `verify-blobs`, `recover-blob` in Phase 1; `migrate-blobs`, extended `gc-blobs` in Phase 3).
   - `server.rs`: Readiness `/readyz` checks, request/part timeout tuning for large multipart part transfers, `/u/[REDACTED]/multipart/...` log redaction, and Phase 2 background upload sweeper/reconciler task.
   - `doctor.rs`: Check `[3]` ("Blob stores") validating every configured store and every generation in `store.generations`.
7. **`crates/lifecontext-mcp/tests/e2e_pg18.rs`:** Update existing `parse_blob_sha256_uri` test hooks and add Phase 1-3 S3 / `LCB2` / multipart / R2-invariant integration tests.

### 3.3 Durable Resumable Upload Tables & `mcp.check_file_published` RPC -- Phase 2

Multi-GiB uploads over broadband or cellular connections must survive dropped connections, server restarts, and uncertain S3/PostgreSQL failure windows without losing committed files or creating quadratic WAL churn.

**Zero `.hdr` S3 staging namespace (domain-separated `encrypted_dek` in PG):**
- At `POST .../multipart/init`, the server generates `blob_id` (UUIDv7), preallocates `file_id` (UUIDv7), generates random 32-byte `per_blob_dek` and 24-byte `session_wrap_nonce`, and wraps `per_blob_dek` under `gen_kek` using a **domain-separated session AAD** (exact 58 bytes):
  ```text
  session_dek_aad[0..58] = b"LCB2-UPLOAD-V2" || store_id[16] || gen_id(u32 BE) || blob_id[16] || total_size_bytes(u64 BE)
  ```
  It stores the resulting 72-byte ciphertext `encrypted_dek = session_wrap_nonce[24] || session_wrapped_dek[48]` in `mcp.blob_uploads.encrypted_dek`.
- On every part upload (and on `complete`), the server validates `store_id`, `gen_id`, and `gen_commitment` against `StoreRuntime` and authenticates `encrypted_dek` with `session_dek_aad`. On the **final part (`part_number == total_parts`)**, once `plaintext_sha256` is finalized, the server draws a **fresh 24-byte OS CSPRNG `footer_nonce`** and seals the 160-byte EOF footer encrypting `per_blob_dek[32] || plaintext_sha256[32]` with `AAD = footer[0..52]`.
- Once an upload reaches `published` or `aborted`, `encrypted_dek` is cleared to `NULL`.
- **Honest PostgreSQL WAL/backup note:** Although `encrypted_dek` is cleared on terminal transitions, transient 72-byte `gen_kek`-wrapped DEK ciphertexts may appear in PostgreSQL WAL or mid-upload `pg_dump` snapshots. They contain zero plaintext key material and cannot be unwrapped without `gen_kek` (which is itself protected at rest in S3 by the private PQ `age` identity; note that an attacker who already compromised `gen_kek` alone could unwrap `encrypted_dek`, identical to the exposure of the wrapped DEK in S3's EOF footer).

**Normalized `mcp.blob_upload_parts` & Authoritative `mcp.check_file_published` RPC:**

```sql
-- Phase 2 additive migration: migrations/<ts>_blob_uploads.sql (applied as owner `context`)
CREATE TABLE mcp.blob_uploads (
  id                     UUID PRIMARY KEY DEFAULT uuidv7(),
  -- Preallocated target vault.files.id for idempotent completion reconciliation
  file_id                UUID NOT NULL UNIQUE DEFAULT uuidv7(),
  user_id                UUID NOT NULL REFERENCES context.users(id) ON DELETE RESTRICT,
  -- Audit actor preserved across restarts (e.g., "console-ui", "claude-mcp", "lifecontext-upload")
  actor                  TEXT NOT NULL CHECK (btrim(actor) <> ''),
  item_id                UUID NOT NULL,
  replace_file_id        UUID,
  -- Optional SHA-256 hash of /u/{tok} capability token (NULL for Console session uploads)
  capability_token_hash  BYTEA CHECK (
    capability_token_hash IS NULL OR octet_length(capability_token_hash) = 32
  ),
  -- Pinned store & cryptographic parameters (immutable for session lifetime)
  store_name             TEXT NOT NULL CHECK (store_name ~ '^[a-z][a-z0-9_]{0,31}$'),
  store_id               UUID NOT NULL,
  blob_id                UUID NOT NULL UNIQUE,
  s3_key                 TEXT NOT NULL CHECK (btrim(s3_key) <> ''),
  -- NULL only while status = 'initializing' (before CreateMultipartUpload returns)
  s3_upload_id           TEXT CHECK (s3_upload_id IS NULL OR btrim(s3_upload_id) <> ''),
  -- Captured on CompleteMultipartUpload for reconciliation diagnostics
  s3_etag                TEXT,
  upload_mode            TEXT NOT NULL CHECK (upload_mode IN ('proxied')),
  encryption_mode        TEXT NOT NULL CHECK (encryption_mode IN ('encrypted')),
  format_version         SMALLINT NOT NULL DEFAULT 2 CHECK (format_version = 2),
  chunk_size_bytes       INTEGER NOT NULL DEFAULT 1048576 CHECK (chunk_size_bytes = 1048576),
  -- Structural max 5119 (AWS 5 GiB ceiling); config/runtime enforces tighter provider cap (e.g. 5114 for R2)
  chunks_per_part        INTEGER NOT NULL CHECK (chunks_per_part BETWEEN 5 AND 5119),
  -- BIGINT covers full unsigned u32 generation range 1..=4_294_967_295 without i32 overflow
  gen_id                 BIGINT NOT NULL CHECK (gen_id BETWEEN 1 AND 4294967295),
  gen_commitment         TEXT NOT NULL CHECK (gen_commitment ~ '^[0-9a-f]{64}$'),
  -- Exact 72 B = session_wrap_nonce[24] || session_wrapped_dek[48] under gen_kek with session_dek_aad
  -- Cleared to NULL once status enters terminal state ('published' or 'aborted')
  encrypted_dek          BYTEA,
  filename               TEXT NOT NULL CHECK (btrim(filename) <> ''),
  description            TEXT NOT NULL DEFAULT '',
  declared_mime_type     TEXT,
  resolved_mime_type     TEXT,
  reason                 TEXT NOT NULL DEFAULT '',
  total_size_bytes       BIGINT NOT NULL CHECK (total_size_bytes > 0),
  part_size_bytes        BIGINT NOT NULL CHECK (part_size_bytes >= 5242880),
  total_parts            INTEGER NOT NULL CHECK (total_parts BETWEEN 1 AND 10000),
  -- Sequential progress cursor (next expected 1-based part; equals total_parts + 1 when all uploaded)
  next_part_number       INTEGER NOT NULL DEFAULT 1,
  -- Fenced part lease preventing stale-attempt overwrite races
  in_flight_part         INTEGER CHECK (in_flight_part IS NULL OR in_flight_part BETWEEN 1 AND 10000),
  in_flight_attempt_id   UUID,
  in_flight_lease_epoch  BIGINT NOT NULL DEFAULT 0 CHECK (in_flight_lease_epoch >= 0),
  in_flight_until        TIMESTAMPTZ,
  -- Versioned 106-byte sha2::Sha256 SerializableState checkpoint (u16 BE version=1 || 104B state)
  -- Populated ONLY while 2 <= next_part_number <= total_parts; cleared on final part
  sha256_checkpoint      BYTEA CHECK (
    sha256_checkpoint IS NULL OR octet_length(sha256_checkpoint) = 106
  ),
  -- Finalized 64-char lowercase hex plaintext SHA-256 set unconditionally on part_number == total_parts
  computed_sha256        TEXT CHECK (
    computed_sha256 IS NULL OR computed_sha256 ~ '^[0-9a-f]{64}$'
  ),
  expected_sha256        TEXT CHECK (
    expected_sha256 IS NULL OR expected_sha256 ~ '^[0-9a-f]{64}$'
  ),
  status                 TEXT NOT NULL DEFAULT 'initializing' CHECK (
    status IN (
      'initializing',
      'open',
      'completing',
      'object_committed',
      'published',
      'abort_requested',
      'aborted'
    )
  ),
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at             TIMESTAMPTZ NOT NULL,
  -- Structural math invariants
  CHECK (part_size_bytes = chunks_per_part::BIGINT * chunk_size_bytes::BIGINT),
  CHECK (total_parts = (((total_size_bytes - 1) / part_size_bytes) + 1)::INTEGER),
  CHECK (next_part_number BETWEEN 1 AND total_parts + 1),
  -- Explicit IS NOT NULL checks avoiding SQL 3-valued logic traps
  CHECK (
    (status = 'initializing' AND s3_upload_id IS NULL AND next_part_number = 1)
    OR (status IN ('open', 'completing', 'object_committed', 'published') AND s3_upload_id IS NOT NULL)
    OR (status IN ('abort_requested', 'aborted'))
  ),
  CHECK (
    (status IN ('published', 'aborted') AND encrypted_dek IS NULL)
    OR (status NOT IN ('published', 'aborted') AND encrypted_dek IS NOT NULL AND octet_length(encrypted_dek) = 72)
  ),
  -- Fenced lease invariants: active lease permitted ONLY while status = 'open', bound to next_part_number,
  -- and requiring monotonic in_flight_lease_epoch > 0 while held (epoch is never cleared to NULL;
  -- explicit IS NOT NULL on in_flight_part avoids SQL 3-valued logic UNKNOWN passing CHECK)
  CHECK (
    (in_flight_part IS NULL AND in_flight_attempt_id IS NULL AND in_flight_until IS NULL)
    OR (
      status = 'open'
      AND in_flight_part IS NOT NULL
      AND in_flight_part = next_part_number
      AND in_flight_attempt_id IS NOT NULL
      AND in_flight_until IS NOT NULL
      AND in_flight_lease_epoch > 0
    )
  ),
  -- State-dependent digest & MIME invariants
  CHECK (sha256_checkpoint IS NULL OR computed_sha256 IS NULL),
  CHECK (
    (next_part_number = 1 AND sha256_checkpoint IS NULL AND computed_sha256 IS NULL AND resolved_mime_type IS NULL)
    OR (next_part_number BETWEEN 2 AND total_parts AND sha256_checkpoint IS NOT NULL AND computed_sha256 IS NULL AND resolved_mime_type IS NOT NULL)
    OR (next_part_number = total_parts + 1 AND computed_sha256 IS NOT NULL AND sha256_checkpoint IS NULL AND resolved_mime_type IS NOT NULL)
    OR (status IN ('abort_requested', 'aborted'))
  ),
  CHECK (
    status NOT IN ('completing', 'object_committed', 'published')
    OR (next_part_number = total_parts + 1 AND computed_sha256 IS NOT NULL AND resolved_mime_type IS NOT NULL)
  )
);

CREATE TABLE mcp.blob_upload_parts (
  upload_id         UUID NOT NULL REFERENCES mcp.blob_uploads(id) ON DELETE CASCADE,
  part_number       INTEGER NOT NULL CHECK (part_number BETWEEN 1 AND 10000),
  etag              TEXT NOT NULL CHECK (btrim(etag) <> ''),
  plaintext_bytes   BIGINT NOT NULL CHECK (plaintext_bytes > 0),
  ciphertext_bytes  BIGINT NOT NULL CHECK (ciphertext_bytes > 0),
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (upload_id, part_number)
);

-- Authoritative RLS-independent publication check for reconciliation & sweeper ONLY.
-- Returns strictly BOOLEAN (zero metadata leakage); checks active AND soft-archived rows.
CREATE OR REPLACE FUNCTION mcp.check_file_published(
  p_file_id      UUID,
  p_external_uri TEXT
) RETURNS BOOLEAN
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM vault.files
    WHERE id = p_file_id
      AND external_uri = p_external_uri
  );
$$;

-- Narrowly scoped SECURITY DEFINER gate for with_user_tx() publication ONLY:
-- allows commit_staged_upload (running as lifecontext_user/lifecontext_vault with zero direct
-- mcp.* table grants) to verify under pg_advisory_xact_lock that the caller's upload row is
-- still strictly in status = 'object_committed' before inserting into vault.files.
CREATE OR REPLACE FUNCTION context.assert_upload_publishable(
  p_file_id      UUID,
  p_external_uri TEXT
) RETURNS BOOLEAN
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM mcp.blob_uploads
    WHERE user_id = context.acting_user_id()
      AND file_id = p_file_id
      AND ('store:' || store_name || '/v1/' || blob_id::text) = p_external_uri
      AND status = 'object_committed'
  );
$$;

REVOKE ALL ON TABLE mcp.blob_uploads, mcp.blob_upload_parts FROM PUBLIC;
REVOKE ALL ON FUNCTION mcp.check_file_published(UUID, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION context.assert_upload_publishable(UUID, TEXT) FROM PUBLIC;

-- Partial unique index: prevents duplicate live sessions per /u/{tok} while allowing retry if
-- initializing fails cleanly before open (marking aborted and releasing UploadCap reservation)
CREATE UNIQUE INDEX uq_mcp_blob_uploads_cap_hash
  ON mcp.blob_uploads (capability_token_hash)
  WHERE capability_token_hash IS NOT NULL AND status <> 'aborted';

CREATE INDEX idx_mcp_blob_uploads_user_active
  ON mcp.blob_uploads (user_id, created_at DESC)
  WHERE status IN ('initializing', 'open', 'completing', 'object_committed');

CREATE INDEX idx_mcp_blob_uploads_sweeper
  ON mcp.blob_uploads (status, expires_at, updated_at)
  WHERE status NOT IN ('published', 'aborted');

-- Re-apply static role grants (after updating context.grant_static_roles() in this migration)
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp') THEN
    PERFORM context.grant_static_roles();
  END IF;
END
$$;
```

**Transaction-scoped role/privilege separation & grants (matching RFC 0003 & `crates/lifecontext-core/src/db.rs:203-232`):**
- Update `context.grant_static_roles()` to include:
  - `GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.blob_uploads, mcp.blob_upload_parts TO lifecontext_mcp;`
  - `GRANT EXECUTE ON FUNCTION mcp.check_file_published(UUID, TEXT) TO lifecontext_mcp;`
  - `GRANT EXECUTE ON FUNCTION context.assert_upload_publishable(UUID, TEXT) TO lifecontext_user, lifecontext_vault;`
- `lifecontext_user`, `lifecontext_vault`, and `PUBLIC` still receive **ZERO** direct table grants on `mcp.blob_uploads` / `mcp.blob_upload_parts` and **ZERO** grant on `mcp.check_file_published` (`context.assert_upload_publishable` exposes strictly a single boolean scoped to `context.acting_user_id()`).
- **Exact role/privilege boundary (`db.rs:217-232`):** Both `DbPools::main_pool()` (`lifecontext_mcp` role, for `mcp.*`) and `DbPools::with_user_tx()` (`SET LOCAL ROLE lifecontext_user` / `lifecontext_vault` + RLS, for `context.*` and `vault.files`) run on **`self.main`** (`with_file_user_tx()` at `db.rs:225-232` is the separate pool reserved for legacy `BYTEA` reads/writes). Because `with_user_tx()` switches to a least-privilege RLS role without direct `mcp.*` table access, session-state transitions (`lifecontext_mcp`) and file publication (`with_user_tx`) execute in separate transactions; the durable state machine, shared `pg_advisory_xact_lock`, `mcp.check_file_published`, and `context.assert_upload_publishable` below reconcile both orderings authoritatively.

---

## 4. Resumable Multi-GiB Upload Protocol (Phase 2)

### 4.1 R2-Compliant Framing, Fenced Leases & Durable Completion State Machine

#### Equal-Size Non-Final S3 Parts & Provider-Aware Ceilings (100% Cloudflare R2 Compliant)

S3 multipart upload imposes two universal limits: every non-final part must be `>= 5 MiB` (`5_242_880 B`), and an upload may have at most **`10_000` parts**. **Cloudflare R2** additionally requires every non-final part (`Part 1 .. M-1`) to have the **exact same byte length** (`10048 InvalidPart` otherwise) and caps each S3 part at `5 GiB - 5 MiB` (`5_363_466_240 B`, vs AWS S3's `5 GiB = 5_368_709_120 B`).

Because `LCB2` places its 160-byte authenticated footer at **EOF** (the end of final Part `M`) rather than at byte 0 of Part 1, every non-final part carries an exact integer **`K`** encrypted records (`R = 1_048_616 B` each):

```text
K_provider_max        = floor((provider_max_part_bytes - 160) / 1_048_616)
                        // 5119 for AWS S3/B2/MinIO (5 GiB); 5114 for Cloudflare R2 (5 GiB - 5 MiB)
expected_chunks       = ceil_div(total_size_bytes, 1_048_576)
min_k_for_10k         = ceil_div(expected_chunks, 10_000)
K                     = max(configured_chunks_per_part, min_k_for_10k)
part_size_bytes       = K * 1_048_576                              // plaintext bytes per non-final part
M = total_parts       = ceil_div(total_size_bytes, part_size_bytes) // M >= 1
final_plaintext_bytes = total_size_bytes - (M - 1) * part_size_bytes
final_chunks          = ceil_div(final_plaintext_bytes, 1_048_576)  // 1 <= final_chunks <= K
```

- Default `configured_chunks_per_part = 16` (`K >= 5` enforced so `5 * 1_048_616 = 5_243_080 B >= 5 MiB`). At `K = 16`, uploads up to `10_000 * 16 MiB = 156.25 GiB` use 16 MiB parts.
- **Explicit plaintext vs ciphertext proxied part ceilings & object cap:**
  - `POST .../multipart/init` MUST validate `total_size_bytes <= files.max_blob_bytes`, `K <= max_proxied_chunks_per_part`, `K <= K_provider_max`, AND `lcb2_ciphertext_len(total_size_bytes) <= provider_max_object_bytes` (e.g., Cloudflare R2's documented `5 TiB - 5 GiB = 5_492_189_429_760 B`; configurable per store), rejecting excess sizes with `413 Payload Too Large`.
  - `max_proxied_chunks_per_part` (default `64`, validated `<= K_provider_max`):
    - **Plaintext HTTP body cap from client:** `max_proxied_plaintext_part_bytes = max_proxied_chunks_per_part * 1_048_576` (default **`67_108_864 B` = 64 MiB**; Axum route uses `DefaultBodyLimit::max(max_proxied_plaintext_part_bytes + 64 KiB)`).
    - **Outbound S3 ciphertext part cap:** `max_proxied_ciphertext_part_bytes = max_proxied_chunks_per_part * 1_048_616 + 160` (at `K = 64`: **`67_111_584 B`** = ~64.002 MiB, safely under Cloudflare's 100 MiB cap -> supports up to **`10_000 * 64 MiB = 625 GiB`**!).

At default `K = 16` (`part_size_bytes = 16_777_216` B = 16 MiB):

| Part Number `n` | Plaintext Bytes | `LCB2` Records Covered | `is_final` Bit | EOF Footer Included? | S3 Ciphertext Part Bytes | R2 / S3 Compliance |
| --- | --- | --- | --- | --- | --- | --- |
| `n = 1` (`M > 1`, non-final) | `16_777_216` | `0..=15` (16 full recs) | All `0` | No | **`16_777_856 B`** (`16 * 1_048_616`) | Exact match with `n >= 2` |
| `n = 2 .. M-1` (non-final) | `16_777_216` | `(n-1)*16 ..= n*16 - 1` | All `0` | No | **`16_777_856 B`** (`16 * 1_048_616`) | **100% identical across all non-final parts!** |
| `n = M` (`M >= 1`, final) | `final_plaintext_bytes` (`1..=16_777_216`) | `(M-1)*16 ..= last_chunk` | `1` on `last_chunk` | **Yes (+160 B)** | `final_plaintext_bytes + final_chunks * 40 + 160` | Includes single-part MPU (`M = 1`, e.g., exact 16 MiB -> `16_778_016 B`); any final size `>= 201 B` for `>= 1 B` allowed |
| Single-shot (`<= upload_cutoff`) | `1..=upload_cutoff` | `0..=last_chunk` | `1` on `last_chunk` | **Yes (+160 B)** | `pt + chunks * 40 + 160` | Single `PutObject` (no multipart) |

- **Zero cross-part byte carry:** Every non-final S3 part is exact `K * R` bytes, and the final part carries `final_chunks` records plus the 160-byte EOF footer -- no `LCB2` record ever straddles an S3 part boundary.
- **Zero S3 CORS required:** Clients communicate exclusively with `lifecontext-mcp`.

#### Durable Upload State Machine & Authoritative Reconciliation (RLS-Safe)

```mermaid
stateDiagram-v2
    [*] --> initializing : INSERT mcp.blob_uploads (file_id, encrypted_dek)
    initializing --> open : CreateMultipartUpload OK -> save s3_upload_id
    initializing --> aborted : CreateMultipartUpload failed / init timeout
    open --> completing : POST /complete (all parts, no active lease, checksum match)
    open --> abort_requested : DELETE /upload, fenced 415/422 error, or expired
    completing --> object_committed : CompleteMultipartUpload OK (or authenticated EOF footer match)
    completing --> abort_requested : Definite S3 InvalidPart / 4xx failure
    object_committed --> published : vault.files row committed (or mcp.check_file_published == true) -> clear encrypted_dek
    object_committed --> abort_requested : Definite business rejection AND check_file_published == false
    abort_requested --> aborted : AbortMultipartUpload / DeleteObject (ONLY if check_file_published == false) -> clear encrypted_dek
    published --> [*]
    aborted --> [*]
```

**Authoritative 3-way publication reconciliation & advisory-lock serialization (solving RLS, MVCC & sweeper-first races):**
Querying `vault.files` via `with_user_tx()` CANNOT prove global absence because RLS hides rows when a user's access is revoked or account is disabled (`migrations/20261214000003_sql_users_and_admin.sql:2506-2514`, `db.rs:1347-1386`). Furthermore, both orderings of a concurrent publisher and sweeper must be mutually exclusive:
- **Shared upload-scoped transaction lock:** BOTH `commit_staged_upload` (when `file_id` is supplied for a multipart upload, inside `with_user_tx()`) AND every sweeper/reconciliation transition (on `main_pool()`) acquire the identical transaction-scoped advisory lock:
  ```sql
  SELECT pg_advisory_xact_lock(
    hashtextextended('lifecontext:blob_upload:' || $file_id::text, 0)
  );
  ```
- **Publisher-first AND Sweeper-first mutual exclusion:**
  - **Sweeper / destructive reconciliation (`main_pool()`):** Inside a PostgreSQL transaction, acquires `pg_advisory_xact_lock`, re-reads `mcp.blob_uploads` status + calls `mcp.check_file_published(file_id, external_uri)`, and **durably commits `status = 'abort_requested'` under the lock BEFORE issuing destructive S3 `DeleteObject`** (preserving `status = 'abort_requested'` across any uncertain deletion outcome!). Because `abort_requested` is committed before the advisory lock releases, no later publisher can observe `object_committed`!
  - **Publisher (`commit_staged_upload` inside `with_user_tx()`):** Acquires the exact same `pg_advisory_xact_lock`, immediately calls **`context.assert_upload_publishable(file_id, external_uri)`** (narrow `SECURITY DEFINER` RPC returning `TRUE` iff `mcp.blob_uploads` still matches `user_id = context.acting_user_id()`, `file_id`, `external_uri`, AND `status = 'object_committed'`), and **aborts/rolls back publication (`409 UPLOAD_ABORTED`) if it returns `false`**. If `true`, it executes the `vault.files` `INSERT` while still holding the advisory lock through `COMMIT`!
  - Result: If the publisher enters first, the sweeper blocks until `vault.files` commits and then sees `mcp.check_file_published == true` (`-> published`, object preserved). If the sweeper enters first and commits `abort_requested`, the publisher blocks until `abort_requested` commits and then sees `context.assert_upload_publishable == false` (rolls back `INSERT`, so `DeleteObject` never deletes a published file!).
- **Strict 3-way reconciliation outcomes (under the lock):**
  1. **Confirmed published (`true`):** Transition `object_committed -> published` and clear `encrypted_dek = NULL`. Never delete the S3 object.
  2. **Confirmed globally absent (`false`):** Only when a definite business rejection occurred (or an expired `object_committed` session is being swept) is it safe to durably commit `object_committed -> abort_requested` under the lock, and ONLY AFTER that commit issue `DeleteObject` (still verifying `mcp.check_file_published == false` before deletion and preserving `abort_requested` if deletion or verification fails).
  3. **Unknown (DB error / timeout):** **NEVER delete the S3 object!** Preserve `status = 'object_committed'` (or `abort_requested`) so a subsequent retry or sweeper pass reconciles cleanly.

**State transition & concurrency rules:**
1. **`initializing -> open`:** Insert `mcp.blob_uploads` (with preallocated `file_id`, `blob_id`, `encrypted_dek`, and pinned store/gen params) on `main_pool()` BEFORE calling S3 `CreateMultipartUpload`. Once S3 returns `s3_upload_id`, update `s3_upload_id` and transition `status = 'open'`. If `CreateMultipartUpload` fails, mark `aborted` (`encrypted_dek = NULL`) and release the in-memory `UploadCap` reservation so `/u/{tok}` can retry `init`.
2. **Concurrent `POST .../complete` & `DELETE .../{upload_id}`:** Both acquire `FOR UPDATE` on `mcp.blob_uploads`. Whenever leaving `status = 'open'`, clear ONLY the 3 nullable lease columns (`in_flight_part = NULL, in_flight_attempt_id = NULL, in_flight_until = NULL`) while **preserving `in_flight_lease_epoch` (`NOT NULL` monotonic)**:
   - `POST .../complete` on `open`: requires `in_flight_part IS NULL` (else `409 PART_IN_FLIGHT`) and `next_part_number = total_parts + 1` (else `400 INCOMPLETE_UPLOAD`). Verifies `store_id`/`gen_id`/`gen_commitment` against `StoreRuntime`; when `expected_sha256 IS NOT NULL`, verifies `computed_sha256 == expected_sha256` (on mismatch: transition `open -> abort_requested`, clear nullable lease tuple, return `422 CHECKSUM_MISMATCH`), then transitions `open -> completing`.
   - `POST .../complete` on `completing`: returns `409 COMPLETION_IN_PROGRESS` (unless stale `updated_at < now() - interval '15 minutes'`, where reconciliation runs).
   - `POST .../complete` on `object_committed`: acquires advisory lock + calls `mcp.check_file_published(file_id, uri)`: if `true` -> transition `published`, clear `encrypted_dek`, return `201` with committed `UploadedFileResult`; if `false` -> run `commit_staged_upload` (acquiring the advisory lock inside `with_user_tx`) with `id = file_id`.
   - `POST .../complete` on `published`: idempotently returns `200 OK` -- for **Web Console** sessions across the full 7-day terminal retention window, and for **`/u/{tok}` capability links** strictly while `expires_at > now()` (matching 24h capability expiry; returning `410 Gone`/`404` after `expires_at` so capability validity is never extended to 7 days!).
   - `DELETE .../{upload_id}`: transitions `initializing | open -> abort_requested` (clearing the 3 nullable lease columns so any concurrent part attempt fails its fenced commit!), returns `409 COMPLETION_IN_PROGRESS` on `completing`, returns `409 ALREADY_COMMITTED` on `object_committed` / `published`, and returns `204 No Content` idempotently on `abort_requested` / `aborted`.
3. **`completing -> object_committed`:** Calls S3 `CompleteMultipartUpload` with `PartNumber`-sorted `(PartNumber, ETag)` from `mcp.blob_upload_parts`. On transient S3 error / `503` / timeout, **preserve `status = 'completing'`** and return `503` (never collapse uncertain completion into `abort_requested`). On confirmed S3 `NoSuchUpload`, do **NOT** trust `HeadObject` `Content-Length` alone -- fetch the 160-byte EOF footer (`Range: bytes={expected_L_c - 160}-{expected_L_c - 1}`) and authenticate `store_id`, `gen_id`, `blob_id`, `plaintext_len == total_size_bytes`, AND decrypted `hex(plaintext_sha256) == computed_sha256`:
   - Authenticated full match -> advance to `object_committed`.
   - Confirmed `404 NoSuchKey` (neither multipart upload nor object exists) -> transition `abort_requested`.
   - Authenticated footer mismatch (corrupt/unexpected metadata) -> quarantine (log critical integrity alert, leave S3 object intact for forensic inspection, mark `aborted` without deleting object).
   - Transient S3 timeout / `5xx` during footer check -> preserve `completing` for retry!
4. **Complete hourly sweeper / reconciler state matrix:**
   - `initializing` (`updated_at < now() - 15m`): no `s3_upload_id` stored -> mark `aborted`, clear `encrypted_dek = NULL` (any unpersisted remote S3 multipart upload is expired by the 2-day prefix-scoped S3 `AbortIncompleteMultipartUpload` lifecycle rule).
   - `open` (`expires_at < now()`): conditionally transition `open -> abort_requested` (clearing the 3 nullable lease columns while preserving `in_flight_lease_epoch`; skips rows concurrently moved to `completing`).
   - `completing` (`updated_at < now() - 15m`): run the exact Step 3 reconciliation above (**preserve `completing`** on transient S3 errors; advance to `object_committed` on authenticated 160 B footer match; `abort_requested` only on confirmed `NoSuchUpload` + `NoSuchKey`; quarantine on authenticated footer mismatch).
   - `object_committed` (both active stalled > 15m AND expired): in a `main_pool()` transaction, acquire `pg_advisory_xact_lock` on `file_id`, re-read status, and call `mcp.check_file_published(file_id, uri)`:
     - `true` -> commit `published`, clear `encrypted_dek = NULL`.
     - `false` AND `expires_at < now()` -> **durably commit `status = 'abort_requested'`** under the lock first (fencing out any subsequent publisher via `context.assert_upload_publishable == false`), and only after commit proceed to `abort_requested` S3 deletion.
     - `false` AND `expires_at >= now()` -> leave `object_committed` so client retry of `POST .../complete` can finish within session TTL.
     - DB error -> leave `object_committed` (preserve object).
   - `abort_requested`: call `AbortMultipartUpload` (if `s3_upload_id IS NOT NULL`, tolerating `NoSuchUpload`); if the object may have been assembled (`s3_etag IS NOT NULL` or transitioned from `object_committed`/`completing`), confirm `status = 'abort_requested'` is already durably committed and verify `mcp.check_file_published == false` under `pg_advisory_xact_lock`, then issue `DeleteObject`. **If either `check_file_published` OR `DeleteObject` fails transiently, preserve `status = 'abort_requested'` for the next sweeper pass** (never mark `aborted` while an unreferenced object deletion failed!). Only after cleanup succeeds transition `abort_requested -> aborted` and clear `encrypted_dek = NULL`.
   - Terminal pruning: delete `published` and `aborted` rows older than **7 days** (Web Console `POST .../complete` idempotency window = 7 days; `/u/{tok}` capability links remain bounded by `expires_at`, 24h).

#### Exact HTTP Endpoints (Console & Restart-Resumable `/u/{tok}` Capability Links)

Two surfaces expose the identical resumable multipart protocol:

1. **Web Console API** (authenticated via `require_web_session_middleware` + same-origin CSRF check, mounted under `/api/content/items/{id}` in `crates/lifecontext-console/src/routes.rs`):
   - `POST   /api/content/items/{id}/files/multipart/init`
   - `PUT    /api/content/items/{id}/files/multipart/{upload_id}/parts/{part_number}`
   - `GET    /api/content/items/{id}/files/multipart/{upload_id}/status`
   - `POST   /api/content/items/{id}/files/multipart/{upload_id}/complete`
   - `DELETE /api/content/items/{id}/files/multipart/{upload_id}`
2. **Capability Upload Links** (authenticated via `/u/{tok}` capability minted by MCP `create_upload_link`; log-redacted in `crates/lifecontext-mcp/src/server.rs` as `/u/[REDACTED]/multipart/...`):
   - `POST   /u/{tok}/multipart/init`
   - `PUT    /u/{tok}/multipart/{upload_id}/parts/{part_number}`
   - `GET    /u/{tok}/multipart/{upload_id}/status`
   - `POST   /u/{tok}/multipart/{upload_id}/complete`
   - `DELETE /u/{tok}/multipart/{upload_id}`
   - **CSRF rules:** Browser requests satisfy `verify_same_origin`; programmatic CLI clients without an `Origin` header are permitted (matching `PUT /u/{tok}/raw`); any foreign `Origin` is rejected with `403`.
   - **Atomic `UploadCap` reservation, lifetime transition & live authorization:**
     - `UploadCap` TTL (`upload_ttl_secs = 600`, 10 minutes) governs how long the client has to **initiate** an upload.
     - On `POST /u/{tok}/multipart/init`, the server atomically reserves the in-memory `UploadCap` via `try_begin_upload(tok)`, binds `item_id`, `replace_file_id`, `user_id`, and `actor` strictly from `cap`, and inserts `mcp.blob_uploads` (`status = 'initializing'`, `capability_token_hash = sha256(tok)`). The partial `UNIQUE` index `uq_mcp_blob_uploads_cap_hash` (`WHERE capability_token_hash IS NOT NULL AND status <> 'aborted'`) enforces at-most-one live session per token at the DB layer. If `CreateMultipartUpload` succeeds -> `status = 'open'` and `UploadCap` is marked `Consumed`. If `init` fails before `open` -> row transitions to `aborted` and the in-memory `UploadCap` reservation is released so the caller can retry `init`.
     - The resulting durable session lives up to `multipart_session_ttl_secs` (default 24h) across restarts. Every subsequent `/u/{tok}/multipart/{upload_id}/*` request verifies `sha256(tok)` against `capability_token_hash` in constant time (`subtle::ConstantTimeEq`), checks `expires_at > now()`, AND executes a live authorization check inside `with_user_tx` (`context.users.enabled = TRUE`, `my_item_access(item_id) >= 2`, item active, `vault` schema `USAGE`). Disabling a user or revoking item write access immediately revokes all in-flight multipart uploads.

#### Fenced Part Leases (`attempt_id` + `lease_epoch`) & Streaming Execution

**`PUT .../{upload_id}/parts/{part_number}`** (`DefaultBodyLimit::max(max_proxied_plaintext_part_bytes + 64 KiB)`, `Content-Type: application/octet-stream`):

1. **Step 1 -- Bounds check, live authz & fenced lease claim (BEFORE reading the request body):**
   - Run live authorization inside `with_user_tx(ReadOnly)` (`context.users.enabled = TRUE`, item active & writable).
   - Fast-path in-process per-`upload_id` `try_lock` (returns `409 PART_IN_FLIGHT` immediately on same-process concurrent retries).
   - Acquire a brief PostgreSQL `FOR UPDATE` transaction on `mcp.blob_uploads` (`main_pool()`):
     - Verify `status = 'open'`, `expires_at > now()`, `user_id = $caller_user_id`.
     - **Bounds check:** If `part_number < 1 || part_number > total_parts`, return `400 INVALID_PART_NUMBER`.
     - If `part_number < next_part_number`: return `409 Conflict` with `{ "code": "PART_ALREADY_UPLOADED", "next_part_number": <current> }`.
     - If `part_number > next_part_number`: return `409 Conflict` (`OUT_OF_ORDER_PART`).
     - If `in_flight_part IS NOT NULL AND in_flight_until > now()`: return `409 Conflict` (`PART_IN_FLIGHT`).
     - **Lease claim / expired-lease supersession (covers process crash recovery):** If `in_flight_part IS NULL` OR `in_flight_until <= now()`, generate fresh `attempt_id = Uuid::now_v7()`, increment `in_flight_lease_epoch = in_flight_lease_epoch + 1`, set `in_flight_part = part_number`, `in_flight_attempt_id = attempt_id`, `in_flight_until = now() + interval '5 minutes'`, `updated_at = now()`, and **commit** (releasing the DB lock before any S3 I/O).
   - Validate `upload.store_id`, `upload.gen_id`, and `upload.gen_commitment` against live `StoreRuntime` (rejecting revoked generations with `409 GENERATION_REVOKED`).
2. **Step 2 -- Exact byte-length validation & Part 1 MIME sniffing:**
   - Expected plaintext length: `part_size_bytes` for `part_number < total_parts`; `final_plaintext_bytes` for `part_number == total_parts`. Reject mismatching bodies with `400 Bad Request`.
   - On `part_number == 1`: inspect the first `>= 12` bytes before encrypting chunk 0: run `resolve_upload_mime(declared_mime_type, &head, false)` and `enforce_mime_extension(&filename, &resolved_mime)`. When `files.multipart_strict_mime_allowlist = true`, reject non-allowlisted types with `415 Unsupported Media Type` using a **fenced** transition (`WHERE id = $1 AND status = 'open' AND in_flight_attempt_id = $attempt_id AND in_flight_lease_epoch = $lease_epoch SET status = 'abort_requested', in_flight_part = NULL, in_flight_attempt_id = NULL, in_flight_until = NULL`).
3. **Step 3 -- O(1) RAM streaming encrypt + S3 `UploadPart` + SHA-256 checkpoint:**
   - Unwrap `per_blob_dek` from `upload.encrypted_dek` using `gen_kek` and `session_dek_aad`, deriving `stream_key = HKDF-SHA256(per_blob_dek, salt=blob_id, info="lifecontext-lcb2-stream-v1")`.
   - Restore `sha2::Sha256` from `sha256_checkpoint` (or initialize fresh on Part 1).
   - Stream incoming plaintext in fixed `1 MiB` chunks: update `Sha256`, encrypt each chunk with a **fresh 24-byte OS CSPRNG `record_nonce`** and 45-byte `record_aad`, and stream straight into S3 `UploadPart` with exact precomputed ciphertext `Content-Length` (`K * 1_048_616` for non-final parts; `final_plaintext_bytes + final_chunks * 40 + 160` for final part).
   - On `part_number == total_parts`: after encrypting and emitting the final record (`is_final = 1`), finalize `Sha256` into `plaintext_sha256: [u8; 32]` (`computed_sha256`), seal the **160-byte EOF footer** (`footer[0..52]` AAD, fresh 24-byte `footer_nonce`, `wrapped_dek_and_hash[80]` encrypting `per_blob_dek || plaintext_sha256`, `b"2BCL"`), and emit those final 160 bytes at the tail of the outbound `UploadPart` stream!
   - **Honest retry & memory budget:** Peak RAM per active part upload is `~2-3 MiB` (zero local disk spool), globally bounded by `max_concurrent_transfers` (default `4`). Because the inbound HTTP stream is consumed once, the server does **not** buffer 16-64 MiB parts in RAM to auto-retry partially transmitted S3 `UploadPart` bodies; on transient S3 `503`/`429`/network failure, the server issues a fenced lease release and returns `503 Service Unavailable` (`Retry-After`) so the client retries Part `n`.
   - On `part_number < total_parts`: serialize `sha2::Sha256` into the 106-byte versioned `sha256_checkpoint`.
   - On `part_number == total_parts`: store `computed_sha256` and clear `sha256_checkpoint = NULL`.
4. **Step 4 -- Fenced atomic progress commit (strict lease expiry + supersession) & stale-write protection:**
   - In a brief `main_pool()` transaction:
     - `UPDATE mcp.blob_uploads SET next_part_number = $part + 1, resolved_mime_type = ..., filename = ..., sha256_checkpoint = ..., computed_sha256 = ..., in_flight_part = NULL, in_flight_attempt_id = NULL, in_flight_until = NULL, updated_at = now() WHERE id = $1 AND status = 'open' AND next_part_number = $part AND in_flight_part = $part AND in_flight_attempt_id = $attempt_id AND in_flight_lease_epoch = $lease_epoch AND in_flight_until > now() RETURNING id`.
     - **Strict expiry enforcement:** Requiring `AND in_flight_until > now()` ensures that an expired attempt is ALWAYS rejected on commit (whether or not a second attempt has superseded it yet), returning `409 LEASE_EXPIRED` without touching `mcp.blob_upload_parts`.
     - Otherwise `INSERT INTO mcp.blob_upload_parts (upload_id, part_number, etag, plaintext_bytes, ciphertext_bytes) VALUES (...)` and commit.
   - **External stale S3 write handling:** Against an honest S3 provider, if a slow stale attempt overwrites the S3 part slot after the winning attempt commits its `ETag` to `mcp.blob_upload_parts`, S3 rejects `CompleteMultipartUpload` with `InvalidPart` (ETag mismatch); the server transitions `completing -> abort_requested` and returns `409 UPLOAD_CONFLICT`. Against a malicious S3 provider attempting to splice records across retries, full `GET` and `verify-blobs` detect any mismatch via the authenticated `footer.plaintext_sha256` (Section 2.3).
   - On any Step 2/3 error, issue a fenced lease release `WHERE id = $1 AND in_flight_attempt_id = $attempt_id AND in_flight_lease_epoch = $lease_epoch` (never clearing a superseding attempt's lease).

#### Sequential SHA-256 via Standard `sha2::Sha256::SerializableState` (No Hand-Rolled Padding)

- Use **`sha2::Sha256`'s standard `digest::common::hazmat::SerializableState`** (exact **104 bytes**, including the internal partial-block buffer; avoids `Sha256VarCore`'s 40-byte little-endian + block-count trap and eliminates custom SHA-256 padding).
- Wrap it in a versioned 106-byte binary checkpoint stored in `mcp.blob_uploads.sha256_checkpoint`:
  `[checkpoint_version: u16 BE = 1] || [sha256_serialized_state: 104 bytes]`
- On load, verify `len == 106` and `checkpoint_version == 1` before calling `Sha256::deserialize(...)`; bump `checkpoint_version` if a future crate upgrade changes the layout.
- On `part_number == total_parts`, finalize unconditionally into `computed_sha256` and clear `sha256_checkpoint = NULL`.

### 4.2 Compatibility with Existing Single-Shot Endpoints & `upload_cutoff` (Phase 1)

Existing single-shot upload paths (`POST /u/{tok}`, `PUT /u/{tok}/raw`, Console single-shot upload, MCP `upload_file`, IMAP/Paperless sync) work transparently whenever `default_store` is an S3 store:

- **Small uploads (plaintext `L_p <= upload_cutoff_bytes`, default `8 MiB`, configurable up to `16 MiB`):** `S3BlobStore::put` hashes and encrypts `LCB2` records + 160-byte EOF footer into a bounded in-memory buffer (`<= lcb2_ciphertext_len(upload_cutoff_bytes)`) and issues a **single S3 `PutObject`** (1 Class A op). On transient S3 `503`/`429`, retries replay the **exact same buffered ciphertext** (never re-encrypting mutated input). Total buffered RAM is bounded by `lcb2_ciphertext_len(upload_cutoff_bytes) * max_concurrent_transfers`.
- **Larger unknown-length single-shot streaming uploads (plaintext `> upload_cutoff_bytes` up to `max_bytes`):** Because `BlobStore::put` receives an unknown-length stream bounded only by `max_bytes` (`files.max_blob_bytes`), `S3BlobStore::put` computes `K = max(configured_chunks_per_part, ceil_div(ceil_div(max_bytes, C), 10_000))`, rejecting with `413` if `K > K_provider_max` or `lcb2_ciphertext_len(max_bytes) > provider_max_object_bytes` (for `max_bytes <= 156.25 GiB`, `K = 16`, producing equal-size `16_777_856 B` non-final parts).
  - **Unknown-length final-part `Content-Length` buffering:** Because S3 `UploadPart` requires a known `Content-Length` before transmitting the part body (and an unknown-length stream only discovers EOF while reading the final part), `S3BlobStore::put` buffers at most one part (`<= K * R + 160` bytes, e.g., `~16 MiB` at default `K = 16`, bounded globally by `max_concurrent_transfers`) before issuing each `UploadPart` so non-final parts stream exact `K * R` bytes and the final part seals `is_final = 1` + finalized 160-byte EOF footer with exact `Content-Length`! (By contrast, Phase 2 resumable multipart knows exact `total_size_bytes` upfront and streams directly in `~2-3 MiB` RAM per transfer.)
  - On stream error or cancellation, it calls explicit async `abort_multipart_upload().await` on every `Err` path, backed by a best-effort `tokio::spawn` abort task on drop and the 2-day prefix-scoped S3 lifecycle rule.
- **`GET /u/{tok}` mobile upload page (Phase 2):** Progressively enhanced so nonce-CSP JS uses `/u/{tok}/multipart/*` for large uploads while falling back cleanly to HTML `POST /u/{tok}` if JS is disabled.

---

## 5. Downloads, Caching & Security Headers

### 5.1 Proxied `Range` Streaming & Security Header Preservation

All encrypted S3 downloads stream through the existing routes:
- `GET` / `HEAD /f/{tok}/raw` (`crates/lifecontext-files/src/routes.rs`) -- calls `apply_file_download_headers` (`routes.rs:658`), enforcing `X-Content-Type-Options: nosniff`, `Cache-Control: private, no-store`, `Pragma: no-cache`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, 6-type inline allowlist (`application/pdf`, `image/jpeg`, `image/png`, `image/gif`, `image/webp`, `image/heic`) with locked-down `CSP`, forced `attachment` + sandbox `CSP` for all other types, and sanitized ASCII `filename="..."` + **RFC 8187** `filename*=UTF-8''...`.
- `GET` / `HEAD /api/content/files/{id}` (`crates/lifecontext-console/src/content.rs`) -- preserves Console's stricter **`resolve_content_file_mode` + `apply_content_file_headers`** (`content.rs:890-962`), which sniffs leading magic bytes when `inline` preview is requested and fails closed to `attachment` + `application/octet-stream` on any MIME/magic mismatch!
- `GET /api/content/files/{id}/text` (bounded text preview via `open_range(&blob_ref, 0, Some(max_preview_bytes - 1), external_size_bytes, checksum)`)
- MCP `get_file(inline_image: true)` (reads small `<= 1.5 MiB` safe raster image via `open_range`)
- **RFC 9110 Section 14.2 `HEAD` compliance:** Both `HEAD /f/{tok}/raw` (`routes.rs:490, 509`) and Console's implicit `HEAD /api/content/files/{id}` (`content.rs:2273`, `routes.rs:172-173`) ignore `Range` headers and return `200 OK` with full `Content-Length: <L_p>` and `Accept-Ranges: bytes`.

### 5.2 Zero-Call Metadata, Small-Object Fast Path & Deferred DEK LRU Cache

- **Zero S3 calls on listings & `HEAD` (Phase 1):** Because `vault.files.external_size_bytes` (exposed on `vault.active_files`) stores plaintext `L_p` in PostgreSQL, `get_item`, Console item views, `HEAD /f/{tok}/raw`, and the explicit `HEAD` branch in `GET/HEAD /api/content/files/{id}` (before `content.rs:2241-2268` magic sniffing, returning conservative `attachment` disposition) resolve exact file sizes with **zero S3 round-trips**.
- **Single-trip small-object full `GET`:** For full-span `GET` requests on small attachments (plaintext `L_p <= upload_cutoff_bytes`, default `8 MiB`, matching the single-shot upload cutoff), `S3BlobStore` issues a single unranged `GetObject`, authenticates the trailing 160-byte EOF footer + all records + full `plaintext_sha256` in bounded memory (`<= lcb2_ciphertext_len(upload_cutoff_bytes)`) **before sending response headers**, and returns the plaintext in **1 S3 call**.
- **Ranged/large reads:** Issue `GetObject Range: bytes={expected_L_c - 160}-{expected_L_c - 1}` (capturing `footer_etag`), authenticate the 160-byte EOF footer, then stream `Range: bytes={ct_start}-{ct_end}` with `If-Match: <footer_etag>` in O(1) RAM.
- **DEK LRU cache deferred to Phase 3:** Not shipped in Phase 1-2. If real-world video/PDF scrubbing telemetry later justifies caching unwrapped `stream_key`s in Phase 3, any cache entry MUST be keyed by `(runtime_epoch, store_id, blob_id, footer_etag)`, recheck `StoreRuntime.gen_keks.contains_key(&gen_id)` on every hit, wrap secrets in `ZeroizeOnDrop`, and clear automatically on reload.

---

## 6. S3 Client Strategy, Configuration & Validated Types

### 6.1 S3 Client Selection, Crate Additions & Provider Qualification

Rather than committing upfront to a hand-rolled SigV4 implementation, Phase 1 begins with a short engineering spike evaluating two standard pure-Rust paths before locking the transport layer:

1. **Primary candidate -- `aws-sigv4` + `aws-credential-types` over workspace `reqwest 0.13` (`rustls-no-provider` + `ring`, `http2`, adding the `stream` feature to `Cargo.toml:43`) + `quick-xml` + `md-5`:**
   - Reuses audited AWS SigV4 signing (including `x-amz-security-token` session tokens, RFC 3986 encoding, and `UNSIGNED-PAYLOAD`) while giving `lifecontext-files` exact control over `If-Match` / `If-None-Match` conditional headers, verbatim opaque `ETag` handling, exact `PartNumber`/`ETag` multipart assembly, and HTTP `200 OK` XML `<Error>` detection -- without pulling in `aws-sdk-s3`.
2. **Secondary candidate -- `object_store` (e.g., `0.14.x`, verify MSRV 1.95 compatibility with workspace toolchain):**
   - Prototype in Phase 1 to verify whether its S3 backend exposes: (a) strict `PutObject` `If-Match` / `If-None-Match` CAS on `keys/gen-<N>.age`, (b) `GetObject` with `If-Match: <footer_etag>` and exact `Range` + `ETag` return, (c) explicit resumable multipart `CreateMultipartUpload` / `UploadPart` / `CompleteMultipartUpload` / `AbortMultipartUpload` with persisted `(s3_upload_id, part_number, etag)` across server restarts, and (d) Cloudflare R2 / Backblaze B2 / Garage quirks.
   - If `object_store` lacks persisted cross-restart multipart control or `If-Match` read/write primitives, adopt **`aws-sigv4` + `reqwest 0.13`** (Option 1).

**Dependency transparency:**
- Phase 1 adds direct workspace dependencies: `age = "0.13"`, `chacha20poly1305 = { version = "0.11", features = ["zeroize"] }`, `hkdf = "0.13"`, `hmac = "0.13"` (already present transitively in `Cargo.lock`), `quick-xml`, `md-5`, and `aws-sigv4` (or `object_store`), plus enabling `reqwest`'s `stream` feature in `Cargo.toml:43`.
- Adding `age = "0.13"` introduces ~47 crates into `Cargo.lock` (`ml-kem`, `x-wing`, `hpke`, `sha3`, `bech32`, `scrypt`, `i18n-embed`, `fluent*`, etc.) with zero version conflicts against existing workspace pins. `lifecontext` workspace crates remain `#![forbid(unsafe_code)]`.

**Complete S3 API surface (10 operations):**

| # | S3 Operation | HTTP Method & Path | Used By |
| --- | --- | --- | --- |
| 1 | `PutObject` | `PUT /<key>` | Single-shot uploads (`<= upload_cutoff`), `keys/gen-<N>.age` (`If-None-Match: *` / `If-Match: "<etag>"`) |
| 2 | `GetObject` | `GET /<key>` (`Range` & `If-Match` optional) | EOF footer fetch (`bytes={L_c-160}-{L_c-1}`), `Range` record streaming (`If-Match: <etag>`), `keys/gen-<N>.age` |
| 3 | `HeadObject` | `HEAD /<key>` | Legacy pre-migration `stat()`, offline `recover-blob`, `doctor` |
| 4 | `DeleteObject` | `DELETE /<key>` | Cleanup of unreferenced aborted objects (strictly after `check_file_published == false`), Playbook B key removal |
| 5 | `CreateMultipartUpload` | `POST /<key>?uploads` | Resumable multipart `init` & streaming `put()` above `upload_cutoff` |
| 6 | `UploadPart` | `PUT /<key>?partNumber=N&uploadId=ID` | Resumable multipart `parts/{n}` & streaming `put()` |
| 7 | `CompleteMultipartUpload` | `POST /<key>?uploadId=ID` | Multipart `complete` (`quick-xml::Writer`, sorted `PartNumber`, checks HTTP `200` for `<Error>`) |
| 8 | `AbortMultipartUpload` | `DELETE /<key>?uploadId=ID` | Multipart `abort`, error cleanup, expired-session sweeper (tolerates `NoSuchUpload`) |
| 9 | `ListObjectsV2` | `GET /?list-type=2&prefix=...` | Paginated `BlobStoreAdmin` (`gc-blobs`, `keys` listing, `doctor`; loops strictly while `IsTruncated == true`) |
| 10 | `DeleteObjects` | `POST /?delete` | `gc-blobs` batched orphan cleanup (`<= 1000` keys/batch, `Content-MD5`, inspects `<DeleteResult><Error>`) |

**Mandatory S3 operational, safety & qualification rules:**
1. **Strict conditional CAS by default with automatic `501` fallback & Provider Qualification:**
   - `keys init` and `keys rotate-gen --init-only` try `If-None-Match: *` first, and `keys rewrap` tries `If-Match: "<etag>"` first. On providers that support conditional `PutObject` (AWS S3, Cloudflare R2, MinIO, Garage), conflicts fail closed with `412 Precondition Failed` and `s3-qualify` verifies that conditional headers are genuinely enforced (never silently ignored). On versioned providers that explicitly return `501 NotImplemented` for conditional `PutObject` (notably Backblaze B2, which supports `GetObject` `Range` + `If-Match` and bucket versioning), `keys` commands automatically warn and fall back to fail-closed `HeadObject` existence/ETag pre-checks with zero extra configuration, while `s3-qualify` reports `"conditional_put": false` and still verifies `GetObject` `Range` + `If-Match`, `HeadObject`, equal-size multipart uploads, `ListObjectsV2`, and `DeleteObjects`.
   - **Provider Qualification Suite (`lifecontext s3-qualify`):** Before enabling any S3 store in production, run `s3-qualify` against the live bucket to prove conditional write enforcement (or explicit `501` fallback), `GetObject` `Range` + `If-Match` enforcement (`206`/`412`/`416`), equal-size multipart completion, pagination, and `DeleteObjects`.
2. **Opaque ETag handling & safe XML serialization:** Treat S3 `ETag` values as opaque strings (do NOT restrict ETags to a hex-only regex). Reject ASCII control characters, normalize outer quotes consistently, and serialize ALL XML bodies (`CompleteMultipartUpload`, `DeleteObjects`) strictly via `quick_xml::Writer`.
3. **HTTP `200 OK` `<Error>` detection:** Always parse `CompleteMultipartUpload` response bodies for top-level `<Error>` elements even on HTTP `200 OK`.
4. **Retries, session tokens & `Content-MD5`:**
   - Support optional `LIFECONTEXT_STORE_<UPPER_NAME>_SESSION_TOKEN(_FILE)` (`x-amz-security-token`) for STS/OIDC temporary credentials.
   - Retry idempotent/buffered requests (`GetObject`, `HeadObject`, `ListObjectsV2`, buffered `PutObject <= upload_cutoff`, `DeleteObjects`) on `503 SlowDown` / `429` / `500` / `502` / `504` with decorrelated exponential backoff + jitter (respecting `Retry-After`, max 4 attempts). Do NOT attempt to replay already-consumed streaming `UploadPart` bodies inside the server.
   - Send `Content-MD5` (base64 MD5 of `quick-xml::Writer` XML body) on `DeleteObjects` and inspect `<DeleteResult><Error>` partial failures.
   - Disable `Expect: 100-continue` on `reqwest` PUTs; default `path_style = true`; enforce `https://` unless `allow_insecure_http = true` (private LAN/loopback only); optional `sse = "none" | "aes256"` (default `"none"`).

### 6.2 Configuration Schema (`mcp.toml`), Bootstrap Mode & Validation Rules

All TOML structs use `#[serde(deny_unknown_fields)]` matching `crates/lifecontext-core/src/config.rs`. Secrets are NEVER permitted in TOML.

**100% backwards-compatible default:** An existing `mcp.toml` with only `[files] blob_dir = "/var/lib/lifecontext/blobs"` (and no `[files.stores.*]`) implicitly registers `[files.stores.local]` (`type = "local"`) and sets `default_store = "local"`. If `[files.stores]` is configured with ONLY `type = "s3"` stores (remote-only deployment), startup skips local `blob_dir` creation (`config.rs:1311-1313`).

**Bootstrap mode for `lifecontext-mcp keys --store <name> init`:**
Because `keys init` creates `store_id`, `gen-1.age`, and the initial commitment, `keys --store <name> init` loads config in **bootstrap mode**, requiring only `[files.stores.<name>]` S3 connection settings, S3 credentials, `encryption.mode = "encrypted"`, `recipient_policy = "pq-required"`, and `recipients` (permitting `store_id`, `active_gen`, `min_next_gen`, and `generations` to be omitted before init; `If-None-Match: *` prevents overwriting an existing `gen-1.age`). `lifecontext-mcp serve` and `doctor` always run in strict full-validation mode where all four fields are mandatory!

```toml
[files]
# Target store for all NEW uploads (defaults to "local" when omitted)
default_store = "myb2"
inline_threshold_bytes = 0
# Multi-GiB cap (e.g., 5 GiB; existing default 95 MiB preserved when omitted)
max_blob_bytes = 5368709120
max_direct_upload_bytes = 1048576
download_ttl_secs = 900
upload_ttl_secs = 600
max_inline_image_bytes = 1572864
max_concurrent_transfers = 4
allow_inline_images = true
max_capabilities = 500
# S3 single-shot & Phase 2 multipart defaults
upload_cutoff_bytes = 8388608              # <= 8 MiB uses buffered single PutObject (retryable, 1 Class A op)
multipart_chunks_per_part = 16             # K = 16 fixed 1 MiB records (16 MiB pt -> 16_777_856 B ct/part)
max_proxied_chunks_per_part = 64           # Ceiling K = 64 (64 MiB pt; Cloudflare 100 MiB safe -> up to 625 GiB)
multipart_session_ttl_secs = 86400         # 24 hours
max_open_uploads_per_user = 8
multipart_strict_mime_allowlist = false    # true restricts /u/{tok} multipart to 6-type allowlist

# Permanent coexistence: existing blob:sha256/* files keep reading from "local" with zero migration
[files.stores.local]
type = "local"
blob_dir = "/var/lib/lifecontext/blobs"

# Primary encrypted S3 store (Backblaze B2 / Cloudflare R2 / AWS S3 / Garage / MinIO)
[files.stores.myb2]
type = "s3"
endpoint = "https://s3.us-west-004.backblazeb2.com"
region = "us-west-004"                     # "auto" (R2), "us-east-1" (AWS/MinIO), "garage", etc.
bucket = "lifecontext-blobs"
prefix = "prod"                            # optional key prefix (normalized: no leading/trailing '/')
path_style = true                          # true for R2/B2/Garage/MinIO; false for AWS virtual-host
allow_insecure_http = false                # true ONLY for private LAN/loopback http:// MinIO/Garage
provider_max_part_bytes = 5363466240       # default R2-safe 5 GiB - 5 MiB (K_provider_max = 5114; AWS 5 GiB -> 5119)
provider_max_object_bytes = 5492189429760  # default R2-safe 5 TiB - 5 GiB object ciphertext ceiling (configurable per provider)
sse = "none"                               # "none" (default) or "aes256" (AWS/B2 compliance opt-in)
request_timeout_secs = 120
connect_timeout_secs = 10

[files.stores.myb2.encryption]
mode = "encrypted"
# Immutable UUIDv7 minted once by `lifecontext-mcp keys --store myb2 init`
store_id = "01950a1b-0000-7000-8000-000000000001"
# Hybrid PQ required by default; mixing classical and PQ recipients is forbidden
recipient_policy = "pq-required"
# Pinned active write generation (MUST be listed in `generations`)
active_gen = 1
# Durable monotonic lower bound for next allocated generation (strictly > max id in generations)
min_next_gen = 2
# Explicit allowlist of accepted generations with trusted SHA-256 KEK commitments
generations = [
  { id = 1, commitment = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" },
]
# Public hybrid PQ age recipients (age1pq1..., ML-KEM-768+X25519; 1..=16 entries; NEVER mix with age1...)
recipients = [
  "age1pq1<server-hybrid-pq-public-key>",
  "age1pq1<offline-recovery-hybrid-pq-public-key>",
]

# Optional second remote store (store names use lowercase [a-z0-9_], no hyphens)
[files.stores.my_r2]
type = "s3"
endpoint = "https://<account-id>.r2.cloudflarestorage.com"
region = "auto"
bucket = "lifecontext-archive"
prefix = "vault"
path_style = true

[files.stores.my_r2.encryption]
mode = "encrypted"
store_id = "01950a1b-0000-7000-8000-000000000002"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [
  { id = 1, commitment = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210" },
]
recipients = [
  "age1pq1<server-hybrid-pq-public-key>",
  "age1pq1<offline-recovery-hybrid-pq-public-key>",
]
```

**Per-store runtime secrets (consistent env var naming; `_FILE` > inline; per-store > shared):**

Because `StoreName` permits only `^[a-z][a-z0-9_]{0,31}$` (hyphens banned), `<UPPER_NAME>` is a strictly injective uppercase mapping (e.g., `myb2` -> `MYB2`, `my_r2` -> `MY_R2`).

| Secret | Per-Store Env / `*_FILE` (Overrides Shared; `*_FILE` > Inline) | Shared / Single-Store Fallback (`*_FILE` > Inline) | Unix Mode |
| --- | --- | --- | --- |
| S3 Access Key ID | `LIFECONTEXT_STORE_<UPPER_NAME>_ACCESS_KEY_ID_FILE` / `..._ACCESS_KEY_ID` | `LIFECONTEXT_S3_ACCESS_KEY_ID_FILE` / `..._ACCESS_KEY_ID` *(ONLY when 1 S3 store configured)* | `mode & 0o077 == 0` |
| S3 Secret Access Key | `LIFECONTEXT_STORE_<UPPER_NAME>_SECRET_ACCESS_KEY_FILE` / `..._SECRET_ACCESS_KEY` | `LIFECONTEXT_S3_SECRET_ACCESS_KEY_FILE` / `..._SECRET_ACCESS_KEY` *(ONLY when 1 S3 store configured)* | `mode & 0o077 == 0` |
| S3 Session Token *(optional)* | `LIFECONTEXT_STORE_<UPPER_NAME>_SESSION_TOKEN_FILE` / `..._SESSION_TOKEN` | `LIFECONTEXT_S3_SESSION_TOKEN_FILE` / `..._SESSION_TOKEN` *(ONLY when 1 S3 store configured)* | `mode & 0o077 == 0` |
| `age` Private Identities | `LIFECONTEXT_STORE_<UPPER_NAME>_IDENTITIES_FILE` / `..._IDENTITIES` | `LIFECONTEXT_BLOBS_IDENTITIES_FILE` / `..._IDENTITIES` *(used when per-store var unset)* | `mode & 0o077 == 0` |

**Namespace canonicalization, overlap rejection & store rename/repoint rules:**
- **Endpoint canonicalization:** Lowercase scheme and host, strip default port (`:443` for `https`, `:80` for `http`), strip trailing `/`.
- **Prefix normalization & overlap check:** Trim whitespace and strip leading/trailing `/`; reject `..`, standalone `.` (or `.` as any path segment), `//`, `\`, control chars, and query/fragment chars; enforce full object key UTF-8 length `<= 1024` bytes (R2/AWS S3 limit; with `S3Prefix <= 256` bytes, `<prefix>/blobs/hh/jj/<36-char-uuid>` is `<= 305` bytes). Two S3 stores sharing `(canonical_endpoint, bucket)` overlap and fail startup if: (a) either prefix is empty `""`, (b) their prefixes are equal, or (c) one prefix is a **path-segment ancestor** of the other (`b.starts_with(format!("{a}/")) || a.starts_with(format!("{b}/"))`; note `prod` and `prod2` do NOT falsely collide while `prod` and `prod/v2` DO collide).
- **Store rename / repoint rules:** `StoreName` is embedded in `vault.files.external_uri` (`store:<name>/v1/<uuidv7>`) and MUST NOT be renamed once live rows reference it (use `migrate-blobs` to move to a new store name). Repointing an existing store's `(endpoint, bucket, prefix)` is valid ONLY when switching to a verified mirror/copy containing the exact same `store_id`, `keys/`, and `blobs/`.

All secret fields in `RuntimeSecrets` use `secrecy::SecretString` and print `[REDACTED]` in `Debug`. Strict startup validation fails closed if:
- `default_store` does not exist in `files.stores`, or `default_store` has `recipient_policy = "legacy-read-only"`.
- More than one store has `type = "local"`.
- Any two S3 stores have overlapping physical namespaces or duplicate `store_id`s.
- Any S3 store is missing credentials, or any encrypted S3 store is missing `store_id`, `active_gen`, `min_next_gen`, non-empty `generations`, `recipients`, or owner-only private identities.
- `active_gen` is not in `generations`, `generations` has duplicate `id`s, or `min_next_gen <= max(id in generations)`.
- `recipients` mixes classical (`age1...`) and PQ (`age1pq1...`) recipients, or contains a classical recipient when `recipient_policy = "pq-required"`.
- `multipart_chunks_per_part < 5`, `> max_proxied_chunks_per_part`, or `max_proxied_chunks_per_part > K_provider_max`, or `lcb2_ciphertext_len(max_blob_bytes) > provider_max_object_bytes`.
- Any generation in `generations` fails S3 fetch, `age` decryption, metadata validation, or SHA-256 KEK commitment verification.

### 6.3 Validated Types (`nutype` + `thiserror` in `crates/lifecontext-core/src/validated.rs`)

| Type | Inner | Sanitization & Validation Rules | Error Enum (`thiserror::Error`) |
| --- | --- | --- | --- |
| `StoreName` | `String` (`nutype`) | Trimmed lowercase; `1..=32` chars; `^[a-z][a-z0-9_]{0,31}$` (no `-`); rejects reserved `"sha256"` / `"inline"` | `StoreNameError { Empty, TooLong, InvalidStart, InvalidCharacters, Reserved }` |
| `BlobId` | `Uuid` | Non-nil UUID, `Version::SortRand` (RFC 9562 v7), `Variant::RFC4122`; canonical lowercase hyphenated display | `BlobIdError { Empty, InvalidUuid, NilUuid, NotUuidV7 }` |
| `StoreId` | `Uuid` | Non-nil RFC 9562 UUIDv7 uniquely identifying an encrypted store's cryptographic domain | `StoreIdError { Empty, InvalidUuid, NilUuid, NotUuidV7 }` |
| `StoreBlobUri` | `(StoreName, BlobId)` | Exact format `"store:<store_name>/v1/<uuidv7>"` (rejects uppercase, traversal, extra slashes, non-v7 UUID) | `StoreBlobUriError { InvalidPrefix, InvalidStoreName(StoreNameError), InvalidBlobId(BlobIdError) }` |
| `S3Bucket` | `String` (`nutype`) | Trimmed; `3..=63` chars; `^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`; rejects `..`, IPv4 literal, control chars | `S3BucketError { Empty, InvalidLength, InvalidCharacters, DisallowedPattern }` |
| `S3Prefix` | `String` (`nutype`) | Trimmed + strip leading/trailing `/`; `0..=256` UTF-8 bytes; rejects `..`, `.` segments, `//`, `\`, control chars, query/fragment chars | `S3PrefixError { TooLong, InvalidCharacters, PathTraversal }` |
| `S3Region` | `String` (`nutype`) | Trimmed lowercase; `1..=64` chars; `^[a-z0-9][a-z0-9-]*$` | `S3RegionError { Empty, TooLong, InvalidCharacters }` |
| `GenerationCommitment` | `String` (`nutype`) | Exact 64 lowercase hex characters (`SHA-256` commitment digest) | `GenerationCommitmentError { InvalidLength, InvalidHex }` |
| `AgeRecipient` | `String` (`nutype`) | Trimmed; parsed via concrete `age::pq::Recipient` (`age1pq1...`; or `age::x25519::Recipient` only under `legacy-read-only`); rejects `AGE-SECRET-KEY-...` so private keys can NEVER be pasted into TOML | `AgeRecipientError { Empty, SecretKeyInConfig, ClassicalDisallowed, InvalidRecipient }` |

---

## 7. Operations: Key Lifecycle Playbooks, Migration, GC, Backups & `doctor`

### 7.1 CLI Subcommands (`lifecontext-mcp`)

| Command | Phase | DB Role Required | Summary |
| --- | --- | --- | --- |
| `lifecontext-mcp keys --store <name> init` | **Phase 1** | None (S3 + bootstrap config) | Runs in bootstrap mode: mints immutable `store_id` and 32-byte CSPRNG Generation 1 KEK, encrypts to all hybrid PQ `recipients` (`age 0.13`), uploads `<prefix>/keys/gen-1.age` with **`If-None-Match: *`**, and prints the TOML snippet (`store_id`, `active_gen = 1`, `min_next_gen = 2`, `generations = [{ id = 1, commitment = "..." }]`). Refuses overwrite if `gen-1.age` exists. |
| `lifecontext-mcp keys --store <name> rewrap [--gen <N> \| --all] [--identity <path>]` | **Phase 1** | None (S3 + identity) | Fetches each configured `keys/gen-<N>.age` + `ETag`, decrypts KEK, verifies against pinned `commitment`, re-encrypts to updated `recipients`, and replaces via `PutObject` with **`If-Match: "<etag>"` CAS** (fail-closed; zero non-atomic fallback; zero blob bytes touched). `--identity` overrides env identities. |
| `lifecontext-mcp verify-blobs [--store <name> \| --all-stores] [--sample <N> \| --all] [--headers-only] [--forbid-gen <X>]` | **Phase 1** | `context` owner | Verifies object existence, `LCB2` 160-byte EOF footer decryption, `store_id`/`blob_id`/`external_size_bytes`/`plaintext_sha256` match, allowlist compliance (and optional `--forbid-gen X` check), plus (without `--headers-only`) full record decryption & streaming SHA-256 verification against both `footer.plaintext_sha256` and `vault.files.checksum`. |
| `lifecontext-mcp recover-blob --identity <file> --gen-file <gen-N.age> --store-id <uuid> --blob-id <uuid> --input <blob> --output <out>` | **Phase 1** | **None (offline)** | Standalone disaster recovery decryptor (also supports `--store <name> --blob-id <uuid>` to stream directly from S3). Verifies EOF footer, every record, and full `plaintext_sha256` with zero PostgreSQL dependency. |
| `lifecontext-mcp keys --store <name> rotate-gen --init-only` | **Phase 3** | None (S3 + config) | Lists `<prefix>/keys/gen-*.age` and computes `next_id = max(config.min_next_gen, max_s3_gen + 1)` with checked `u32` addition (failing cleanly on `u32::MAX` exhaustion; never reusing a retired `gen_id`), mints a fresh 32-byte CSPRNG KEK at `<prefix>/keys/gen-<next_id>.age` (`If-None-Match: *`) encrypted strictly to configured PQ `recipients`, and prints `{ id = <next_id>, commitment = "<64-hex>" }` + updated `min_next_gen = <next_id + 1>`. |
| `lifecontext-mcp keys --store <name> rotate-gen --from <X> --to <Y> [--concurrency 4]` | **Phase 3** | `context` owner | Crash-resumable leak-response re-encryption: scans ALL `vault.files` rows (active + soft-archived) in `<name>`, reads each 160 B EOF footer to find `gen_id == X`, re-encrypts with fresh `per_blob_dek` + fresh `blob_id` under `gen Y`, and updates `vault.files.external_uri` per row (`lifecontext.reason = 'keys-rotate-gen'`). |
| `lifecontext-mcp migrate-blobs --from <storeA> --to <storeB> [--dry-run] [--concurrency 4] [--verify]` | **Phase 3** | `context` owner | Strictly optional batch copier (`local -> myb2`, `my_r2 -> myb2`, `myb2 -> local`); preflight duplicate check against source AND existing destination rows for `--to local`, fresh `blob_id` + `per_blob_dek` per row for S3 destinations (Section 7.3). |
| `lifecontext-mcp gc-blobs [--store <name> \| --all-stores]` | **Phase 3** | `context` owner | Paginated offline orphan collector via `BlobStoreAdmin` (Section 7.4). |

### 7.2 Three Key Lifecycle Playbooks (Explicit Controlled-Restart Steps)

**Important distinction between `rewrap` and PQ/leak migration:**
- **`rewrap`** re-encrypts the *same* `gen_kek` to a new set of public recipients. It is for routine server hardware replacement or adding/removing a recovery key when no compromise or HNDL capture occurred.
- **`rewrap` is NOT a PQ migration for an already-exposed classical key:** If a classical `gen-1.age` was previously stored on untrusted S3 and could have been harvested by a future quantum adversary, rewrapping `gen-1.age` to PQ keeps the same `gen_kek`. True migration off a classical generation requires minting a fresh PQ generation (`rotate-gen --init-only`) and re-encrypting existing blobs (`rotate-gen --from 1 --to 2`).

#### Playbook A: Routine Server or Recovery Key Rotation (Zero Blob Bytes Touched)

Used for periodic key hygiene, server replacement, or updating a break-glass recovery recipient (no compromise suspected):

1. Generate the new hybrid PQ server keypair (`age-keygen -pq` from Go `age >= 1.3`, or `rage-keygen --pq` from `rage >= 0.13`) and temporarily include **BOTH** the old and new private identities in the owner-only identity file (`0600` or `0400`).
2. **Controlled restart #1:** Restart `lifecontext-mcp serve` so the running process loads the updated identity file cleanly (Phase 1-2 use controlled restarts, not `SIGHUP`).
3. Update `[files.stores.<name>.encryption].recipients` in `mcp.toml` to replace the retired PQ public key with the new PQ public key (pinned `generations` commitments stay unchanged because `gen_kek` does not change).
4. Re-wrap **every** configured generation with real S3 `If-Match` CAS:
   ```bash
   lifecontext-mcp keys --store myb2 rewrap --all
   ```
   For each generation in `store.generations`, `rewrap` fetches `keys/gen-<N>.age` + `ETag`, decrypts and verifies `gen_kek` against its pinned `commitment`, re-encrypts to the updated `recipients`, and writes back with **`If-Match: "<etag>"`** (fail-closed; single ~1.7-3.7 KiB S3 `PutObject` per generation; zero blob bytes touched).
5. Remove the retired private identity from the identity file, then run **`lifecontext-mcp doctor`** to verify that **EVERY** generation in `store.generations` decrypts cleanly using ONLY the final identity set and matches its pinned commitment.
6. **Controlled restart #2:** Restart `lifecontext-mcp serve` so startup eagerly validates all generations under the final keyring.

#### Playbook B: Confirmed Key Leak (Distinguishing Single-KEK vs Server Identity Compromise)

> **Honest cryptographic scope:** If an adversary already exfiltrated BOTH S3 ciphertext objects AND the compromised private identity (or `gen_kek`), no post-hoc rotation can un-decrypt copies already in the attacker's possession. This playbook immediately protects all future writes, evicts all compromised generations from active and soft-archived blobs AND in-flight uploads without bricking unrelated healthy generations, prevents retired `gen_id` reuse, and purges leaked key/ciphertext history where supported.

**First, classify the blast radius (`AFFECTED_STORES` and `AFFECTED_GENS`):**
- **Case 1 -- Single Generation KEK leaked (private server `age` identity NOT compromised):**
  - `AFFECTED_GENS = { X }` on the affected store only. Unrelated healthy generations in `store.generations` are untouched.
  - **Preserve the healthy server identity:** Because the server's private `age` identity was NOT compromised, **keep it loaded** (do NOT remove it without first running Playbook A `rewrap --all` across all unaffected healthy generations, or eager startup validation will fail on unaffected historical generations!).
- **Case 2 -- Server recipient-identity (`AGE-SECRET-KEY-PQ-1...`) compromised:**
  - The leaked identity can decrypt **every** generation across **every configured store** that used it (including any store relying on the shared `LIFECONTEXT_BLOBS_IDENTITIES_FILE` fallback as well as historical envelopes!).
  - Enumerate **ALL** affected stores AND **ALL** generations in each store's `generations` allowlist whose `keys/gen-<N>.age` was encrypted to the compromised identity (`AFFECTED_GENS = { X_1, X_2, ... }`), and execute Steps 1-7 across every affected store before removing the compromised identity.

**Procedure (strictly ordered dual retirement barrier):**
1. **Prepare clean recipients (Case 2 only; skip identity swap in Case 1 unless also rotating via Playbook A):**
   - In Case 2: generate a fresh hybrid PQ server keypair (`age-keygen -pq` / `rage-keygen --pq`), add the new private identity **alongside** the compromised identity in the identity file (`0600`) so the server and `rotate-gen` can still decrypt `AFFECTED_GENS` during migration, and replace the compromised public key in `[files.stores.<name>.encryption].recipients` across ALL affected stores.
2. **Mint fresh generation `Y` (`rotate-gen --init-only`):**
   - Run `lifecontext-mcp keys --store myb2 rotate-gen --init-only` (computes `Y = max(min_next_gen, max_s3_gen + 1)` via checked `u32` math, uploads `keys/gen-<Y>.age` with `If-None-Match: *` encrypted strictly to clean PQ recipients).
   - Add `{ id = Y, commitment = "<64-hex>" }` to `store.generations` (keeping `AFFECTED_GENS` AND all unrelated healthy generations for now!), set `active_gen = Y`, and bump `min_next_gen = Y + 1` (checked `u32`).
3. **Barrier Step 1 -- Fence new writes & resumptions under `AFFECTED_GENS` (Controlled restart #1):**
   - Run `lifecontext-mcp doctor`, then restart `lifecontext-mcp serve`. All new uploads immediately pin to `active_gen = Y`. Mark `AFFECTED_GENS` as read-only (no new `mcp.blob_uploads` sessions may initialize or resume under `AFFECTED_GENS`).
4. **Barrier Step 2 -- Drain / abort ALL non-terminal `mcp.blob_uploads` scoped by `(store_id, gen_id)`:**
   - Before scanning or finalizing `vault.files`, query and drain/abort EVERY non-terminal row in `mcp.blob_uploads` matching `store_id = $store_id AND gen_id = ANY($affected_gens) AND status NOT IN ('published', 'aborted')` (reconciling any `object_committed` rows via `mcp.check_file_published` first!). Confirm zero non-terminal sessions remain pinned to `(store_id, X)` so no in-flight upload can publish into `vault.files` after Step 5 begins!
5. **Barrier Step 3 -- Crash-resumable re-encryption + exhaustive `vault.files` scan:**
   - For each `X` in `AFFECTED_GENS`, run as DB owner `context`:
     ```bash
     lifecontext-mcp keys --store myb2 rotate-gen --from <X> --to <Y> --concurrency 4
     ```
   - Queries ALL `vault.files` rows (**both active AND soft-archived**) matching `starts_with(external_uri, 'store:myb2/v1/')`, checks each blob's 160-byte EOF footer (`gen_id == X`), re-encrypts with a **fresh `per_blob_dek` and fresh `blob_id` (UUIDv7)** under `gen Y`, verifies plaintext SHA-256 against `vault.files.checksum`, and atomically updates `vault.files.external_uri` (`lifecontext.reason = 'keys-rotate-gen'`).
   - Repeat if interrupted, then run an exhaustive verification pass confirming **zero** `vault.files` rows remain on any `X` in `AFFECTED_GENS`:
     ```bash
     lifecontext-mcp verify-blobs --store myb2 --headers-only --forbid-gen <X>
     ```
   - Re-verify zero non-terminal `mcp.blob_uploads` rows exist for `(store_id, X)`.
6. **Barrier Step 4 -- Revoke ONLY `AFFECTED_GENS` & Controlled restart #2:**
   - Only after BOTH barriers (Step 4 + Step 5) pass with zero remaining rows: remove ONLY the entries for `AFFECTED_GENS` from `store.generations` in `mcp.toml` (leaving unrelated healthy generations intact and keeping `min_next_gen = Y + 1` so retired IDs can never be reallocated!).
   - In **Case 2** (after completing Steps 1-5 across ALL stores that used the compromised identity): remove the compromised private identity from the identity file (`0600`). In **Case 1**: keep the healthy server identity loaded!
   - Run `lifecontext-mcp doctor` to confirm every remaining generation in `store.generations` decrypts cleanly and matches its commitment, then restart `lifecontext-mcp serve`.
7. **Delete leaked keys & superseded blobs (provider-aware versioning cleanup):**
   - Delete `<prefix>/keys/gen-<X>.age` for each `X` in `AFFECTED_GENS` and run `lifecontext-mcp gc-blobs --store myb2` (after 24h grace period, or `--grace-hours 0` once uploads are quiesced) to delete superseded `gen X` blob objects.
   - **Provider versioning note:** On versioned S3 buckets (**AWS S3, Backblaze B2, MinIO**), `DeleteObject` only inserts a Delete Marker -- the operator MUST explicitly list and permanently delete all noncurrent `VersionId`s and delete markers for `<prefix>/keys/gen-<X>.age` and superseded blobs in BOTH the primary bucket AND every versioned offsite backup mirror (note: purging compromised generation keys/blobs from historical backup mirrors intentionally makes pre-compromise snapshots that still referenced `gen X` unrecoverable, trading historical retention for leak eradication; take a fresh post-remediation backup immediately afterward!). On **Cloudflare R2** (no AWS-style object versioning), `DeleteObject` permanently removes the object on the primary bucket, while versioned offsite backup mirrors still require explicit version purge.

#### Playbook C: Lost Server Key (Recovery via Offline Break-Glass Identity)

Used when the VPS disk is wiped or the server identity file is lost while S3 and the offline PQ recovery identity are intact:

1. Generate a fresh hybrid PQ server keypair (`age-keygen -pq -o /etc/lifecontext/blob_identities.key && chmod 0600 /etc/lifecontext/blob_identities.key`, or `rage-keygen --pq`).
2. Update `[files.stores.<name>.encryption].recipients` in `mcp.toml` to include the new server PQ public key and the offline PQ recovery public key (removing the lost server public key).
3. Temporarily attach/mount the offline PQ recovery identity and re-wrap all configured generations via S3 `If-Match` CAS (`--identity` overrides env identities):
   ```bash
   lifecontext-mcp keys --store myb2 rewrap --all --identity /mnt/offline-usb/recovery.key
   ```
4. Immediately unmount and store the offline recovery key safely.
5. Run `lifecontext-mcp doctor` to confirm the new server identity decrypts EVERY generation in `store.generations` and matches every pinned commitment, then start `lifecontext-mcp serve`.

### 7.3 Optional `migrate-blobs` (`local -> myb2`, `my_r2 -> myb2`, `myb2 -> local`) -- Phase 3

Because URI-routed multi-backend coexistence is permanent (Section 3.1), migration is strictly optional:

1. Connects strictly as DB owner `context` (`assert current_user == 'context'`).
2. Queries ALL `vault.files` rows (**active AND soft-archived**) matching the source store using wildcard-safe `starts_with(external_uri, 'blob:sha256/')` (for `local`) or `starts_with(external_uri, 'store:' || $source || '/v1/')` (for S3).
3. **Complete `uq_vault_files_item_uri` preflight for S3 -> `local` migration:** Because `vault.files` enforces `UNIQUE (item_id, external_uri) WHERE external_uri IS NOT NULL AND archived_at IS NULL` (`migrations/20261213000001_init.sql:123-125`), before modifying any row `migrate-blobs --to local` MUST verify BOTH:
   - No duplicate `(item_id, checksum)` pairs exist among active rows in the source set, AND
   - No active source row collides with an **already-existing active destination-local row** (`EXISTS (SELECT 1 FROM vault.files d WHERE d.item_id = s.item_id AND d.archived_at IS NULL AND d.external_uri = 'blob:sha256/' || s.checksum)`).
   On any conflict, abort cleanly with a diagnostic listing the conflicting `file_id`s so the operator can archive duplicates first.
4. **Preserves zero cross-user dedup invariant:** Iterates **per `vault.files.id` row** (never grouping rows across users by `sha256_hex`). When writing to an S3 destination, allocates a fresh `blob_id` and fresh `per_blob_dek` per row, verifies plaintext SHA-256 against `vault.files.checksum` (and full readback decryption when `--verify` is set), and atomically runs `UPDATE vault.files SET external_uri = $new_uri, external_size_bytes = $size WHERE id = $file_id AND external_uri = $old_uri` with `lifecontext.reason = 'migrate-blobs'`.
5. Never deletes source blobs during migration (crash-resumable and trivially reversible).

### 7.4 Conservative Orphan Garbage Collection (`gc-blobs`) & Valid S3 Lifecycle JSON -- Phase 3

`lifecontext-mcp gc-blobs [--store <name> | --all-stores]` retains every safety invariant from RFC 0001 Section 3.2:

1. **Strict RLS data-loss guard:** Connects as `context` and asserts `current_user == 'context'` before touching local disk or any S3 store.
2. **Namespace ownership validation:** Refuses to run if configured stores have overlapping physical `(canonical_endpoint, bucket, prefix)` namespaces.
3. **Complete live-reference set (per targeted store):**
   - For `local`: queries ALL `vault.files` rows (active + soft-archived) matching `starts_with(external_uri, 'blob:sha256/')`.
   - For S3 store `<name>`: queries ALL `vault.files` rows (active + soft-archived) matching `starts_with(external_uri, 'store:' || $1 || '/v1/')`, **PLUS** `SELECT blob_id FROM mcp.blob_uploads WHERE store_name = $1 AND status IN ('initializing', 'open', 'completing', 'object_committed', 'abort_requested')` so in-flight or awaiting-reconciliation uploads are NEVER reaped!
4. **Paginated S3 orphan sweep (`BlobStoreAdmin`):**
   - Enumerates ONLY `<prefix>/blobs/` via paginated `BlobStoreAdmin::list_objects_page` (`IsTruncated == true` loop; never buffers unbounded key lists in RAM).
   - **Never** lists, reads, or deletes `<prefix>/keys/*`.
   - Skips any object in the live-reference set OR whose S3 `LastModified` is within the **24-hour grace period** (`GC_GRACE_PERIOD`).
   - Deletes eligible orphans in batches of `<= 1000` keys via `DeleteObjects` (`Content-MD5`), inspecting `<DeleteResult><Error>` so failed keys are logged and never falsely counted as deleted.
5. **Valid AWS S3 / Backblaze B2 Bucket Lifecycle JSON (versioned buckets):**
   `ExpiredObjectDeleteMarker` sits inside `"Expiration"` with NO `"Days"` or `"Date"` sibling, and `AbortIncompleteMultipartUpload` is scoped strictly to `<prefix>/blobs/`. On Cloudflare R2 (which does not support AWS-style object versioning), configure only `lifecontext-abort-incomplete-multipart` and rely on versioned offsite backup mirrors (Section 7.5).
   ```json
   {
     "Rules": [
       {
         "ID": "lifecontext-abort-incomplete-multipart",
         "Status": "Enabled",
         "Filter": { "Prefix": "prod/blobs/" },
         "AbortIncompleteMultipartUpload": { "DaysAfterInitiation": 2 }
       },
       {
         "ID": "lifecontext-retain-noncurrent-versions",
         "Status": "Enabled",
         "Filter": { "Prefix": "prod/" },
         "NoncurrentVersionExpiration": { "NoncurrentDays": 60 }
       },
       {
         "ID": "lifecontext-clean-expired-delete-markers",
         "Status": "Enabled",
         "Filter": { "Prefix": "prod/" },
         "Expiration": { "ExpiredObjectDeleteMarker": true }
       }
     ]
   }
   ```

### 7.5 Backup Consistency, Append-Only Mirroring & Restore Runbook

Because `lifecontext` splits state across PostgreSQL 18, trusted config (`store_id`, `generations` commitments, `min_next_gen`, store routing), named S3 stores (`keys/` + `blobs/`), and offline PQ `age` identities, backups must preserve **referential consistency** across all four without destructive sync propagation:

1. **Zero-lock `T1 >= T` backup ordering (append-only -- NEVER destructive `rclone sync`!):**
   - **Backup window mutual exclusion:** Never run `gc-blobs`, `keys rewrap`, `keys rotate-gen`, `mcp.toml` key-config edits, or Playbook B version purges concurrently with a backup run!
   - **Step 1 (`T`):** Take an atomic PostgreSQL MVCC snapshot via `pg_dump -Fc -d context -f /var/backups/lifecontext/context-<T>.dump` AND archive a matching copy of the **non-secret `mcp.toml` store/commitment metadata** (`store_id`, `generations` commitments, `min_next_gen`, store routing -- zero private keys!) as `mcp-config-<T>.toml`.
   - **Step 2 (`T1 >= T`):** Run an **append-only** S3-to-S3 copy (e.g., `rclone copy` or provider replication with bucket versioning/Object Lock) into a versioned offsite backup bucket -- **NEVER plain `rclone sync`**, which propagates accidental/malicious deletions and destroys blobs referenced by older `pg_dump` snapshots!
     ```bash
     # Append-only copy of blobs/ + timestamped snapshot of keys/ after pg_dump completes (T1 >= T)
     # Never run concurrently with gc-blobs, keys rewrap, rotate-gen, or config edits!
     rclone copy myb2:lifecontext-blobs/prod/blobs backup-s3:lifecontext-mirror/prod/blobs --fast-list
     rclone copy myb2:lifecontext-blobs/prod/keys  backup-s3:lifecontext-mirror/prod/keys-snapshots/<T> --fast-list
     ```
   - **Why snapshot `keys/` and `mcp.toml` commitments separately (and Playbook B caveat):** `keys rewrap` mutates `<prefix>/keys/gen-<N>.age` in-place, and future rotations may prune retired generations from live `mcp.toml`. Archiving `keys-snapshots/<T>` alongside `mcp-config-<T>.toml` (and retaining retired offline recovery identities until backup retention expires) ensures every non-compromised historical snapshot remains independently verifiable and decryptable. *(Exception: if Playbook B Step 7 explicitly purges a compromised generation from backup mirrors to eradicate leaked key material, pre-remediation snapshots that relied on that compromised generation are intentionally rendered unrecoverable; take a fresh post-remediation backup immediately afterward.)*
   - **Why `T1 >= T` guarantees zero dangling blob references with zero DB locks:** Every `vault.files` row committed before `T` finalized its immutable `LCB2` object in S3 *before* PostgreSQL committed.
2. **Honest PITR scope & provider versioning differences:**
   - `pg_dump -Fc` + `T1 >= T` append-only S3 copy provides **crash-consistent snapshot restore** to any retained dump timestamp `T`, NOT continuous second-by-second WAL PITR. Operators needing continuous PITR should pair PostgreSQL WAL archiving (e.g., `pgBackRest`) with an immutable/versioned S3 backup mirror whose retention window exceeds the WAL archive window.
   - **Provider differences:** Enable S3 Bucket Versioning (`NoncurrentVersionExpiration` 30-90 days) on **AWS S3, Backblaze B2, and MinIO** primary buckets. Because **Cloudflare R2** does not support AWS-style S3 object versioning, R2 deployments MUST maintain an offsite versioned backup mirror (e.g., B2 or AWS S3 with versioning/Object Lock).
3. **Separate offline backup of PQ `age` identities:**
   - NEVER store server or recovery `age` identities inside PostgreSQL or S3. Store the offline PQ break-glass recovery identity (`AGE-SECRET-KEY-PQ-1...`) in an independent password manager, encrypted USB, or printed backup, and test decryption periodically with Go `age >= 1.3` / `rage >= 0.13`.
4. **Snapshot restore runbook (with `keys/` mapping, generation HWM protection & restored multipart disposition):**
   1. Enter maintenance window (stop `lifecontext-mcp serve` so no traffic mutates DB or S3 during restore).
   2. Restore target `pg_dump -Fc` snapshot from timestamp `T` (`pg_restore --clean --if-exists -d context context-<T>.dump`) and restore the matching `mcp-config-<T>.toml` (`store_id`, `generations` commitments, store routing).
   3. **Generation HWM rollback guard (`min_next_gen`):** Restoring an older `mcp-config-<T>.toml` + `keys-snapshots/<T>` would roll back `min_next_gen` to its historical value at `T` (risking later reallocation of a generation ID that was minted and retired after `T`!). Before resuming writes, set `min_next_gen = max(restored_min_next_gen, independent_operator_hwm, max_s3_gen + 1)` from an independent operator high-water-mark record (or, if migrating to a fresh bucket, mint a new store with a fresh `store_id` via `keys init` and migrate!).
   4. Restore S3 objects: if restoring from the offsite backup mirror into a fresh bucket/prefix, copy `backup-s3:lifecontext-mirror/prod/blobs/` -> `<prefix>/blobs/` AND map **`backup-s3:lifecontext-mirror/prod/keys-snapshots/<T>/` -> `<prefix>/keys/`**.
   5. **Disposition of restored `mcp.blob_uploads` rows:** Before starting `lifecontext-mcp serve`, run an administrative cleanup pass (as `context`):
      - Mark all restored `initializing`, `open`, `completing`, and `abort_requested` rows `status = 'aborted', encrypted_dek = NULL, in_flight_part = NULL, in_flight_attempt_id = NULL, in_flight_until = NULL` (preserving monotonic `in_flight_lease_epoch`; in-flight S3 multipart upload IDs from timestamp `T` are stale/expired).
      - Reconcile any restored `object_committed` rows via `mcp.check_file_published(file_id, expected_uri)` (`true` -> `published`, `false` -> `aborted`, clearing `encrypted_dek = NULL`).
   6. Restore the owner-only server PQ `age` identity file (or execute Playbook C with the offline PQ recovery identity).
   7. Run `lifecontext-mcp doctor` followed by `lifecontext-mcp verify-blobs --store <name> --sample 50` (or `--all`) before resuming traffic.

### 7.6 `lifecontext-mcp doctor` Check `[3]` Updates (Phase 1)

`crates/lifecontext-mcp/src/doctor.rs` check `[3]` ("Blob stores") iterates over EVERY configured store in `config.files.stores` (marking `default_store`):

- **`type = "local"` store:** Existing `check_blob_dir` verification (`0700`, `sha256/` + `.tmp/` writable probe). Skipped cleanly on remote-only deployments with no `local` store.
- **`type = "s3"` store:**
  1. Validates store config (TLS endpoint unless `allow_insecure_http = true`, bucket/prefix/region syntax, non-overlapping physical namespaces, `store_id`, `recipient_policy`, non-mixed PQ recipients, `active_gen` in `generations`, `min_next_gen > max(id)`, owner-only `mode & 0o077 == 0` on `*_FILE` credentials and identity files).
  2. Executes S3 `ListObjectsV2` (`prefix = "<prefix>/keys/"`, `max-keys = 100`) to verify endpoint TLS, SigV4 auth, and bucket permissions.
  3. Fetches, decrypts, and verifies **EVERY** generation in `store.generations` (`version == 2`, `store_id`, `gen_id`, `algorithm`, 32-byte `kek_b64`, AND constant-time SHA-256 `commitment` match), immediately zeroizing every recovered KEK.
  4. Checks listed `keys/gen-*.age` objects in S3 and **warns** if any unlisted/retired `gen-<N>.age` object remains in S3 (e.g., unfinished Playbook B cleanup) OR if any S3 `gen-<N>.age` has `N >= min_next_gen`.
  5. Reports store name, `store_id`, `active_gen`, `min_next_gen`, verified generation count, loaded identity count, and configured recipient count (zero secret values logged).

---

## 8. Threat Model, Open Questions & 3-Phase Implementation Plan

### 8.1 Threat Model

| # | Threat / Failure Scenario | Impact Without Mitigation | Mitigation in RFC 0006 |
| --- | --- | --- | --- |
| 1 | **S3 bucket compromise / public ACL leak / provider subpoena / HNDL capture** | Disclosure of family documents, filenames, and hashes (now or post-quantum) | Default `mode = "encrypted"` with `recipient_policy = "pq-required"` (`age 0.13` `ML-KEM-768+X25519`). Every blob uses a unique random 256-bit DEK (`LCB2` `XChaCha20-Poly1305`), opaque `UUIDv7` key, and **encrypted `plaintext_sha256`** inside the 160 B footer (zero hash leakage to S3). Without private `age` identities, S3 reveals only exact plaintext lengths, opaque UUID/generation identifiers, and timestamps (never plaintext bytes or plaintext hashes). *(Note `age` v1 128-bit file-key Grover caveat in Section 2.1.)* |
| 2 | **Malicious S3 provider forges `keys/gen-<N>.age` or downgrades generation** | Attacker uses public recipients to plant a known KEK, or deletes `gen-2.age` to force leaked `gen-1` | Immutable `store_id` + explicit `generations` allowlist with trusted SHA-256 KEK commitments in config + pinned `active_gen` + monotonic `min_next_gen`. Startup and `doctor` verify EVERY configured generation against its commitment and fail closed on mismatch or missing active gen. |
| 3 | **Multipart retry with modified/ambiguous plaintext (AEAD nonce reuse & retry splicing)** | Catastrophic AEAD keystream & tag forgery under deterministic counter nonces, or malicious provider splicing records from a failed attempt | `LCB2` draws a **fresh 192-bit OS CSPRNG nonce per record on every attempt** under domain-separated `stream_key = HKDF-SHA256(per_blob_dek, salt=blob_id, info="lifecontext-lcb2-stream-v1")` (negligible collision probability `< 2^-129`). Encrypted+authenticated `footer.plaintext_sha256` verified on full-span `GET` (holding back the final record so mismatch aborts strictly short of `Content-Length` per RFC 9112 Section 6.3, noting prefix bytes already flushed cannot be recalled) and `verify-blobs` detects malicious-storage retry-splicing. *(Honest interior `Range` read boundary documented in Section 2.3.)* |
| 4 | **PostgreSQL dump / backup leak** | Metadata exposure + potential key theft if plaintext keys lived in PG | Zero plaintext keys in PostgreSQL. In-flight `mcp.blob_uploads.encrypted_dek` holds only the 72-byte `gen_kek`-wrapped DEK ciphertext (domain-separated `session_dek_aad`), cleared to `NULL` on terminal transition; cannot be unwrapped without `gen_kek` (itself protected in S3 by the private PQ `age` identity). |
| 5 | **Combined S3 + PostgreSQL backup compromise (without private `age` key)** | Attacker holds both `vault.files` metadata and S3 ciphertext | Computationally infeasible to decrypt blobs: `keys/gen-<N>.age` requires the private PQ `age` identity stored strictly outside PG and S3. |
| 6 | **Live VPS / `lifecontext-mcp` runtime RCE** | Attacker reads live RAM (`gen_keks` in `StoreRuntime`) while running | Honest boundary: server-side encryption does not defeat live host RCE. Process runs non-root (`MemoryMax`, `NoNewPrivileges`, `ProtectSystem=strict`), parsed private `age` identities are dropped/zeroized immediately after boot (recommend `*_FILE` over inline env), `gen_kek`s live in `Zeroizing`, and DB owner `context` stays offline. Remediation follows Playbook B (including identity-wide blast radius + versioned S3 purge). |
| 7 | **Edge CDN / reverse-proxy inspection** | CDN terminates TLS and observes upload/download plaintext | Documented explicitly (Section 1.4): operators wanting zero third-party plaintext exposure terminate TLS directly on their own host (Caddy DNS-only or Tailscale/WireGuard). |
| 8 | **Cross-user deduplication / file-existence oracle** | Attacker probes whether another member uploaded a specific file | Fresh CSPRNG `UUIDv7` `blob_id`, fresh 256-bit `per_blob_dek`, and encrypted `plaintext_sha256` inside the EOF footer on every upload AND every `migrate-blobs` row. Zero pre-upload hash lookup against S3. |
| 9 | **Malicious S3 tampering (bit-flip, reorder, truncation, extension, blob swap, version race)** | Corrupted or substituted document served to user | `footer[0..52]` AAD + encrypted `wrapped_dek_and_hash[80]` authenticate `store_id`, `gen_id`, `blob_id`, `plaintext_len`, `per_blob_dek`, AND `plaintext_sha256` (cross-checked against PG `external_size_bytes`, `vault.files.checksum`, and `L_c`); payload `Range` GET binds `If-Match: <footer_etag>`; every record's 45-byte AAD binds `(store_id, gen_id, blob_id, chunk_idx, is_final)`; Poly1305 aborts before emitting unauthenticated bytes; S3 `416` / `412` map to `500` integrity errors. *(Full-span vs interior-Range scope documented in Section 2.3.)* |
| 10 | **Uncertain S3/PG completion failure, RLS-hidden rows, MVCC publication race, or concurrent part races** | Silent deletion of committed file, or corrupted part assembly/midstate | Durable state machine (`initializing -> open -> completing -> object_committed -> published`) with preallocated `file_id`, `pg_advisory_xact_lock` + durable `abort_requested` commit + `SECURITY DEFINER` `mcp.check_file_published` & `context.assert_upload_publishable` serializing both publisher-first and sweeper-first orderings, strict-expiry fenced leases (`attempt_id`, `lease_epoch`), normalized `mcp.blob_upload_parts`, and partial `UNIQUE` capability token hash. |
| 11 | **XSS / MIME polyglot or XML injection** | Malicious HTML/SVG executes under origin, or crafted ETags break XML | Proxied streaming enforces RFC 0001 `apply_file_download_headers` on `/f/{tok}/raw` and stricter magic-verified `resolve_content_file_mode` / `apply_content_file_headers` on Console `/api/content/files/{id}`, RFC 8187 filenames, and RFC 9110 Section 14.2 `HEAD` compliance. All S3 XML bodies serialize strictly via `quick_xml::Writer`. |

### 8.2 Open Questions

1. **S3 client spike outcome (`aws-sigv4` + `reqwest 0.13` vs `object_store`):** Decide during the initial Phase 1 spike based on `If-Match` read/write support, persisted cross-restart multipart control, MSRV alignment, and Cloudflare R2 / Backblaze B2 qualification tests. *(Recommended: `aws-sigv4` + `reqwest 0.13` + `quick-xml` for exact protocol control without `aws-sdk-s3` bloat.)*
2. **Optional `vault.files.external_gen_id BIGINT` column:** Playbook B (`rotate-gen --from X --to Y`) discovers each blob's generation by reading its 160-byte EOF footer (`Range: bytes={L_c-160}-{L_c-1}`), which works cleanly for typical household vaults (`< 50,000` files). Should Phase 3 optionally add a nullable `external_gen_id BIGINT` hint column for large vaults so `rotate-gen` filters in SQL before hitting S3? *(Recommended: defer unless vaults exceed tens of thousands of S3 attachments.)*
3. **Offline hardware `age-plugin-*` support in Phase 3 CLI:** Keep `lifecontext-mcp serve` strictly plugin-free (zero subprocess spawning); evaluate enabling `age`'s `plugin` feature strictly in offline CLI commands (`keys`, `recover-blob`) in Phase 3 if operators want hardware break-glass keys. *(Note: hardware plugins using classical X25519 cannot be mixed in the same generation as PQ recipients under `age 0.13`.)*

### 8.3 Clean 3-Phase Implementation Plan

#### Phase 1: Encrypted Immutable S3 Storage, Trusted Commitments, PQ `age` 0.13 & Single-Shot Parity
- **Crates & migrations:** `migrations/` (`vault.files.external_size_bytes BIGINT` + `CREATE OR REPLACE VIEW vault.active_files`), `lifecontext-core`, `lifecontext-files`, `lifecontext-sources`, `lifecontext-console`, `lifecontext-mcp`.
- **Core types & config (`lifecontext-core`):** Add validated types (`StoreName` banning `-`, `BlobId`, `StoreId`, `StoreBlobUri`, `S3Bucket`, `S3Prefix`, `S3Region`, `GenerationCommitment`, `AgeRecipient`) and `BlobRef` / `BlobStore` / `BlobStoreAdmin`. Extend `FilesConfig` + `RuntimeSecrets` for `[files.stores.<name>]`, `default_store`, `store_id`, `recipient_policy = "pq-required"` (forbidding `legacy-read-only` as writer), explicit `generations` allowlist + SHA-256 commitments, `active_gen`, `min_next_gen`, `keys init` bootstrap config mode, secret precedence (`*_FILE` > inline, per-store > shared), endpoint canonicalization + segment-aware prefix overlap rejection, remote-only local `blob_dir` skip (`config.rs:1311-1313`), and 100% backwards compatibility with `[files].blob_dir`.
- **Crypto (`lifecontext-files/src/crypto.rs`):** Pin `age = "0.13"` (`age::pq::{Identity, Recipient}`), Tier 1 KEK envelope codec + 74-byte SHA-256 commitment verification, eager `StoreRuntime` builder (validating ALL configured generations at startup and dropping/zeroizing private identities), and `LCB2` fixed 1 MiB record + **160-byte authenticated EOF footer** (encrypting `per_blob_dek[32] || plaintext_sha256[32]` inside `wrapped_dek_and_hash[80]` with `AAD = footer[0..52]`) codec with deterministic test vectors + bidirectional Go `age >= 1.3` interop tests.
- **S3 client & `StoreRegistry` (`lifecontext-files`):** Complete Phase 1 spike (`aws-sigv4` + `reqwest 0.13` `stream` vs `object_store`), ship tested S3 transport (10 operations including `DeleteObject`, strict `If-Match`/`If-None-Match` CAS with zero non-atomic fallback, session tokens, opaque ETags, `quick-xml::Writer`, HTTP 200 `<Error>` checks) + **Provider Qualification Test Suite** proving `If-None-Match`/`If-Match` enforcement on the target provider. Implement `S3BlobStore` (single-shot `PutObject` for plaintext `<= upload_cutoff_bytes` retrying identical buffered ciphertext, unknown-length streaming multipart `put()` with `K <= K_provider_max` and `<= K*R + 160` final-part transport buffering, `Range` footer + `If-Match: <footer_etag>` payload reads, full-span `GET` holding back the final record until SHA-256 matches both `footer.plaintext_sha256` and `vault.files.checksum`) and `StoreRegistry` permanent local+S3 coexistence.
- **Codebase wiring:** Update all 8 production `parse_blob_sha256_uri` sites across 4 files, update SQL projections & Rust types (`routes.rs:372,438-456` adding `checksum` at `439`, `content.rs:646,1967-1968,1987,2085-2096,2205,2482`, `tools.rs:86,570,835,854,2529,2549`), fix `routes.rs:490, 509` ranged `HEAD` RFC 9110 Section 14.2 compliance + metadata-only zero-call `HEAD` (including explicit Console `HEAD` branch before `content.rs:2241-2268` and testing `content.rs:2273` / `routes.rs:172-173`), preserve Console `resolve_content_file_mode` / `apply_content_file_headers` (`content.rs:890-962`), update `security.rs:378-380` empty-resource suffix range, `blob_store.rs:109`, `upload.rs:311`, `routes.rs:1493..1667`, `sync.rs:1644,3095,3714,4545,4863,5931`, `main.rs:213,498`, `server.rs`, `doctor.rs` check `[3]`, and `e2e_pg18.rs`.
- **Phase 1 Operator CLI (complete Day-1 lifecycle):** Ship `lifecontext-mcp keys --store <name> init` (bootstrap mode), `keys --store <name> rewrap` (`If-Match` CAS), `verify-blobs`, and standalone offline `recover-blob` in Phase 1.
- **Explicitly excluded from Phase 1:** Direct unencrypted mode, custom bespoke SigV4, resumable multipart HTTP endpoints, online migration, hot reload, and DEK LRU caching.

#### Phase 2: Durable Resumable Multi-GiB Uploads & Browser/Mobile Resume UI
- **Crates & migrations:** `migrations/` (`mcp.blob_uploads` + normalized `mcp.blob_upload_parts` + `SECURITY DEFINER` `mcp.check_file_published` & `context.assert_upload_publishable` + amended `context.grant_static_roles()` invoked in migration), `lifecontext-files`, `lifecontext-console`, `lifecontext-mcp`, Svelte UI (`crates/lifecontext-console/ui`).
- Implement durable state machine (`initializing -> open -> completing -> object_committed -> published` / `abort_requested -> aborted`) with preallocated `file_id`, `pg_advisory_xact_lock` + durable `abort_requested` + `mcp.check_file_published` + `context.assert_upload_publishable` serializing publisher-first and sweeper-first orderings, domain-separated 72 B `encrypted_dek` in PG (zero `.hdr` S3 objects), strict-expiry fenced part leases (`attempt_id`, `lease_epoch`) with complete cancel/completion concurrency rules, R2-compliant equal-size non-final part framing (`K * 1_048_616 B`, `K <= K_provider_max`, dynamic `K` up to `625 GiB`), and standard `sha2::Sha256` `SerializableState` 106-byte versioned checkpoints.
- Mount `/api/content/items/{id}/files/multipart/*` (Console) and `/u/{tok}/multipart/*` (atomic `UploadCap` reservation + partial `UNIQUE` cap hash + failed-init release + live RLS/enabled authz + `/u/[REDACTED]/multipart/...` log redaction), plus hourly background sweeper/reconciler in `server.rs`.
- Build Svelte Console multi-GiB chunked uploader with progress bar, pause/resume/cancel, and reload recovery (`sessionStorage` + `GET .../status`), plus progressive chunked JS in `GET /u/{tok}`.
- **Tests:** Retry-with-mutated-plaintext nonce-uniqueness + full-`GET` splicing detection tests, R2 equal-size non-final part assertions (including exact 16/32 MiB files and `M = 1`), crash/restart resume tests for Console and `/u/{tok}`, stale fenced-lease `409 LEASE_EXPIRED` / cancel-race / ETag-mismatch tests, RLS-hidden `mcp.check_file_published` reconciliation tests (proving S3 object is never deleted when user is disabled/demoted after DB commit or on uncertain DB error), and mid-upload user-disable/role-demotion revocation tests.

#### Phase 3: Compromise Remediation, Multi-Provider Matrix, Migration, Conservative GC, Backups & Deferred Extensions
- Implement `lifecontext-mcp keys --store <name> rotate-gen --init-only` (enforcing `min_next_gen`) and crash-resumable `rotate-gen --from <X> --to <Y>` (Playbook B E2E verification covering single-KEK vs server-identity blast radius, dual `vault.files` + `mcp.blob_uploads` retirement barrier, and selective revocation without bricking unrelated healthy generations).
- Implement optional `migrate-blobs --from <storeA> --to <storeB>` (with full S3 -> `local` `uq_vault_files_item_uri` preflight checking source duplicates AND existing active destination-local rows, plus per-row fresh `blob_id`/`per_blob_dek` for S3 destinations).
- Extend `gc-blobs` using paginated `BlobStoreAdmin` (namespace ownership checks, active + soft-archived `vault.files` + non-terminal `mcp.blob_uploads` live set, 24h grace period, `DeleteObjects` `Content-MD5` + partial-failure handling, never touching `keys/`).
- Validate multi-provider qualification matrix (Cloudflare R2, Backblaze B2, AWS S3, Garage, MinIO) and publish deployment & backup/restore drill runbooks (valid AWS/B2 lifecycle JSON, R2 versioning caveat, append-only `rclone copy` + `keys-snapshots/<T>` + `mcp-config-<T>.toml` `T1 >= T` script, restore `keys-snapshots/<T> -> <prefix>/keys/` + restored `mcp.blob_uploads` disposition, Playbooks A/B/C, offline `age` recovery).
- Evaluate explicitly deferred extensions only when warranted by production telemetry: Model B atomic snapshot hot reload, epoch-scoped DEK LRU cache, opt-in unencrypted LAN `mode = "none"` / `UploadPartCopy`, offline `age-plugin-*`, and parallel BLAKE3 uploads.

---

## 9. Normative & Informative References

### Normative References
- **[RFC 8439]** Nir, Y. and A. Langley, *"ChaCha20 and Poly1305 for IETF Protocols"*, RFC 8439, June 2018 (AEAD security properties and nonce-uniqueness requirements, Section 2.8).
- **[RFC 5869]** Krawczyk, H. and P. Eronen, *"HMAC-based Extract-and-Expand Key Derivation Function (HKDF)"*, RFC 5869, May 2010.
- **[RFC 8187]** Reschke, J., *"Indicating Character Encoding and Language for HTTP Header Field Parameters"*, RFC 8187, September 2017 (obsoletes RFC 5987).
- **[RFC 9110]** Fielding, R., Nottingham, M., and J. Reschke, *"HTTP Semantics"*, RFC 9110, June 2022 (`HEAD` Section 9.3.2, `If-Range` Section 13.1.5, Range Requests Section 14, Suffix Ranges Section 14.1.2, `206`/`HEAD` Section 14.2, `416` Section 15.5.17).
- **[RFC 9112]** Fielding, R., Nottingham, M., and J. Reschke, *"HTTP/1.1"*, RFC 9112, June 2022 (Message Body Length & incomplete-body truncation detection, Section 6.3).
- **[RFC 9562]** Davis, K., Peabody, B., and P. Leach, *"Universally Unique IDentifiers (UUIDs)"*, RFC 9562, May 2024 (UUIDv7; obsoletes RFC 4122; note the Rust `uuid` crate retains enum variant name `Variant::RFC4122`).
- **[RFC 3986]** Berners-Lee, T., Fielding, R., and L. Masinter, *"Uniform Resource Identifier (URI): Generic Syntax"*, RFC 3986, January 2005 (percent-encoding for AWS SigV4 canonical query strings).
- **[FIPS 203]** National Institute of Standards and Technology (NIST), *"Module-Lattice-Based Key-Encapsulation Mechanism Standard"*, FIPS PUB 203, August 2024 (ML-KEM-768).
- **[C2SP-AGE]** C2SP, *"age encryption format specification (v1 & mlkem768x25519 post-quantum recipient stanza)"*, `https://c2sp.org/age`.

### Informative References
- **[draft-irtf-cfrg-xchacha-03]** Arciszewski, S., *"XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305"*, Internet-Draft `draft-irtf-cfrg-xchacha-03` (expired; widely deployed extended-nonce construction implemented by `chacha20poly1305`).
- **[draft-connolly-cfrg-xwing-kem]** Connolly, D., Schwabe, P., and B. Westerbaan, *"X-Wing: general-purpose hybrid post-quantum KEM"*, Informative Internet-Draft (`x-wing 0.1.1` used by `age 0.13` implements draft-06).
- **[HRRV15]** Hoang, V. T., Reyhanitabar, R., Rogaway, P., and D. Vizar, *"Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance"*, Advances in Cryptology -- CRYPTO 2015, IACR ePrint 2015/189 (background for chunked online AEAD with index and finality binding; `LCB2` replaces deterministic counter nonces with fresh per-record 192-bit random nonces to remain misuse-resistant across multipart retries).
