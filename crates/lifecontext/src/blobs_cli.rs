use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use axum::body::Bytes;
use futures_util::stream::{self, StreamExt as _};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Row as _};
use tokio::io::AsyncReadExt as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{RecipientPolicy, S3StoreBootstrapConfig, S3StoreCliConfig};
use crate::files::{
    GenKekEnvelope, MAX_GEN_ENVELOPE_BYTES, ParsedIdentities, PutCondition, PutObjectOutput,
    RecoveredBlobInfo, S3BlobStore, S3Client, decrypt_gen_kek_envelope,
    decrypt_gen_kek_envelope_unpinned, decrypt_lcb2_reader_to_writer, encrypt_gen_kek_envelope,
};
use crate::types::{BlobRef, BlobStore as _, is_valid_sha256_hex};
use crate::validated::{BlobId, GenerationCommitment, StoreId, StoreName};

/// Result of `lifecontext-mcp keys --store <name> init`.
#[derive(Debug, Clone)]
pub struct KeysInitOutcome {
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub gen_id: u32,
    pub min_next_gen: u32,
    pub commitment: GenerationCommitment,
    pub object_key: String,
    pub etag: String,
    pub envelope_bytes: usize,
    pub recipient_count: usize,
    pub roundtrip_verified: bool,
}

impl KeysInitOutcome {
    /// Render the exact copy-paste TOML snippet for `[files.stores.<name>.encryption]`.
    pub fn render_toml_snippet(&self, recipients: &[crate::validated::AgeRecipient]) -> String {
        let mut out = String::new();
        out.push_str(&format!("[files.stores.{}.encryption]\n", self.store_name));
        out.push_str("mode = \"encrypted\"\n");
        out.push_str(&format!("store_id = \"{}\"\n", self.store_id));
        out.push_str("recipient_policy = \"pq-required\"\n");
        out.push_str(&format!("active_gen = {}\n", self.gen_id));
        out.push_str(&format!("min_next_gen = {}\n", self.min_next_gen));
        out.push_str("generations = [\n");
        out.push_str(&format!(
            "  {{ id = {}, commitment = \"{}\" }},\n",
            self.gen_id, self.commitment
        ));
        out.push_str("]\n");
        out.push_str("recipients = [\n");
        for r in recipients {
            out.push_str(&format!("  \"{}\",\n", r.as_str()));
        }
        out.push_str("]\n");
        out
    }
}

/// Upload a new generation key envelope, refusing to overwrite an existing key.
///
/// Tries atomic S3 `If-None-Match: *` first. If the backend explicitly returns `501 NotImplemented`
/// (e.g. Backblaze B2), logs a warning and falls back to a fail-closed `HeadObject` existence check
/// followed by an unconditional `PutObject`.
async fn put_key_envelope_create(
    client: &S3Client,
    key: &str,
    body: Bytes,
    label: &str,
) -> Result<PutObjectOutput> {
    match client
        .put_object(
            key,
            body.clone(),
            Some("application/octet-stream"),
            PutCondition::IfNoneMatchStar,
        )
        .await
    {
        Ok(out) => Ok(out),
        Err(err) if err.is_not_implemented() => {
            tracing::warn!(
                bucket = client.bucket(),
                key,
                "S3 provider returned 501 NotImplemented for If-None-Match: *; \
                 falling back to HeadObject pre-check + unconditional PutObject (ensure bucket versioning is enabled)"
            );
            if client
                .head_object(key)
                .await
                .with_context(|| format!("failed checking existing {label} {key:?} before upload"))?
                .is_some()
            {
                bail!("{label} {key:?} already exists in S3 (refusing to overwrite existing key)");
            }
            client
                .put_object(
                    key,
                    body,
                    Some("application/octet-stream"),
                    PutCondition::None,
                )
                .await
                .with_context(|| format!("failed uploading {label} {key:?}"))
        }
        Err(err) => Err(anyhow::Error::new(err)).with_context(|| {
            format!(
                "failed uploading {label} {key:?} with If-None-Match: * (refusing to overwrite existing key)"
            )
        }),
    }
}

/// Replace an existing generation key envelope with optimistic concurrency protection.
///
/// Tries atomic S3 `If-Match: <etag>` first. If the backend explicitly returns `501 NotImplemented`
/// (e.g. Backblaze B2), logs a warning and re-verifies the live ETag via `HeadObject` before an
/// unconditional `PutObject` (relying on bucket versioning to retain prior envelopes).
async fn put_key_envelope_replace(
    client: &S3Client,
    key: &str,
    body: Bytes,
    old_etag: &str,
    gen_id: u32,
) -> Result<PutObjectOutput> {
    match client
        .put_object(
            key,
            body.clone(),
            Some("application/octet-stream"),
            PutCondition::IfMatch(old_etag.to_string()),
        )
        .await
    {
        Ok(out) => Ok(out),
        Err(err) if err.is_not_implemented() => {
            tracing::warn!(
                bucket = client.bucket(),
                key,
                gen_id,
                "S3 provider returned 501 NotImplemented for If-Match on PutObject; \
                 falling back to HeadObject ETag check + unconditional PutObject (ensure bucket versioning is enabled)"
            );
            let head = client
                .head_object(key)
                .await
                .with_context(|| {
                    format!("failed re-checking generation {gen_id} ({key:?}) before rewrap upload")
                })?
                .with_context(|| {
                    format!("generation {gen_id} ({key:?}) disappeared in S3 before rewrap upload")
                })?;
            if head.etag.as_deref() != Some(old_etag) {
                bail!(
                    "generation {gen_id} ({key:?}) ETag changed concurrently (expected {old_etag}, observed {:?}); refusing to overwrite",
                    head.etag
                );
            }
            client
                .put_object(
                    key,
                    body,
                    Some("application/octet-stream"),
                    PutCondition::None,
                )
                .await
                .with_context(|| format!("failed uploading rewrapped generation {gen_id} ({key:?})"))
        }
        Err(err) => Err(anyhow::Error::new(err)).with_context(|| {
            format!(
                "failed uploading rewrapped generation {gen_id} ({key:?}) with If-Match CAS (concurrent modification or unsupported conditional header)"
            )
        }),
    }
}

/// Initialize generation 1 of an encrypted S3 store in bootstrap mode:
/// - Refuses to run when `[files.stores.<name>.encryption]` already pins `store_id` or `generations`
///   unless `force == true`.
/// - Mints a fresh immutable `StoreId` (UUIDv7) and random 32-byte `gen_kek`.
/// - Encrypts `GenKekEnvelope` strictly to configured PQ recipients (`recipient_policy = "pq-required"`).
/// - If `verify_identities` is supplied, verifies round-trip decryption & commitment match BEFORE upload.
/// - Uploads `<prefix>/keys/gen-1.age` with strict `If-None-Match: *` (refusing overwrite).
pub async fn run_keys_init(
    bundle: &S3StoreBootstrapConfig,
    verify_identities: Option<&ParsedIdentities>,
    force: bool,
) -> Result<KeysInitOutcome> {
    if bundle.store.encryption.recipient_policy != RecipientPolicy::PqRequired {
        bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot be initialized with `keys init`",
            bundle.store_name
        );
    }
    if !force
        && (bundle.store.encryption.store_id.is_some()
            || !bundle.store.encryption.generations.is_empty())
    {
        bail!(
            "store {:?} already configures `store_id` or `generations` in mcp.toml; refusing to mint a fresh store_id (pass --force only if intentionally re-initializing a clean bucket/prefix)",
            bundle.store_name
        );
    }
    if bundle.store.encryption.recipients.is_empty() {
        bail!(
            "store {:?} must configure at least one hybrid PQ age recipient (age1pq1...)",
            bundle.store_name
        );
    }

    let store_id = StoreId::now_v7();
    let gen_id = 1u32;
    let min_next_gen = 2u32;

    let (envelope, kek, commitment) = GenKekEnvelope::generate(store_id, gen_id)?;
    let ciphertext = encrypt_gen_kek_envelope(
        &envelope,
        &bundle.store.encryption.recipients,
        bundle.store.encryption.recipient_policy,
    )
    .context("failed encrypting generation 1 KEK envelope")?;
    drop(envelope);
    drop(kek);

    let roundtrip_verified = if let Some(identities) = verify_identities {
        let recovered =
            decrypt_gen_kek_envelope(&ciphertext, identities, store_id, gen_id, &commitment)
                .context(
                    "keys init round-trip decryption failed: configured identity cannot decrypt configured recipients",
                )?;
        drop(recovered);
        true
    } else {
        false
    };

    let client = S3Client::new(&bundle.store, &bundle.credentials).with_context(|| {
        format!(
            "failed initializing S3 client for store {:?}",
            bundle.store_name
        )
    })?;
    let key = bundle.store.gen_key_object_key(gen_id);
    let envelope_bytes = ciphertext.len();
    let put = put_key_envelope_create(
        &client,
        &key,
        Bytes::from(ciphertext),
        "initial generation key",
    )
    .await?;

    Ok(KeysInitOutcome {
        store_name: bundle.store_name.clone(),
        store_id,
        gen_id,
        min_next_gen,
        commitment,
        object_key: key,
        etag: put.etag,
        envelope_bytes,
        recipient_count: bundle.store.encryption.recipients.len(),
        roundtrip_verified,
    })
}

/// Optional best-effort lookup of env/file identities for `keys init` round-trip self-check.
/// Bounds file reads to 64 KiB, enforces owner-only permissions (`mode & 0o077 == 0`), and
/// zeroizes raw file/env buffers immediately after parsing.
pub fn lookup_optional_identities_from_env(
    store_name: &StoreName,
) -> Result<Option<ParsedIdentities>> {
    let suffix = store_name.env_suffix();
    let per_store_file = format!("LIFECONTEXT_STORE_{suffix}_IDENTITIES_FILE");
    let per_store_inline = format!("LIFECONTEXT_STORE_{suffix}_IDENTITIES");

    if let Some(parsed) = read_optional_identities_pair(&per_store_file, &per_store_inline)? {
        return Ok(Some(parsed));
    }
    read_optional_identities_pair(
        "LIFECONTEXT_BLOBS_IDENTITIES_FILE",
        "LIFECONTEXT_BLOBS_IDENTITIES",
    )
}

fn read_optional_identities_pair(
    file_var: &str,
    inline_var: &str,
) -> Result<Option<ParsedIdentities>> {
    if let Ok(path_str) = std::env::var(file_var)
        && !path_str.trim().is_empty()
    {
        let path = PathBuf::from(path_str.trim());
        let parsed = ParsedIdentities::from_file(&path, false)
            .with_context(|| format!("failed reading {file_var} at {}", path.display()))?;
        return Ok(Some(parsed));
    }
    if let Ok(inline) = std::env::var(inline_var) {
        let raw = Zeroizing::new(inline);
        if !raw.trim().is_empty() {
            let parsed = ParsedIdentities::parse(raw.trim(), false)
                .with_context(|| format!("failed parsing {inline_var}"))?;
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

/// Summary of one generation re-wrapped by `lifecontext-mcp keys --store <name> rewrap`.
#[derive(Debug, Clone, Serialize)]
pub struct RewrappedGenSummary {
    pub gen_id: u32,
    pub object_key: String,
    pub old_etag: String,
    pub new_etag: String,
    pub envelope_bytes: usize,
}

/// Outcome of `lifecontext-mcp keys --store <name> rewrap`.
#[derive(Debug, Clone, Serialize)]
pub struct KeysRewrapOutcome {
    pub store_name: String,
    pub store_id: String,
    pub recipient_count: usize,
    pub rewrapped: Vec<RewrappedGenSummary>,
}

/// Re-wrap one (`Some(gen_id)`) or all (`None`) configured generations in `bundle` to the store's
/// current PQ `recipients`, using strict S3 `If-Match: <etag>` CAS (fail-closed; zero blob bytes touched).
///
/// Unless `skip_roundtrip_check == true`, verifies that the loaded `identities` can decrypt the
/// newly wrapped envelope and match its pinned SHA-256 commitment BEFORE issuing the `If-Match` PUT
/// (preventing a valid-but-wrong recipient key from bricking a generation).
///
/// When `identity_override_path` is `Some(path)`, strictly uses that owner-only file instead of
/// environment-configured identities (Playbook C break-glass recovery).
pub async fn run_keys_rewrap(
    bundle: &S3StoreCliConfig,
    target_gen: Option<u32>,
    identity_override_path: Option<&Path>,
    skip_roundtrip_check: bool,
) -> Result<KeysRewrapOutcome> {
    if bundle.store.encryption.recipient_policy != RecipientPolicy::PqRequired {
        bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot be rewrapped (migrate off legacy generations via rotate-gen)",
            bundle.store_name
        );
    }

    let identities = if let Some(path) = identity_override_path {
        ParsedIdentities::from_file(path, false).with_context(|| {
            format!("failed loading override --identity file {}", path.display())
        })?
    } else {
        let raw = bundle.identities.as_ref().with_context(|| {
            format!(
                "missing age private identities for store {:?} (set LIFECONTEXT_STORE_{}_IDENTITIES_FILE, LIFECONTEXT_BLOBS_IDENTITIES_FILE, or pass --identity <path>)",
                bundle.store_name,
                bundle.store_name.env_suffix()
            )
        })?;
        ParsedIdentities::parse(raw.expose_secret(), false).with_context(|| {
            format!(
                "failed parsing age private identities for store {:?}",
                bundle.store_name
            )
        })?
    };

    run_keys_rewrap_with_parsed_identities(bundle, target_gen, identities, skip_roundtrip_check)
        .await
}

/// Testable helper accepting pre-parsed identities directly.
pub async fn run_keys_rewrap_with_parsed_identities(
    bundle: &S3StoreCliConfig,
    target_gen: Option<u32>,
    identities: ParsedIdentities,
    skip_roundtrip_check: bool,
) -> Result<KeysRewrapOutcome> {
    if bundle.store.encryption.recipient_policy != RecipientPolicy::PqRequired {
        bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot be rewrapped",
            bundle.store_name
        );
    }
    let store_id = bundle.store.encryption.require_store_id()?;

    let targets: Vec<_> = match target_gen {
        Some(gen_id) => {
            let entry = bundle
                .store
                .encryption
                .generation(gen_id)
                .with_context(|| {
                    format!(
                        "generation {gen_id} is not in [files.stores.{}.encryption].generations",
                        bundle.store_name
                    )
                })?;
            vec![entry.clone()]
        }
        None => bundle.store.encryption.generations.clone(),
    };
    if targets.is_empty() {
        bail!(
            "no generations configured in [files.stores.{}.encryption].generations",
            bundle.store_name
        );
    }

    let client = S3Client::new(&bundle.store, &bundle.credentials).with_context(|| {
        format!(
            "failed initializing S3 client for store {:?}",
            bundle.store_name
        )
    })?;

    let mut rewrapped = Vec::with_capacity(targets.len());
    for g in &targets {
        let key = bundle.store.gen_key_object_key(g.id);
        let resp = client
            .get_object(&key, None, None)
            .await
            .with_context(|| format!("failed fetching generation key {key:?} from S3"))?;
        let old_etag = resp.etag.clone().with_context(|| {
            format!("S3 GetObject response for {key:?} missing required ETag for If-Match CAS")
        })?;
        let ct = resp
            .into_bytes_bounded(MAX_GEN_ENVELOPE_BYTES)
            .await
            .with_context(|| format!("failed reading generation key {key:?} bytes"))?;

        let kek = decrypt_gen_kek_envelope(&ct, &identities, store_id, g.id, &g.commitment)
            .with_context(|| {
                format!(
                    "failed decrypting/verifying generation {} ({key:?}) against pinned commitment",
                    g.id
                )
            })?;

        let new_env = GenKekEnvelope::new(store_id, g.id, &kek)?;
        let new_ct = encrypt_gen_kek_envelope(
            &new_env,
            &bundle.store.encryption.recipients,
            RecipientPolicy::PqRequired,
        )
        .with_context(|| {
            format!(
                "failed re-encrypting generation {} to current recipients",
                g.id
            )
        })?;
        drop(new_env);
        drop(kek);

        if !skip_roundtrip_check {
            let verified_kek =
                decrypt_gen_kek_envelope(&new_ct, &identities, store_id, g.id, &g.commitment)
                    .with_context(|| {
                        format!(
                            "round-trip verification failed for rewrapped generation {}: loaded identities cannot decrypt the new recipients (include the new identity alongside the old one per Playbook A, or pass --skip-roundtrip-check)",
                            g.id
                        )
                    })?;
            drop(verified_kek);
        }

        let envelope_bytes = new_ct.len();
        let put =
            put_key_envelope_replace(&client, &key, Bytes::from(new_ct), &old_etag, g.id).await?;

        rewrapped.push(RewrappedGenSummary {
            gen_id: g.id,
            object_key: key,
            old_etag,
            new_etag: put.etag,
            envelope_bytes,
        });
    }

    drop(identities);

    Ok(KeysRewrapOutcome {
        store_name: bundle.store_name.to_string(),
        store_id: store_id.to_string(),
        recipient_count: bundle.store.encryption.recipients.len(),
        rewrapped,
    })
}

/// Options for `lifecontext-mcp verify-blobs`.
#[derive(Debug, Clone, Default)]
pub struct VerifyBlobsOptions {
    pub sample: Option<u64>,
    pub headers_only: bool,
    pub forbid_gen: Option<u32>,
}

/// Per-blob failure diagnostic returned by `verify-blobs` (zero secret values).
#[derive(Debug, Clone, Serialize)]
pub struct VerifyBlobFailure {
    pub file_id: Uuid,
    pub external_uri: String,
    pub error: String,
}

/// Summary report returned by `lifecontext-mcp verify-blobs`.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyBlobsReport {
    pub store_name: String,
    pub headers_only: bool,
    pub checked: u64,
    pub verified: u64,
    pub failed: u64,
    pub failures: Vec<VerifyBlobFailure>,
}

/// Verify blobs referenced in `vault.files` (active + soft-archived) for `s3_store`.
///
/// Enforces `current_user == 'context'` so Row-Level Security can never hide files.
pub async fn run_verify_blobs(
    s3_store: &S3BlobStore,
    pool: &PgPool,
    opts: VerifyBlobsOptions,
) -> Result<VerifyBlobsReport> {
    if let Some(0) = opts.sample {
        bail!("--sample must be >= 1");
    }

    // Strict RLS guard: verify-blobs must run as table owner `context` so RLS never hides rows.
    let current_user: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(pool)
        .await
        .context("failed checking PostgreSQL current_user")?;
    if current_user != "context" {
        bail!(
            "verify-blobs MUST connect as PostgreSQL owner role `context` (connected as `{current_user}`)"
        );
    }

    let store_name = s3_store.store_name().as_str();
    let uri_prefix = format!("store:{store_name}/v1/");

    let rows = if let Some(limit) = opts.sample {
        let limit_i64 = i64::try_from(limit).context("--sample exceeds i64::MAX")?;
        sqlx::query(
            "SELECT id, external_uri, external_size_bytes, checksum
             FROM vault.files
             WHERE external_uri IS NOT NULL
               AND starts_with(external_uri, $1)
             ORDER BY random()
             LIMIT $2",
        )
        .bind(&uri_prefix)
        .bind(limit_i64)
        .fetch_all(pool)
        .await
        .context("failed querying vault.files for verify-blobs sample")?
    } else {
        sqlx::query(
            "SELECT id, external_uri, external_size_bytes, checksum
             FROM vault.files
             WHERE external_uri IS NOT NULL
               AND starts_with(external_uri, $1)
             ORDER BY created_at ASC, id ASC",
        )
        .bind(&uri_prefix)
        .fetch_all(pool)
        .await
        .context("failed querying vault.files for verify-blobs")?
    };

    let mut checked = 0u64;
    let mut verified = 0u64;
    let mut failures = Vec::new();

    for row in rows {
        checked = checked.saturating_add(1);
        let file_id: Uuid = row.get("id");
        let external_uri: String = row.get("external_uri");
        let external_size_bytes: Option<i64> = row.get("external_size_bytes");
        let checksum: String = row.get("checksum");

        let blob_id = match BlobRef::parse(&external_uri) {
            Some(BlobRef::StoreV1 { store, blob_id }) if store.as_str() == store_name => blob_id,
            _ => {
                failures.push(VerifyBlobFailure {
                    file_id,
                    external_uri,
                    error: "invalid or mismatched StoreV1 URI".to_string(),
                });
                continue;
            }
        };

        let expected_size = match external_size_bytes {
            Some(v) => match u64::try_from(v) {
                Ok(sz) => Some(sz),
                Err(_) => {
                    failures.push(VerifyBlobFailure {
                        file_id,
                        external_uri,
                        error: format!("invalid negative external_size_bytes ({v})"),
                    });
                    continue;
                }
            },
            None => None,
        };
        let expected_sha = if checksum.trim().is_empty() {
            None
        } else {
            Some(checksum.as_str())
        };

        match s3_store
            .verify_blob(blob_id, expected_size, expected_sha, opts.headers_only)
            .await
        {
            Ok(report) => {
                if let Some(forbidden) = opts.forbid_gen
                    && report.gen_id == forbidden
                {
                    failures.push(VerifyBlobFailure {
                        file_id,
                        external_uri,
                        error: format!(
                            "blob uses forbidden generation {} (forbid_gen={forbidden})",
                            report.gen_id
                        ),
                    });
                } else {
                    verified = verified.saturating_add(1);
                }
            }
            Err(err) => {
                failures.push(VerifyBlobFailure {
                    file_id,
                    external_uri,
                    error: err.to_string(),
                });
            }
        }
    }

    let failed = failures.len() as u64;
    Ok(VerifyBlobsReport {
        store_name: store_name.to_string(),
        headers_only: opts.headers_only,
        checked,
        verified,
        failed,
        failures,
    })
}

/// Options for 100% standalone offline `lifecontext-mcp recover-blob`.
#[derive(Debug, Clone)]
pub struct RecoverBlobOfflineOptions {
    pub key_file: PathBuf,
    pub identity_file: PathBuf,
    pub store_id: StoreId,
    pub blob_id: BlobId,
    pub input_path: PathBuf,
    pub output_path: PathBuf,
}

/// Standalone offline LCB2 decryptor (zero PostgreSQL, zero S3, zero `mcp.toml`).
///
/// Safety guarantees:
/// - Refuses to overwrite an existing `--output` file (preventing `--output == --input`
///   destruction or clobbering unrelated files).
/// - Decrypts into a sibling `0600` temp file (`create_new(true)`), runs `flush()` + `sync_all()`,
///   and atomically renames into `--output` only after full authentication succeeds.
/// - Removes the temp file on EVERY error path (including decrypt, flush, sync, or rename).
pub fn run_recover_blob_offline(opts: &RecoverBlobOfflineOptions) -> Result<RecoveredBlobInfo> {
    if opts.output_path.exists() {
        bail!(
            "output file {} already exists; refusing to overwrite (remove it or choose a new --output path)",
            opts.output_path.display()
        );
    }

    // Allow legacy classical identities during offline disaster recovery so archived stores stay recoverable.
    let identities = ParsedIdentities::from_file(&opts.identity_file, true).with_context(|| {
        format!(
            "failed loading offline recovery identity from {}",
            opts.identity_file.display()
        )
    })?;

    let key_meta = fs::metadata(&opts.key_file)
        .with_context(|| format!("failed to stat key file {}", opts.key_file.display()))?;
    if key_meta.len() as usize > MAX_GEN_ENVELOPE_BYTES {
        bail!(
            "key file {} exceeds maximum size of {MAX_GEN_ENVELOPE_BYTES} bytes",
            opts.key_file.display()
        );
    }
    let key_ct = fs::read(&opts.key_file)
        .with_context(|| format!("failed to read key file {}", opts.key_file.display()))?;

    let (env, kek, _commitment) =
        decrypt_gen_kek_envelope_unpinned(&key_ct, &identities, opts.store_id, None).with_context(
            || {
                format!(
                    "failed decrypting generation key file {} for store_id {}",
                    opts.key_file.display(),
                    opts.store_id
                )
            },
        )?;
    let key_gen_id = env.gen_id;
    drop(env);
    drop(identities);

    let mut input_file = File::open(&opts.input_path).with_context(|| {
        format!(
            "failed opening encrypted LCB2 input file {}",
            opts.input_path.display()
        )
    })?;

    let parent_dir = opts
        .output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let out_name = opts
        .output_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("recovered");
    let tmp_path = parent_dir.join(format!(".{out_name}.partial-{}", Uuid::now_v7()));

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.mode(0o600);
    }
    let mut tmp_file = open_opts.open(&tmp_path).with_context(|| {
        format!(
            "failed creating 0600 temporary output file {}",
            tmp_path.display()
        )
    })?;

    let res: Result<RecoveredBlobInfo> = (|| {
        let info = decrypt_lcb2_reader_to_writer(
            &mut input_file,
            &mut tmp_file,
            opts.store_id,
            opts.blob_id,
            move |footer_gen_id| {
                if footer_gen_id != key_gen_id {
                    bail!(
                        "blob requires generation {footer_gen_id}, but key file {} contains generation {key_gen_id}",
                        opts.key_file.display()
                    );
                }
                Ok(kek)
            },
        )?;
        tmp_file
            .flush()
            .and_then(|()| tmp_file.sync_all())
            .with_context(|| {
                format!(
                    "failed flushing recovered output file {}",
                    tmp_path.display()
                )
            })?;
        drop(tmp_file);
        // Atomic no-clobber link: fails with AlreadyExists if `--output` exists or appeared
        // concurrently, eliminating any check-then-rename TOCTOU overwrite window.
        fs::hard_link(&tmp_path, &opts.output_path).with_context(|| {
            format!(
                "failed atomically linking {} -> {} (refusing to overwrite existing output)",
                tmp_path.display(),
                opts.output_path.display()
            )
        })?;
        let _ = fs::remove_file(&tmp_path);
        Ok(info)
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

/// Default bounded concurrent row workers for `keys rotate-gen --from <X> --to <Y>`.
pub const DEFAULT_ROTATE_GEN_CONCURRENCY: usize = 4;

/// Maximum permitted concurrent row workers for `keys rotate-gen --from <X> --to <Y>`.
pub const MAX_ROTATE_GEN_CONCURRENCY: usize = 16;

/// Defensive pagination cap for listing `<prefix>/keys/`.
const MAX_KEYS_LIST_PAGES: usize = 100;

/// Result of `lifecontext keys --store <name> rotate-gen --init-only`.
#[derive(Debug, Clone, Serialize)]
pub struct KeysRotateGenInitOutcome {
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub gen_id: u32,
    pub min_next_gen: u32,
    pub commitment: GenerationCommitment,
    pub object_key: String,
    pub etag: String,
    pub envelope_bytes: usize,
    pub recipient_count: usize,
    pub roundtrip_verified: bool,
}

impl KeysRotateGenInitOutcome {
    /// Render the exact TOML update hint for `[files.stores.<name>.encryption]`.
    pub fn render_toml_update_hint(&self) -> String {
        format!(
            "# Update [files.stores.{}.encryption] in config.toml:\n\
             # 1. Keep existing generations during migration and add the new generation:\n\
             #      {{ id = {}, commitment = \"{}\" }},\n\
             # 2. Switch active writes and advance the monotonic floor:\n\
             active_gen = {}\n\
             min_next_gen = {}\n",
            self.store_name, self.gen_id, self.commitment, self.gen_id, self.min_next_gen
        )
    }
}

/// Mint and upload the next generation key (`<prefix>/keys/gen-<Y>.age`) with strict
/// `If-None-Match: *` CAS (Playbook B Step 2).
///
/// Computes `next_id = max(config.min_next_gen, max_s3_gen + 1)` with checked `u32` arithmetic so
/// retired generation IDs are never reused and `u32::MAX` exhaustion fails closed.
pub async fn run_keys_rotate_gen_init(
    bundle: &S3StoreCliConfig,
    verify_identities: Option<&ParsedIdentities>,
) -> Result<KeysRotateGenInitOutcome> {
    if bundle.store.encryption.recipient_policy != RecipientPolicy::PqRequired {
        bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot mint new generations with `rotate-gen --init-only`",
            bundle.store_name
        );
    }
    if bundle.store.encryption.recipients.is_empty() {
        bail!(
            "store {:?} must configure at least one hybrid PQ age recipient (age1pq1...)",
            bundle.store_name
        );
    }

    let store_id = bundle.store.encryption.require_store_id()?;
    let config_min_next_gen = bundle.store.encryption.require_min_next_gen()?;

    let client = S3Client::new(&bundle.store, &bundle.credentials).with_context(|| {
        format!(
            "failed initializing S3 client for store {:?}",
            bundle.store_name
        )
    })?;

    // Paginate `<prefix>/keys/` to discover the highest generation ID ever uploaded to S3.
    let keys_prefix = format!("{}/", bundle.store.prefix.join_key("keys"));
    let mut max_s3_gen: Option<u32> = None;
    let mut cursor: Option<String> = None;
    let mut seen_tokens: HashSet<String> = HashSet::new();
    let mut pages = 0usize;
    loop {
        pages += 1;
        if pages > MAX_KEYS_LIST_PAGES {
            bail!(
                "S3 ListObjectsV2 on prefix {keys_prefix:?} exceeded {MAX_KEYS_LIST_PAGES} pages"
            );
        }
        let page = client
            .list_objects_v2(&keys_prefix, cursor.as_deref(), 100)
            .await
            .with_context(|| format!("S3 ListObjectsV2 failed on prefix {keys_prefix:?}"))?;
        for obj in page.objects {
            if let Some(rest) = obj.key.strip_prefix(&keys_prefix) {
                if let Some(num_str) = rest
                    .strip_prefix("gen-")
                    .and_then(|s| s.strip_suffix(".age"))
                {
                    let Ok(gen_id) = num_str.parse::<u32>() else {
                        bail!(
                            "non-numeric or out-of-range generation key filename {:?} under {:?}; refusing to compute next generation ID",
                            obj.key,
                            keys_prefix
                        );
                    };
                    if gen_id == 0 || rest != format!("gen-{gen_id}.age") {
                        bail!(
                            "non-canonical generation key filename {:?} under {:?} (leading zeros or gen-0 forbidden); refusing to compute next generation ID",
                            obj.key,
                            keys_prefix
                        );
                    }
                    max_s3_gen = Some(max_s3_gen.map_or(gen_id, |m| m.max(gen_id)));
                } else {
                    tracing::warn!(
                        key = %obj.key,
                        prefix = %keys_prefix,
                        "ignoring unexpected non-generation object under keys prefix during rotate-gen --init-only"
                    );
                }
            }
        }
        if page.is_truncated {
            let Some(next_tok) = page.next_continuation_token else {
                bail!(
                    "S3 ListObjectsV2 on prefix {keys_prefix:?} returned IsTruncated=true without NextContinuationToken"
                );
            };
            if next_tok.is_empty() || !seen_tokens.insert(next_tok.clone()) {
                bail!(
                    "S3 ListObjectsV2 on prefix {keys_prefix:?} returned empty or duplicate continuation token"
                );
            }
            cursor = Some(next_tok);
        } else {
            break;
        }
    }

    let s3_next = match max_s3_gen {
        Some(m) => m
            .checked_add(1)
            .context("S3 generation ID overflow: u32::MAX exhausted")?,
        None => 1u32,
    };
    let next_id = config_min_next_gen.max(s3_next);
    if next_id == 0 {
        bail!("computed next generation ID must be >= 1");
    }
    if bundle.store.encryption.generation(next_id).is_some() {
        bail!(
            "computed next generation ID {next_id} already exists in [files.stores.{}.encryption].generations; raise min_next_gen above max configured generation",
            bundle.store_name
        );
    }
    let new_min_next_gen = next_id
        .checked_add(1)
        .context("min_next_gen overflow: u32::MAX exhausted")?;

    let (envelope, kek, commitment) = GenKekEnvelope::generate(store_id, next_id)?;
    let ciphertext = encrypt_gen_kek_envelope(
        &envelope,
        &bundle.store.encryption.recipients,
        RecipientPolicy::PqRequired,
    )
    .with_context(|| format!("failed encrypting generation {next_id} KEK envelope"))?;
    drop(envelope);
    drop(kek);

    let roundtrip_verified = if let Some(identities) = verify_identities {
        let recovered =
            decrypt_gen_kek_envelope(&ciphertext, identities, store_id, next_id, &commitment)
                .context(
                    "rotate-gen --init-only round-trip decryption failed: loaded identity cannot decrypt configured recipients",
                )?;
        drop(recovered);
        true
    } else {
        false
    };

    let key = bundle.store.gen_key_object_key(next_id);
    let envelope_bytes = ciphertext.len();
    let put = put_key_envelope_create(&client, &key, Bytes::from(ciphertext), "new generation key")
        .await?;

    Ok(KeysRotateGenInitOutcome {
        store_name: bundle.store_name.clone(),
        store_id,
        gen_id: next_id,
        min_next_gen: new_min_next_gen,
        commitment,
        object_key: key,
        etag: put.etag,
        envelope_bytes,
        recipient_count: bundle.store.encryption.recipients.len(),
        roundtrip_verified,
    })
}

/// Summary report returned by `lifecontext keys --store <name> drain-uploads`.
#[derive(Debug, Clone, Serialize)]
pub struct DrainUploadsReport {
    pub store_name: String,
    pub store_id: String,
    pub gen_filter: Option<u32>,
    pub inspected: u64,
    pub reconciled_published: u64,
    pub aborted: u64,
    pub skipped_terminal: u64,
    pub s3_aborted_mpus: u64,
    pub s3_deleted_objects: u64,
    pub s3_cleanup_errors: u64,
    pub remaining_non_terminal: u64,
}

enum PostDrainS3Action {
    None,
    AbortMultipart {
        s3_key: String,
        s3_upload_id: String,
    },
    DeleteObject {
        s3_key: String,
    },
    AbortAndDeleteObject {
        s3_key: String,
        s3_upload_id: Option<String>,
    },
}

/// Drain and abort all non-terminal `mcp.blob_uploads` rows scoped by `store_id` (and optional
/// `gen_filter`), reconciling any `object_committed` sessions via `mcp.check_file_published` under
/// the exact Phase 2 per-`file_id` transaction advisory lock.
///
/// Automates both Playbook B Barrier Step 2 (`--gen <X>`) and Restore Runbook Step 5 (`--all-gens`).
pub async fn run_keys_drain_uploads(
    bundle: &S3StoreCliConfig,
    pool: &PgPool,
    gen_filter: Option<u32>,
) -> Result<DrainUploadsReport> {
    if let Some(0) = gen_filter {
        bail!("--gen must be >= 1");
    }

    let current_user: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(pool)
        .await
        .context("failed checking PostgreSQL current_user for drain-uploads")?;
    if current_user != "context" {
        bail!(
            "keys drain-uploads MUST connect as PostgreSQL owner role `context` (connected as `{current_user}`)"
        );
    }

    let store_id = bundle.store.encryption.require_store_id()?;
    let client = S3Client::new(&bundle.store, &bundle.credentials).with_context(|| {
        format!(
            "failed initializing S3 client for store {:?}",
            bundle.store_name
        )
    })?;

    let rows = if let Some(gen_id) = gen_filter {
        sqlx::query(
            "SELECT id, file_id
             FROM mcp.blob_uploads
             WHERE store_id = $1
               AND gen_id = $2
               AND status NOT IN ('published', 'aborted')
             ORDER BY created_at ASC, id ASC",
        )
        .bind(store_id.as_uuid())
        .bind(i64::from(gen_id))
        .fetch_all(pool)
        .await
        .context("failed querying non-terminal mcp.blob_uploads rows for drain-uploads")?
    } else {
        sqlx::query(
            "SELECT id, file_id
             FROM mcp.blob_uploads
             WHERE store_id = $1
               AND status NOT IN ('published', 'aborted')
             ORDER BY created_at ASC, id ASC",
        )
        .bind(store_id.as_uuid())
        .fetch_all(pool)
        .await
        .context("failed querying non-terminal mcp.blob_uploads rows for drain-uploads")?
    };

    let mut inspected = 0u64;
    let mut reconciled_published = 0u64;
    let mut aborted = 0u64;
    let mut skipped_terminal = 0u64;
    let mut s3_aborted_mpus = 0u64;
    let mut s3_deleted_objects = 0u64;
    let mut s3_cleanup_errors = 0u64;

    for row in rows {
        inspected = inspected.saturating_add(1);
        let upload_id: Uuid = row.get("id");
        let file_id: Uuid = row.get("file_id");

        let mut tx = pool
            .begin()
            .await
            .context("failed starting drain-uploads transaction")?;
        sqlx::query(
            "SELECT pg_advisory_xact_lock(
               hashtextextended('lifecontext:blob_upload:' || $1::text, 0)
             )",
        )
        .bind(file_id.to_string())
        .execute(&mut *tx)
        .await
        .context("failed acquiring drain-uploads advisory lock")?;

        let locked = sqlx::query(
            "SELECT store_name, blob_id, s3_key, s3_upload_id, s3_etag,
                    next_part_number, total_parts, status
             FROM mcp.blob_uploads
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(upload_id)
        .fetch_optional(&mut *tx)
        .await
        .context("failed re-reading mcp.blob_uploads row under advisory lock")?;

        let Some(locked) = locked else {
            tx.commit().await?;
            skipped_terminal = skipped_terminal.saturating_add(1);
            continue;
        };

        let status: String = locked.get("status");
        let row_store_name: String = locked.get("store_name");
        let row_blob_id: Uuid = locked.get("blob_id");
        let s3_key: String = locked.get("s3_key");
        let s3_upload_id: Option<String> = locked.get("s3_upload_id");
        let s3_etag: Option<String> = locked.get("s3_etag");
        let next_part_number: i32 = locked.get("next_part_number");
        let total_parts: i32 = locked.get("total_parts");

        let s3_action = match status.as_str() {
            "published" | "aborted" => {
                skipped_terminal = skipped_terminal.saturating_add(1);
                PostDrainS3Action::None
            }
            "object_committed" | "completing" | "abort_requested" => {
                // Reconcile against `vault.files` under the advisory lock for ALL states that
                // could have completed S3 assembly or published a row (matching Phase 2 sweeper).
                let expected_uri = format!("store:{row_store_name}/v1/{row_blob_id}");
                let is_published: bool =
                    sqlx::query_scalar("SELECT mcp.check_file_published($1, $2)")
                        .bind(file_id)
                        .bind(&expected_uri)
                        .fetch_one(&mut *tx)
                        .await
                        .context("failed calling mcp.check_file_published during drain-uploads")?;
                if is_published {
                    sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'published',
                             encrypted_dek = NULL,
                             in_flight_part = NULL,
                             in_flight_attempt_id = NULL,
                             in_flight_until = NULL,
                             updated_at = now()
                         WHERE id = $1",
                    )
                    .bind(upload_id)
                    .execute(&mut *tx)
                    .await
                    .context("failed marking reconciled upload as published")?;
                    reconciled_published = reconciled_published.saturating_add(1);
                    PostDrainS3Action::None
                } else {
                    sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'aborted',
                             encrypted_dek = NULL,
                             in_flight_part = NULL,
                             in_flight_attempt_id = NULL,
                             in_flight_until = NULL,
                             updated_at = now()
                         WHERE id = $1",
                    )
                    .bind(upload_id)
                    .execute(&mut *tx)
                    .await
                    .context("failed marking unpublished upload as aborted")?;
                    aborted = aborted.saturating_add(1);
                    if status == "object_committed" {
                        PostDrainS3Action::DeleteObject { s3_key }
                    } else if s3_etag.is_some() || next_part_number > total_parts {
                        PostDrainS3Action::AbortAndDeleteObject {
                            s3_key,
                            s3_upload_id,
                        }
                    } else {
                        match s3_upload_id {
                            Some(uid) => PostDrainS3Action::AbortMultipart {
                                s3_key,
                                s3_upload_id: uid,
                            },
                            None => PostDrainS3Action::None,
                        }
                    }
                }
            }
            "initializing" | "open" => {
                sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'aborted',
                         encrypted_dek = NULL,
                         in_flight_part = NULL,
                         in_flight_attempt_id = NULL,
                         in_flight_until = NULL,
                         updated_at = now()
                     WHERE id = $1",
                )
                .bind(upload_id)
                .execute(&mut *tx)
                .await
                .context("failed aborting non-terminal upload row")?;
                aborted = aborted.saturating_add(1);
                match s3_upload_id {
                    Some(uid) => PostDrainS3Action::AbortMultipart {
                        s3_key,
                        s3_upload_id: uid,
                    },
                    None => PostDrainS3Action::None,
                }
            }
            other => {
                bail!("unexpected mcp.blob_uploads status {other:?} on row {upload_id}");
            }
        };

        tx.commit()
            .await
            .context("failed committing drain-uploads transaction")?;

        match s3_action {
            PostDrainS3Action::None => {}
            PostDrainS3Action::AbortMultipart {
                s3_key,
                s3_upload_id,
            } => match client.abort_multipart_upload(&s3_key, &s3_upload_id).await {
                Ok(()) => s3_aborted_mpus = s3_aborted_mpus.saturating_add(1),
                Err(err) => {
                    s3_cleanup_errors = s3_cleanup_errors.saturating_add(1);
                    tracing::warn!(
                        upload_id = %upload_id,
                        key = %s3_key,
                        error = %err,
                        "best-effort AbortMultipartUpload failed during drain-uploads"
                    );
                }
            },
            PostDrainS3Action::DeleteObject { s3_key } => {
                match client.delete_object(&s3_key).await {
                    Ok(()) => s3_deleted_objects = s3_deleted_objects.saturating_add(1),
                    Err(err) => {
                        s3_cleanup_errors = s3_cleanup_errors.saturating_add(1);
                        tracing::warn!(
                            upload_id = %upload_id,
                            key = %s3_key,
                            error = %err,
                            "best-effort DeleteObject failed during drain-uploads"
                        );
                    }
                }
            }
            PostDrainS3Action::AbortAndDeleteObject {
                s3_key,
                s3_upload_id,
            } => {
                if let Some(uid) = s3_upload_id {
                    match client.abort_multipart_upload(&s3_key, &uid).await {
                        Ok(()) => s3_aborted_mpus = s3_aborted_mpus.saturating_add(1),
                        Err(err) => {
                            s3_cleanup_errors = s3_cleanup_errors.saturating_add(1);
                            tracing::warn!(
                                upload_id = %upload_id,
                                key = %s3_key,
                                error = %err,
                                "best-effort AbortMultipartUpload failed during drain-uploads"
                            );
                        }
                    }
                }
                match client.delete_object(&s3_key).await {
                    Ok(()) => s3_deleted_objects = s3_deleted_objects.saturating_add(1),
                    Err(err) => {
                        s3_cleanup_errors = s3_cleanup_errors.saturating_add(1);
                        tracing::warn!(
                            upload_id = %upload_id,
                            key = %s3_key,
                            error = %err,
                            "best-effort DeleteObject failed during drain-uploads"
                        );
                    }
                }
            }
        }
    }

    let remaining_i64: i64 = if let Some(gen_id) = gen_filter {
        sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM mcp.blob_uploads
             WHERE store_id = $1
               AND gen_id = $2
               AND status NOT IN ('published', 'aborted')",
        )
        .bind(store_id.as_uuid())
        .bind(i64::from(gen_id))
        .fetch_one(pool)
        .await
        .context("failed re-counting remaining non-terminal uploads")?
    } else {
        sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM mcp.blob_uploads
             WHERE store_id = $1
               AND status NOT IN ('published', 'aborted')",
        )
        .bind(store_id.as_uuid())
        .fetch_one(pool)
        .await
        .context("failed re-counting remaining non-terminal uploads")?
    };

    Ok(DrainUploadsReport {
        store_name: bundle.store_name.to_string(),
        store_id: store_id.to_string(),
        gen_filter,
        inspected,
        reconciled_published,
        aborted,
        skipped_terminal,
        s3_aborted_mpus,
        s3_deleted_objects,
        s3_cleanup_errors,
        remaining_non_terminal: remaining_i64.max(0) as u64,
    })
}

/// Options for `lifecontext keys --store <name> rotate-gen --from <X> --to <Y>`.
#[derive(Debug, Clone)]
pub struct RotateGenReencryptOptions {
    pub from_gen: u32,
    pub to_gen: u32,
    pub concurrency: usize,
    pub dry_run: bool,
}

/// Per-file failure captured during `keys rotate-gen --from <X> --to <Y>`.
#[derive(Debug, Clone, Serialize)]
pub struct RotateGenFailure {
    pub file_id: Uuid,
    pub external_uri: String,
    pub error: String,
}

/// Summary report returned by `lifecontext keys --store <name> rotate-gen --from <X> --to <Y>`.
#[derive(Debug, Clone, Serialize)]
pub struct RotateGenReencryptReport {
    pub store_name: String,
    pub store_id: String,
    pub from_gen: u32,
    pub to_gen: u32,
    pub dry_run: bool,
    pub scanned: u64,
    pub matched_from_gen: u64,
    pub reencrypted: u64,
    pub skipped_other_gen: u64,
    pub skipped_concurrent_change: u64,
    pub failed: u64,
    pub bytes_reencrypted: u64,
    pub failures: Vec<RotateGenFailure>,
}

struct RotateGenCandidate {
    file_id: Uuid,
    external_uri: String,
    external_size_bytes: Option<i64>,
    checksum: String,
}

enum RotateGenRowOutcome {
    SkippedOtherGen,
    DryRunMatched,
    Reencrypted { bytes: u64 },
    SkippedConcurrentChange,
    Failed(RotateGenFailure),
}

/// Crash-resumable leak-response re-encryption off `opts.from_gen` onto `opts.to_gen` across ALL
/// `vault.files` rows (active AND soft-archived) in `s3_store` (Playbook B Barrier Step 3).
///
/// Enforces:
/// 1. `current_user == "context"`, `from_gen != to_gen`, `recipient_policy == PqRequired`.
/// 2. Barrier Step 1: `active_gen != from_gen`, and both `from_gen` and `to_gen` are loaded.
/// 3. Barrier Step 2: zero non-terminal `mcp.blob_uploads` rows remain for `(store_id, from_gen)`.
/// 4. Fresh `BlobId` + fresh `per_blob_dek` per re-encrypted row; never deletes old `from_gen` S3 objects.
pub async fn run_keys_rotate_gen_reencrypt(
    s3_store: &S3BlobStore,
    pool: &PgPool,
    opts: RotateGenReencryptOptions,
) -> Result<RotateGenReencryptReport> {
    if opts.from_gen == 0 || opts.to_gen == 0 {
        bail!("--from and --to generation IDs must be >= 1");
    }
    if opts.from_gen == opts.to_gen {
        bail!(
            "--from ({}) and --to ({}) must specify distinct generation IDs",
            opts.from_gen,
            opts.to_gen
        );
    }
    if opts.concurrency == 0 || opts.concurrency > MAX_ROTATE_GEN_CONCURRENCY {
        bail!(
            "--concurrency ({}) must be between 1 and {MAX_ROTATE_GEN_CONCURRENCY}",
            opts.concurrency
        );
    }
    if s3_store.store_config().encryption.recipient_policy != RecipientPolicy::PqRequired {
        bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot re-encrypt blobs",
            s3_store.store_name()
        );
    }

    let runtime = s3_store.key_runtime();
    if runtime.active_gen() == opts.from_gen {
        bail!(
            "Barrier Step 1 guard: refusing to re-encrypt off generation {} while active_gen still points to {}; switch active_gen to {} and restart the server first",
            opts.from_gen,
            opts.from_gen,
            opts.to_gen
        );
    }
    if runtime.active_gen() != opts.to_gen {
        bail!(
            "Barrier Step 1 guard: target generation --to {} must equal active_gen ({}) in store {:?} so blobs are never re-encrypted onto a non-active generation",
            opts.to_gen,
            runtime.active_gen(),
            s3_store.store_name()
        );
    }
    if !runtime.contains_gen(opts.from_gen) {
        bail!(
            "source generation {} is not loaded in store {:?} (check [files.stores.{}.encryption].generations)",
            opts.from_gen,
            s3_store.store_name(),
            s3_store.store_name()
        );
    }
    if !runtime.contains_gen(opts.to_gen) {
        bail!(
            "target generation {} is not loaded in store {:?} (check [files.stores.{}.encryption].generations)",
            opts.to_gen,
            s3_store.store_name(),
            s3_store.store_name()
        );
    }

    let current_user: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(pool)
        .await
        .context("failed checking PostgreSQL current_user for rotate-gen")?;
    if current_user != "context" {
        bail!(
            "keys rotate-gen MUST connect as PostgreSQL owner role `context` (connected as `{current_user}`)"
        );
    }

    let store_name = s3_store.store_name().as_str();
    let store_id = runtime.store_id();

    // Barrier Step 2 guard: zero non-terminal uploads may remain pinned to `(store_id, from_gen)`.
    let non_terminal_uploads: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM mcp.blob_uploads
         WHERE store_id = $1
           AND gen_id = $2
           AND status NOT IN ('published', 'aborted')",
    )
    .bind(store_id.as_uuid())
    .bind(i64::from(opts.from_gen))
    .fetch_one(pool)
    .await
    .context("failed checking non-terminal mcp.blob_uploads for rotate-gen Barrier Step 2")?;
    if non_terminal_uploads > 0 {
        bail!(
            "Barrier Step 2 guard: {non_terminal_uploads} non-terminal upload session(s) remain pinned to store {store_name:?} generation {}; run `lifecontext keys --store {store_name} drain-uploads --gen {}` first",
            opts.from_gen,
            opts.from_gen
        );
    }

    let uri_prefix = format!("store:{store_name}/v1/");
    let raw_rows = sqlx::query(
        "SELECT id, external_uri, external_size_bytes, checksum
         FROM vault.files
         WHERE external_uri IS NOT NULL
           AND starts_with(external_uri, $1)
         ORDER BY created_at ASC, id ASC",
    )
    .bind(&uri_prefix)
    .fetch_all(pool)
    .await
    .context("failed querying vault.files for rotate-gen")?;

    let candidates: Vec<RotateGenCandidate> = raw_rows
        .into_iter()
        .map(|row| RotateGenCandidate {
            file_id: row.get("id"),
            external_uri: row.get("external_uri"),
            external_size_bytes: row.get("external_size_bytes"),
            checksum: row.get("checksum"),
        })
        .collect();

    let scanned = candidates.len() as u64;
    let from_gen = opts.from_gen;
    let to_gen = opts.to_gen;
    let dry_run = opts.dry_run;

    let outcomes: Vec<RotateGenRowOutcome> = stream::iter(candidates)
        .map(|cand| async move {
            rotate_gen_one_row(s3_store, pool, cand, from_gen, to_gen, dry_run).await
        })
        .buffer_unordered(opts.concurrency)
        .collect()
        .await;

    let mut matched_from_gen = 0u64;
    let mut reencrypted = 0u64;
    let mut skipped_other_gen = 0u64;
    let mut skipped_concurrent_change = 0u64;
    let mut failed = 0u64;
    let mut bytes_reencrypted = 0u64;
    let mut failures = Vec::new();

    for outcome in outcomes {
        match outcome {
            RotateGenRowOutcome::SkippedOtherGen => {
                skipped_other_gen = skipped_other_gen.saturating_add(1);
            }
            RotateGenRowOutcome::DryRunMatched => {
                matched_from_gen = matched_from_gen.saturating_add(1);
            }
            RotateGenRowOutcome::Reencrypted { bytes } => {
                matched_from_gen = matched_from_gen.saturating_add(1);
                reencrypted = reencrypted.saturating_add(1);
                bytes_reencrypted = bytes_reencrypted.saturating_add(bytes);
            }
            RotateGenRowOutcome::SkippedConcurrentChange => {
                matched_from_gen = matched_from_gen.saturating_add(1);
                skipped_concurrent_change = skipped_concurrent_change.saturating_add(1);
            }
            RotateGenRowOutcome::Failed(f) => {
                failed = failed.saturating_add(1);
                failures.push(f);
            }
        }
    }
    failures.sort_by_key(|f| f.file_id);

    Ok(RotateGenReencryptReport {
        store_name: store_name.to_string(),
        store_id: store_id.to_string(),
        from_gen,
        to_gen,
        dry_run,
        scanned,
        matched_from_gen,
        reencrypted,
        skipped_other_gen,
        skipped_concurrent_change,
        failed,
        bytes_reencrypted,
        failures,
    })
}

async fn rotate_gen_one_row(
    s3_store: &S3BlobStore,
    pool: &PgPool,
    cand: RotateGenCandidate,
    from_gen: u32,
    to_gen: u32,
    dry_run: bool,
) -> RotateGenRowOutcome {
    let file_id = cand.file_id;
    let external_uri = cand.external_uri.clone();
    match rotate_gen_one_row_inner(s3_store, pool, &cand, from_gen, to_gen, dry_run).await {
        Ok(outcome) => outcome,
        Err(err) => RotateGenRowOutcome::Failed(RotateGenFailure {
            file_id,
            external_uri,
            error: format!("{err:#}"),
        }),
    }
}

async fn rotate_gen_one_row_inner(
    s3_store: &S3BlobStore,
    pool: &PgPool,
    cand: &RotateGenCandidate,
    from_gen: u32,
    to_gen: u32,
    dry_run: bool,
) -> Result<RotateGenRowOutcome> {
    let store_name = s3_store.store_name().as_str();
    let old_ref = BlobRef::parse_uri(&cand.external_uri).with_context(|| {
        format!(
            "invalid managed blob URI {:?} on vault.files row {}",
            cand.external_uri, cand.file_id
        )
    })?;
    let blob_id = match &old_ref {
        BlobRef::StoreV1 { store, blob_id } if store.as_str() == store_name => *blob_id,
        _ => bail!(
            "URI {:?} does not belong to S3 store {store_name:?}",
            cand.external_uri
        ),
    };

    let expected_size = match cand.external_size_bytes {
        Some(v) => Some(
            u64::try_from(v)
                .with_context(|| format!("invalid negative external_size_bytes ({v})"))?,
        ),
        None => None,
    };
    let expected_sha = {
        let trimmed = cand.checksum.trim();
        if trimmed.is_empty() {
            None
        } else {
            let lower = trimmed.to_ascii_lowercase();
            if !is_valid_sha256_hex(&lower) {
                bail!("invalid non-hex vault.files.checksum {:?}", cand.checksum);
            }
            Some(lower)
        }
    };

    let footer = s3_store
        .verify_blob(blob_id, expected_size, expected_sha.as_deref(), true)
        .await
        .with_context(|| format!("EOF footer inspection failed for {}", cand.external_uri))?;
    if footer.gen_id != from_gen {
        return Ok(RotateGenRowOutcome::SkippedOtherGen);
    }
    if dry_run {
        return Ok(RotateGenRowOutcome::DryRunMatched);
    }

    let stream = s3_store
        .open_range(&old_ref, 0, None, expected_size, expected_sha.as_deref())
        .await
        .with_context(|| format!("failed opening source blob {}", cand.external_uri))?;
    let max_bytes = stream.total_size;
    let put = s3_store
        .put_with_gen(stream.reader, max_bytes, to_gen)
        .await
        .with_context(|| {
            format!("failed re-encrypting blob under generation {to_gen} for store {store_name:?}")
        })?;

    if put.size_bytes != max_bytes {
        bail!(
            "re-encrypted blob size {} != source plaintext length {max_bytes}",
            put.size_bytes
        );
    }
    if let Some(exp_size) = expected_size
        && put.size_bytes != exp_size
    {
        bail!(
            "re-encrypted blob size {} != vault.files.external_size_bytes {exp_size}",
            put.size_bytes
        );
    }
    if let Some(ref exp_sha) = expected_sha
        && put.sha256_hex != *exp_sha
    {
        bail!(
            "re-encrypted blob SHA-256 ({}) != vault.files.checksum ({exp_sha})",
            put.sha256_hex
        );
    }

    let new_uri = put.blob_ref.to_uri();
    let new_size_i64 = i64::try_from(put.size_bytes)
        .context("re-encrypted blob plaintext size exceeds PostgreSQL BIGINT max")?;

    let mut tx = pool
        .begin()
        .await
        .context("failed starting rotate-gen PostgreSQL transaction")?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await
        .context("failed setting lifecontext.actor GUC")?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'keys-rotate-gen', true)")
        .execute(&mut *tx)
        .await
        .context("failed setting lifecontext.reason GUC")?;

    let res = sqlx::query(
        "UPDATE vault.files
         SET external_uri = $1, external_size_bytes = $2
         WHERE id = $3 AND external_uri = $4",
    )
    .bind(&new_uri)
    .bind(new_size_i64)
    .bind(cand.file_id)
    .bind(&cand.external_uri)
    .execute(&mut *tx)
    .await
    .context("failed updating vault.files.external_uri during rotate-gen")?;

    tx.commit()
        .await
        .context("failed committing rotate-gen PostgreSQL transaction")?;

    if res.rows_affected() == 0 {
        Ok(RotateGenRowOutcome::SkippedConcurrentChange)
    } else {
        Ok(RotateGenRowOutcome::Reencrypted {
            bytes: put.size_bytes,
        })
    }
}

/// Options for direct S3 streaming `lifecontext recover-blob --store <name> --blob-id <uuid>`.
#[derive(Debug, Clone)]
pub struct RecoverBlobFromS3Options {
    pub blob_id: BlobId,
    pub output_path: PathBuf,
    pub identity_override: Option<PathBuf>,
}

/// Direct S3 streaming LCB2 decryptor (zero PostgreSQL dependency).
///
/// Preserves the exact same safety guarantees as [`run_recover_blob_offline`]:
/// - Refuses to overwrite an existing `--output` file before touching S3.
/// - Decrypts into a sibling `0600` temp file (`create_new(true)`), authenticates every 1 MiB
///   record plus full-span plaintext SHA-256, runs `flush()` + `sync_all()`, and atomically
///   renames into `--output` only after full verification succeeds.
/// - Removes the temp file on EVERY error path.
pub async fn run_recover_blob_from_s3(
    bundle: &S3StoreCliConfig,
    opts: &RecoverBlobFromS3Options,
) -> Result<RecoveredBlobInfo> {
    if opts.output_path.exists() {
        bail!(
            "output file {} already exists; refusing to overwrite (remove it or choose a new --output path)",
            opts.output_path.display()
        );
    }

    let allow_legacy = bundle.store.encryption.recipient_policy == RecipientPolicy::LegacyReadOnly;
    let identities_secret: SecretString = if let Some(ref path) = opts.identity_override {
        read_owner_only_identity_file_once(path, allow_legacy)?
    } else {
        bundle.identities.clone().with_context(|| {
            format!(
                "missing age private identities for store {:?} (set LIFECONTEXT_STORE_{}_IDENTITIES_FILE, LIFECONTEXT_BLOBS_IDENTITIES_FILE, or pass --identity <path>)",
                bundle.store_name,
                bundle.store_name.env_suffix()
            )
        })?
    };

    let s3_store = S3BlobStore::open(
        bundle.store_name.clone(),
        bundle.store.clone(),
        &bundle.files,
        &bundle.credentials,
        &identities_secret,
    )
    .await?;
    drop(identities_secret);

    let footer = s3_store
        .verify_blob(opts.blob_id, None, None, true)
        .await
        .with_context(|| {
            format!(
                "failed authenticating LCB2 EOF footer for blob {} in store {:?}",
                opts.blob_id, bundle.store_name
            )
        })?;

    let blob_ref = BlobRef::StoreV1 {
        store: bundle.store_name.clone(),
        blob_id: opts.blob_id,
    };
    let mut stream = s3_store
        .open_range(
            &blob_ref,
            0,
            None,
            Some(footer.plaintext_len),
            Some(&footer.plaintext_sha256_hex),
        )
        .await
        .with_context(|| {
            format!(
                "failed opening encrypted S3 blob {} in store {:?}",
                opts.blob_id, bundle.store_name
            )
        })?;

    let parent_dir = opts
        .output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let out_name = opts
        .output_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("recovered");
    let tmp_path = parent_dir.join(format!(".{out_name}.partial-{}", Uuid::now_v7()));

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.mode(0o600);
    }
    let mut tmp_file = open_opts.open(&tmp_path).with_context(|| {
        format!(
            "failed creating 0600 temporary output file {}",
            tmp_path.display()
        )
    })?;

    let res: Result<RecoveredBlobInfo> = async {
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut written = 0u64;
        loop {
            let n = stream
                .reader
                .read(&mut buf)
                .await
                .context("failed reading decrypted S3 blob stream")?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            tmp_file.write_all(&buf[..n]).with_context(|| {
                format!(
                    "failed writing recovered plaintext to {}",
                    tmp_path.display()
                )
            })?;
            written = written.saturating_add(n as u64);
        }
        if written != footer.plaintext_len {
            bail!(
                "recovered plaintext length mismatch: wrote {written} bytes, expected {}",
                footer.plaintext_len
            );
        }
        let digest_hex = encode_hex_lower(&hasher.finalize());
        if digest_hex != footer.plaintext_sha256_hex {
            bail!(
                "recovered plaintext SHA-256 mismatch: got {digest_hex}, expected {}",
                footer.plaintext_sha256_hex
            );
        }

        tmp_file
            .flush()
            .and_then(|()| tmp_file.sync_all())
            .with_context(|| {
                format!(
                    "failed flushing recovered output file {}",
                    tmp_path.display()
                )
            })?;
        drop(tmp_file);

        // Atomic no-clobber link: fails with AlreadyExists if `--output` exists or appeared
        // concurrently, eliminating any check-then-rename TOCTOU overwrite window.
        fs::hard_link(&tmp_path, &opts.output_path).with_context(|| {
            format!(
                "failed atomically linking {} -> {} (refusing to overwrite existing output)",
                tmp_path.display(),
                opts.output_path.display()
            )
        })?;
        let _ = fs::remove_file(&tmp_path);

        Ok(RecoveredBlobInfo {
            store_id: footer.store_id,
            gen_id: footer.gen_id,
            blob_id: opts.blob_id,
            plaintext_len: footer.plaintext_len,
            plaintext_sha256_hex: footer.plaintext_sha256_hex,
        })
    }
    .await;

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

/// Read an owner-only age identity file ONCE via a single file descriptor (no stat/read TOCTOU),
/// enforcing Unix mode `0600`/`0400`, the 64 KiB cap, and valid age identity syntax.
fn read_owner_only_identity_file_once(
    path: &Path,
    allow_legacy_classical: bool,
) -> Result<SecretString> {
    const MAX_IDENTITY_FILE_BYTES: u64 = 64 * 1024;
    let file = File::open(path)
        .with_context(|| format!("failed opening override --identity file {}", path.display()))?;
    let meta = file.metadata().with_context(|| {
        format!(
            "failed statting override --identity file {}",
            path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "override --identity file {} has mode {:04o}; expected 0600 or 0400 (no group/world permissions)",
                path.display(),
                mode
            );
        }
    }
    if meta.len() > MAX_IDENTITY_FILE_BYTES {
        bail!(
            "override --identity file {} exceeds maximum size of {MAX_IDENTITY_FILE_BYTES} bytes",
            path.display()
        );
    }
    let mut raw = Zeroizing::new(String::new());
    file.take(MAX_IDENTITY_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .with_context(|| format!("failed reading override --identity file {}", path.display()))?;
    if raw.len() as u64 > MAX_IDENTITY_FILE_BYTES {
        bail!(
            "override --identity file {} exceeds maximum size of {MAX_IDENTITY_FILE_BYTES} bytes",
            path.display()
        );
    }
    let _parsed = ParsedIdentities::parse(&raw, allow_legacy_classical)
        .with_context(|| format!("failed parsing override --identity file {}", path.display()))?;
    Ok(SecretString::from(raw.to_string()))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use lifecontext_core::config::Config;
    use lifecontext_core::validated::{AgeRecipient, StoreId, StoreName};
    use lifecontext_files::{
        GenKekEnvelope, MockS3Server, ParsedIdentities, encrypt_gen_kek_envelope,
        encrypt_lcb2_bytes,
    };

    use super::*;

    #[test]
    fn recover_blob_offline_refuses_existing_output_and_writes_0600_atomically() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("lc-recover-unit-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir)?;

        let id = age::pq::Identity::generate();
        let rec = AgeRecipient::try_new(id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let blob_id = BlobId::now_v7();
        let (env, kek, _commit) = GenKekEnvelope::generate(store_id, 1)?;
        let key_ct = encrypt_gen_kek_envelope(&env, &[rec], RecipientPolicy::PqRequired)?;

        let plaintext = b"offline disaster recovery test payload 0123456789";
        let (blob_ct, _sha) = encrypt_lcb2_bytes(plaintext, store_id, 1, &kek, blob_id)?;

        let key_file = dir.join("gen-1.age");
        let id_file = dir.join("recovery.key");
        let input_file = dir.join("blob.lcb2");
        let output_file = dir.join("recovered.bin");
        fs::write(&key_file, &key_ct)?;
        fs::write(&id_file, id.to_string().expose_secret())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&id_file, fs::Permissions::from_mode(0o600))?;
        }
        fs::write(&input_file, &blob_ct)?;

        // 1. `--output == --input` MUST fail and preserve `--input` untouched!
        let same_err = run_recover_blob_offline(&RecoverBlobOfflineOptions {
            key_file: key_file.clone(),
            identity_file: id_file.clone(),
            store_id,
            blob_id,
            input_path: input_file.clone(),
            output_path: input_file.clone(),
        });
        assert!(same_err.is_err());
        assert_eq!(fs::read(&input_file)?, blob_ct);

        // 2. Corrupted blob fails AND leaves zero partial/output files behind!
        let bad_input = dir.join("bad.lcb2");
        let mut bad_ct = blob_ct.clone();
        bad_ct[5] ^= 0xFF;
        fs::write(&bad_input, &bad_ct)?;
        let bad_res = run_recover_blob_offline(&RecoverBlobOfflineOptions {
            key_file: key_file.clone(),
            identity_file: id_file.clone(),
            store_id,
            blob_id,
            input_path: bad_input,
            output_path: output_file.clone(),
        });
        assert!(bad_res.is_err());
        assert!(!output_file.exists());
        let leftover_partials: Vec<_> = fs::read_dir(&dir)?
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".partial-"))
            .collect();
        assert!(leftover_partials.is_empty());

        // 3. Valid recovery writes exact plaintext with mode 0600 on Unix!
        let info = run_recover_blob_offline(&RecoverBlobOfflineOptions {
            key_file,
            identity_file: id_file,
            store_id,
            blob_id,
            input_path: input_file,
            output_path: output_file.clone(),
        })?;
        assert_eq!(info.plaintext_len, plaintext.len() as u64);
        assert_eq!(fs::read(&output_file)?, plaintext);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&output_file)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "recovered plaintext must have mode 0600");
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn keys_rewrap_roundtrip_check_blocks_wrong_recipient_and_escape_hatch_allows()
    -> Result<()> {
        let mock = MockS3Server::start("rewrap-check-bucket").await?;
        let store_name = StoreName::parse_strict("myb2")?;

        let id1 = age::pq::Identity::generate();
        let id_unrelated = age::pq::Identity::generate();
        let pub1 = id1.to_public().to_string();
        let pub_unrelated = id_unrelated.to_public().to_string();

        let bootstrap_toml = format!(
            r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{ep}"
region = "us-east-1"
bucket = "{bkt}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pub1}"]
"#,
            ep = mock.endpoint(),
            bkt = mock.bucket(),
        );
        let bootstrap = Config::from_toml_for_keys_init_with_env(
            &bootstrap_toml,
            &store_name,
            |v| match v {
                "LIFECONTEXT_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
                "LIFECONTEXT_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let parsed_id1 = ParsedIdentities::parse(id1.to_string().expose_secret(), false)?;
        let init = run_keys_init(&bootstrap, Some(&parsed_id1), false).await?;

        // `keys init` refuses when store_id/generations already pinned unless `--force`
        let already_pinned_toml = format!(
            r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{ep}"
region = "us-east-1"
bucket = "{bkt}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commit}" }}]
recipients = ["{pub_unrelated}"]
"#,
            ep = mock.endpoint(),
            bkt = mock.bucket(),
            sid = init.store_id,
            commit = init.commitment,
        );
        let pinned_boot = Config::from_toml_for_keys_init_with_env(
            &already_pinned_toml,
            &store_name,
            |v| match v {
                "LIFECONTEXT_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
                "LIFECONTEXT_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        assert!(
            run_keys_init(&pinned_boot, Some(&parsed_id1), false)
                .await
                .is_err(),
            "keys init without --force must refuse when store_id/generations already set"
        );

        // `keys rewrap` to `pub_unrelated` while holding ONLY `id1`:
        // - default (`skip_roundtrip_check = false`) MUST FAIL BEFORE PUT (preserving gen-1.age intact!)
        let cli_bundle = Config::from_toml_for_cli_with_env(
            &already_pinned_toml,
            &store_name,
            |v| match v {
                "LIFECONTEXT_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
                "LIFECONTEXT_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
                "LIFECONTEXT_STORE_MYB2_IDENTITIES" => {
                    Some(id1.to_string().expose_secret().to_string())
                }
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let before_bytes = mock
            .get_raw_object("prod/keys/gen-1.age")
            .context("missing gen-1.age")?;
        assert!(
            run_keys_rewrap(&cli_bundle, None, None, false)
                .await
                .is_err(),
            "rewrap must fail closed when loaded identities cannot decrypt new recipients"
        );
        assert_eq!(
            mock.get_raw_object("prod/keys/gen-1.age").as_deref(),
            Some(before_bytes.as_slice()),
            "failed roundtrip check must not overwrite S3 gen-1.age"
        );

        // With `--skip-roundtrip-check` escape hatch, rewrap succeeds and `id_unrelated` can open it.
        let out = run_keys_rewrap(&cli_bundle, None, None, true).await?;
        assert_eq!(out.rewrapped.len(), 1);
        let parsed_unrelated =
            ParsedIdentities::parse(id_unrelated.to_string().expose_secret(), false)?;
        let after_bytes = mock
            .get_raw_object("prod/keys/gen-1.age")
            .context("missing rewrapped gen-1.age")?;
        let recovered = decrypt_gen_kek_envelope(
            &after_bytes,
            &parsed_unrelated,
            init.store_id,
            1,
            &init.commitment,
        )?;
        drop(recovered);
        Ok(())
    }

    #[tokio::test]
    async fn keys_rotate_gen_init_honors_min_next_gen_and_rejects_noncanonical_key_names()
    -> Result<()> {
        let mock = MockS3Server::start("rotate-init-bucket").await?;
        let store_name = StoreName::parse_strict("myb2")?;

        let id1 = age::pq::Identity::generate();
        let pub1 = id1.to_public().to_string();
        let parsed_id1 = ParsedIdentities::parse(id1.to_string().expose_secret(), false)?;

        // Seed gen-1.age via keys init
        let boot_toml = format!(
            r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{ep}"
region = "us-east-1"
bucket = "{bkt}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pub1}"]
"#,
            ep = mock.endpoint(),
            bkt = mock.bucket(),
        );
        let boot = Config::from_toml_for_keys_init_with_env(
            &boot_toml,
            &store_name,
            |v| match v {
                "LIFECONTEXT_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
                "LIFECONTEXT_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let init = run_keys_init(&boot, Some(&parsed_id1), false).await?;

        // Put a higher retired key `gen-4.age` in S3 AND set `min_next_gen = 3` in config ->
        // next_id MUST be max(3, 4 + 1) = 5, new min_next_gen = 6!
        mock.put_raw_object("prod/keys/gen-4.age", b"retired-placeholder".to_vec());
        let strict_toml = format!(
            r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{ep}"
region = "us-east-1"
bucket = "{bkt}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 3
generations = [{{ id = 1, commitment = "{commit}" }}]
recipients = ["{pub1}"]
"#,
            ep = mock.endpoint(),
            bkt = mock.bucket(),
            sid = init.store_id,
            commit = init.commitment,
        );
        let bundle = Config::from_toml_for_cli_with_env(
            &strict_toml,
            &store_name,
            |v| match v {
                "LIFECONTEXT_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
                "LIFECONTEXT_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let out = run_keys_rotate_gen_init(&bundle, Some(&parsed_id1)).await?;
        assert_eq!(out.gen_id, 5);
        assert_eq!(out.min_next_gen, 6);
        assert_eq!(out.object_key, "prod/keys/gen-5.age");
        assert!(out.roundtrip_verified);
        let hint = out.render_toml_update_hint();
        assert!(hint.contains("active_gen = 5"));
        assert!(hint.contains("min_next_gen = 6"));
        assert!(hint.contains(out.commitment.as_str()));

        // Non-canonical leading-zero key `gen-07.age` MUST fail closed!
        mock.put_raw_object("prod/keys/gen-07.age", b"ambiguous".to_vec());
        assert!(
            run_keys_rotate_gen_init(&bundle, Some(&parsed_id1))
                .await
                .is_err(),
            "non-canonical gen-07.age must fail closed"
        );
        Ok(())
    }

    #[tokio::test]
    async fn recover_blob_from_s3_streams_verifies_0600_and_refuses_clobber() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("lc-recover-s3-unit-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir)?;

        let mock = MockS3Server::start("recover-s3-unit").await?;
        let store_name = StoreName::parse_strict("myb2")?;
        let id1 = age::pq::Identity::generate();
        let pub1 = id1.to_public().to_string();
        let id1_str = id1.to_string().expose_secret().to_string();
        let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;

        let boot_toml = format!(
            r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{ep}"
region = "us-east-1"
bucket = "{bkt}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pub1}"]
"#,
            ep = mock.endpoint(),
            bkt = mock.bucket(),
        );
        let boot = Config::from_toml_for_keys_init_with_env(
            &boot_toml,
            &store_name,
            |v| match v {
                "LIFECONTEXT_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
                "LIFECONTEXT_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let init = run_keys_init(&boot, Some(&parsed_id1), false).await?;

        let strict_toml = format!(
            r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{ep}"
region = "us-east-1"
bucket = "{bkt}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commit}" }}]
recipients = ["{pub1}"]
"#,
            ep = mock.endpoint(),
            bkt = mock.bucket(),
            sid = init.store_id,
            commit = init.commitment,
        );
        let bundle = Config::from_toml_for_cli_with_env(
            &strict_toml,
            &store_name,
            |v| match v {
                "LIFECONTEXT_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
                "LIFECONTEXT_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
                "LIFECONTEXT_STORE_MYB2_IDENTITIES" => Some(id1_str.clone()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;

        let s3_store = S3BlobStore::open(
            bundle.store_name.clone(),
            bundle.store.clone(),
            &bundle.files,
            &bundle.credentials,
            &SecretString::from(id1_str),
        )
        .await?;
        let payload = b"direct S3 streaming recovery unit payload 0123456789abcdef".to_vec();
        let put = s3_store
            .put(Box::pin(std::io::Cursor::new(payload.clone())), 1024 * 1024)
            .await?;
        let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
            bail!("expected StoreV1");
        };

        let out_path = dir.join("recovered-s3.bin");
        let info = run_recover_blob_from_s3(
            &bundle,
            &RecoverBlobFromS3Options {
                blob_id,
                output_path: out_path.clone(),
                identity_override: None,
            },
        )
        .await?;
        assert_eq!(info.store_id, init.store_id);
        assert_eq!(info.gen_id, 1);
        assert_eq!(info.blob_id, blob_id);
        assert_eq!(info.plaintext_len, payload.len() as u64);
        assert_eq!(info.plaintext_sha256_hex, put.sha256_hex);
        assert_eq!(fs::read(&out_path)?, payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&out_path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Refuses to overwrite existing output path!
        assert!(
            run_recover_blob_from_s3(
                &bundle,
                &RecoverBlobFromS3Options {
                    blob_id,
                    output_path: out_path,
                    identity_override: None,
                },
            )
            .await
            .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn auto_fallback_on_501_supports_b2_lifecycle_with_head_guards() -> Result<()> {
        let mock = crate::files::mock_s3::MockS3Server::start("b2-cli-test").await?;
        mock.set_reject_conditional_put(true);
        let store_name = StoreName::try_new("myb2")?;

        let id1 = age::pq::Identity::generate();
        let pub1 = id1.to_public().to_string();
        let id1_str = id1.to_string().expose_secret().to_string();
        let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;

        let id2 = age::pq::Identity::generate();
        let pub2 = id2.to_public().to_string();
        let id2_str = id2.to_string().expose_secret().to_string();
        let both_ids = ParsedIdentities::parse(&format!("{id1_str}\n{id2_str}"), false)?;

        // 1. Zero-config: keys init automatically falls back on 501 and refuses duplicate overwrite.
        let boot_toml = format!(
            r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{ep}"
region = "us-east-005"
bucket = "{bkt}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pub1}"]
"#,
            ep = mock.endpoint(),
            bkt = mock.bucket(),
        );
        let boot = Config::from_toml_for_keys_init_with_env(
            &boot_toml,
            &store_name,
            |v| match v {
                "LIFECONTEXT_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
                "LIFECONTEXT_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let init = run_keys_init(&boot, Some(&parsed_id1), false).await?;
        assert_eq!(init.gen_id, 1);

        let dup_err = run_keys_init(&boot, Some(&parsed_id1), false)
            .await
            .err()
            .context("second keys init must refuse to overwrite existing gen-1.age")?;
        assert!(format!("{dup_err:#}").contains("already exists"));

        // 2. keys rewrap automatically falls back on 501 and rotates recipients cleanly.
        let strict_toml = format!(
            r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{ep}"
region = "us-east-005"
bucket = "{bkt}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commit}" }}]
recipients = ["{pub2}"]
"#,
            ep = mock.endpoint(),
            bkt = mock.bucket(),
            sid = init.store_id,
            commit = init.commitment,
        );
        let bundle = Config::from_toml_for_cli_with_env(
            &strict_toml,
            &store_name,
            |v| match v {
                "LIFECONTEXT_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
                "LIFECONTEXT_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
                "LIFECONTEXT_STORE_MYB2_IDENTITIES" => Some(format!("{id1_str}\n{id2_str}")),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let rewrap = run_keys_rewrap_with_parsed_identities(&bundle, None, both_ids, false).await?;
        assert_eq!(rewrap.rewrapped.len(), 1);
        assert_ne!(rewrap.rewrapped[0].old_etag, rewrap.rewrapped[0].new_etag);

        // 3. rotate-gen --init-only automatically falls back on 501 and refuses duplicates.
        let parsed_id2 = ParsedIdentities::parse(&id2_str, false)?;
        let rot = run_keys_rotate_gen_init(&bundle, Some(&parsed_id2)).await?;
        assert_eq!(rot.gen_id, 2);
        assert_eq!(rot.min_next_gen, 3);

        let client = S3Client::new(&bundle.store, &bundle.credentials)?;
        assert!(
            put_key_envelope_create(
                &client,
                &rot.object_key,
                Bytes::from_static(b"overwrite"),
                "new generation key",
            )
            .await
            .is_err()
        );
        assert!(
            put_key_envelope_replace(
                &client,
                &init.object_key,
                Bytes::from_static(b"stale"),
                "\"stale-etag-mismatch\"",
                1,
            )
            .await
            .is_err()
        );

        Ok(())
    }
}
