use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use axum::body::Bytes;
use secrecy::ExposeSecret as _;
use serde::Serialize;
use sqlx::{PgPool, Row as _};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{RecipientPolicy, S3StoreBootstrapConfig, S3StoreCliConfig};
use crate::files::{
    GenKekEnvelope, MAX_GEN_ENVELOPE_BYTES, ParsedIdentities, PutCondition, RecoveredBlobInfo,
    S3BlobStore, S3Client, decrypt_gen_kek_envelope, decrypt_gen_kek_envelope_unpinned,
    decrypt_lcb2_reader_to_writer, encrypt_gen_kek_envelope,
};
use crate::types::BlobRef;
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
    let put = client
        .put_object(
            &key,
            Bytes::from(ciphertext),
            Some("application/octet-stream"),
            PutCondition::IfNoneMatchStar,
        )
        .await
        .with_context(|| {
            format!(
                "failed uploading initial generation key {key:?} with If-None-Match: * (refusing to overwrite existing key)"
            )
        })?;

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
        let put = client
            .put_object(
                &key,
                Bytes::from(new_ct),
                Some("application/octet-stream"),
                PutCondition::IfMatch(old_etag.clone()),
            )
            .await
            .with_context(|| {
                format!(
                    "failed uploading rewrapped generation {} ({key:?}) with If-Match CAS (concurrent modification or unsupported conditional header)",
                    g.id
                )
            })?;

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
        if opts.output_path.exists() {
            bail!(
                "output file {} appeared concurrently; refusing to overwrite",
                opts.output_path.display()
            );
        }
        fs::rename(&tmp_path, &opts.output_path).with_context(|| {
            format!(
                "failed atomically renaming {} -> {}",
                tmp_path.display(),
                opts.output_path.display()
            )
        })?;
        Ok(info)
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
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
}
