use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use myctx_age_keys::AgeIdentities;
use myctx_types::{BlobId, BlobRef, StoreId};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncReadExt as _;
use uuid::Uuid;

use crate::blob_store::{BlobStore as _, encode_hex_lower};
use crate::crypto::{
    MAX_GEN_ENVELOPE_BYTES, RecoveredBlobInfo, decrypt_gen_kek_envelope_unpinned,
    decrypt_lcb2_reader_to_writer,
};
use crate::encrypted_store::EncryptedStore;
use crate::options::MaintenanceOptions;

/// `flush` + `sync_all`, atomic `hard_link`, automatic cleanup on any error or unwind).
/// RAII guard for atomic no-clobber `0600` file writes (`create_new(true)` sibling temp file,
/// `flush` + `sync_all`, atomic `hard_link`, automatic cleanup on any error or unwind).
struct AtomicNoClobberFile {
    output_path: PathBuf,
    tmp_path: PathBuf,
    file: Option<File>,
    committed: bool,
}

impl AtomicNoClobberFile {
    fn create(output_path: &Path) -> Result<Self> {
        if output_path.exists() {
            anyhow::bail!(
                "output file {} already exists; refusing to overwrite (remove it or choose a new --output path)",
                output_path.display()
            );
        }
        let parent_dir = output_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let out_name = output_path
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
        let file = open_opts.open(&tmp_path).with_context(|| {
            format!(
                "failed creating 0600 temporary output file {}",
                tmp_path.display()
            )
        })?;
        Ok(Self {
            output_path: output_path.to_path_buf(),
            tmp_path,
            file: Some(file),
            committed: false,
        })
    }

    fn file_mut(&mut self) -> Result<&mut File> {
        self.file
            .as_mut()
            .context("internal error: temporary output file already closed")
    }

    fn tmp_path(&self) -> &Path {
        &self.tmp_path
    }

    fn commit(mut self) -> Result<()> {
        if let Some(mut file) = self.file.take() {
            file.flush()
                .and_then(|()| file.sync_all())
                .with_context(|| {
                    format!(
                        "failed flushing recovered output file {}",
                        self.tmp_path.display()
                    )
                })?;
        }
        // Atomic no-clobber link: fails with AlreadyExists if `--output` exists or appeared
        // concurrently, eliminating any check-then-rename TOCTOU overwrite window.
        fs::hard_link(&self.tmp_path, &self.output_path).with_context(|| {
            format!(
                "failed atomically linking {} -> {} (refusing to overwrite existing output)",
                self.tmp_path.display(),
                self.output_path.display()
            )
        })?;
        if let Err(err) = fs::remove_file(&self.tmp_path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %err, "failed to clean up temporary path");
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for AtomicNoClobberFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.file.take();
            if let Err(err) = fs::remove_file(&self.tmp_path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(error = %err, "failed to clean up temporary path");
            }
        }
    }
}

/// Options for 100% standalone offline `myctx recover-blob`.
#[derive(Debug, Clone)]
pub struct RecoverBlobOfflineOptions {
    pub key_file: PathBuf,
    pub store_id: StoreId,
    pub blob_id: BlobId,
    pub input_path: PathBuf,
    pub output_path: PathBuf,
}

/// Standalone offline LCB2 decryptor (zero PostgreSQL, zero S3, zero `config.toml`).
///
/// Safety guarantees:
/// - Refuses to overwrite an existing `--output` file (preventing `--output == --input`
///   destruction or clobbering unrelated files).
/// - Decrypts into a sibling `0600` temp file (`create_new(true)`), runs `flush()` + `sync_all()`,
///   and atomically links into `--output` only after full authentication succeeds.
/// - Tries to remove the temp file on every error path, and logs a warning if that fails.
pub fn run_recover_blob_offline(
    opts: &RecoverBlobOfflineOptions,
    identities: AgeIdentities,
) -> Result<RecoveredBlobInfo> {
    if opts.output_path.exists() {
        anyhow::bail!(
            "output file {} already exists; refusing to overwrite (remove it or choose a new --output path)",
            opts.output_path.display()
        );
    }

    let key_meta = fs::metadata(&opts.key_file)
        .with_context(|| format!("failed to stat key file {}", opts.key_file.display()))?;
    if key_meta.len() as usize > MAX_GEN_ENVELOPE_BYTES {
        anyhow::bail!(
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
    // The private keys go away before the file is read, which can take long.
    drop(identities);

    let mut input_file = File::open(&opts.input_path).with_context(|| {
        format!(
            "failed opening encrypted LCB2 input file {}",
            opts.input_path.display()
        )
    })?;

    let mut out_file = AtomicNoClobberFile::create(&opts.output_path)?;
    let info = decrypt_lcb2_reader_to_writer(
        &mut input_file,
        out_file.file_mut()?,
        opts.store_id,
        opts.blob_id,
        move |footer_gen_id| {
            if footer_gen_id != key_gen_id {
                anyhow::bail!(
                    "blob requires generation {footer_gen_id}, but key file {} contains generation {key_gen_id}",
                    opts.key_file.display()
                );
            }
            // It is wiped after it opened the end of the file.
            Ok(Arc::new(kek))
        },
    )?;
    out_file.commit()?;
    Ok(info)
}

/// Options for direct store streaming `myctx recover-blob --store <name> --blob-id <uuid>`
/// (supports both `LocalEncrypted` and `S3Encrypted`, zero PostgreSQL).
#[derive(Debug, Clone)]
pub struct RecoverBlobFromStoreOptions {
    pub blob_id: BlobId,
    pub output_path: PathBuf,
}

/// Direct streaming LCB2 decryptor for any configured encrypted store (`LocalEncrypted` or
/// `S3Encrypted`; zero PostgreSQL dependency).
///
/// Safety guarantees:
/// - Refuses to overwrite an existing `--output` file before opening the blob.
/// - Decrypts into a sibling `0600` temp file (`create_new(true)`), authenticates every 1 MiB
///   record plus full-span plaintext SHA-256, runs `flush()` + `sync_all()`, and atomically
///   links into `--output` only after full verification succeeds.
/// - Tries to remove the temp file on every error path, and logs a warning if that fails.
pub async fn run_recover_blob_from_store(
    bundle: &MaintenanceOptions,
    identities: AgeIdentities,
    opts: &RecoverBlobFromStoreOptions,
) -> Result<RecoveredBlobInfo> {
    if opts.output_path.exists() {
        anyhow::bail!(
            "output file {} already exists; refusing to overwrite (remove it or choose a new --output path)",
            opts.output_path.display()
        );
    }

    let store = EncryptedStore::open(bundle.store_name.clone(), bundle.store.clone(), &identities)
        .await
        .with_context(|| format!("failed opening store {:?}", bundle.store_name))?;
    drop(identities);

    let footer = store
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
    let mut stream = store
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
                "failed opening encrypted blob {} in store {:?}",
                opts.blob_id, bundle.store_name
            )
        })?;

    let mut out_file = AtomicNoClobberFile::create(&opts.output_path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut written = 0u64;
    loop {
        let n = stream
            .reader
            .read(&mut buf)
            .await
            .context("failed reading decrypted blob stream")?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        let tmp_display = out_file.tmp_path().display().to_string();
        out_file
            .file_mut()?
            .write_all(&buf[..n])
            .with_context(|| format!("failed writing recovered plaintext to {tmp_display}"))?;
        written = written.saturating_add(n as u64);
    }
    if written != footer.plaintext_len {
        anyhow::bail!(
            "recovered plaintext length mismatch: wrote {written} bytes, expected {}",
            footer.plaintext_len
        );
    }
    let digest_hex = encode_hex_lower(&hasher.finalize());
    if digest_hex != footer.plaintext_sha256_hex.as_str() {
        anyhow::bail!(
            "recovered plaintext SHA-256 mismatch: got {digest_hex}, expected {}",
            footer.plaintext_sha256_hex
        );
    }

    out_file.commit()?;
    Ok(RecoveredBlobInfo {
        store_id: footer.store_id,
        gen_id: footer.gen_id,
        blob_id: opts.blob_id,
        plaintext_len: footer.plaintext_len,
        plaintext_sha256_hex: footer.plaintext_sha256_hex.into_inner(),
    })
}
