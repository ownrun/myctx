use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use myctx_age_keys::AgeIdentities;
use myctx_types::{BlobId, BlobRef, GenerationCommitment, StoreId};
use tokio::io::AsyncWriteExt as _;
use uuid::Uuid;

use crate::blob_store::BlobStore as _;
use crate::crypto::{
    KeyFileContents, MAX_KEY_FILE_BYTES, RecoveredBlobInfo, decrypt_lcb2_reader_to_writer,
};
use crate::encrypted_store::EncryptedStore;
use crate::options::MaintenanceOptions;
use crate::pinned_dir::{PinnedDir, RemoveOnDrop, sync_fd};

fn refuse_existing(output_path: &Path) -> Result<()> {
    if output_path.exists() {
        anyhow::bail!(
            "output file {} already exists; refusing to overwrite (remove it or choose a new --output path)",
            output_path.display()
        );
    }
    Ok(())
}

/// The recovered file. Only its owner may read it, if the disk knows such rights (exFAT does not). It gets its name
/// only in [`Self::commit`], never replaces another file, and is removed if anything fails before.
struct NewOutputFile {
    file: File,
    dir: PinnedDir,
    tmp_name: String,
    name: String,
    guard: RemoveOnDrop,
}

impl NewOutputFile {
    fn create(output_path: &Path) -> Result<Self> {
        refuse_existing(output_path)?;
        let name = output_path
            .file_name()
            .and_then(|name| name.to_str())
            .with_context(|| {
                format!(
                    "output path {} does not end with a file name in UTF-8",
                    output_path.display()
                )
            })?
            .to_owned();
        let parent = output_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        // `PinnedDir` refuses a link, but the folder of the output may be one.
        let parent = fs::canonicalize(parent)
            .with_context(|| format!("failed finding output folder {}", parent.display()))?;
        let dir = PinnedDir::open_root(&parent, false)?;

        let tmp_name = format!(".{name}.partial-{}", Uuid::now_v7());
        // Without `fchmod`, which fails on some disks, such as a network share.
        let file = dir
            .create_exclusive_file_0600_with(&tmp_name, |_| Ok(()))
            .with_context(|| {
                format!(
                    "failed creating temporary output file {}",
                    parent.join(&tmp_name).display()
                )
            })?;
        Ok(Self {
            file,
            guard: RemoveOnDrop::file(dir.clone(), tmp_name.clone()),
            dir,
            tmp_name,
            name,
        })
    }

    fn commit(self) -> Result<()> {
        sync_fd(&self.file).with_context(|| {
            format!(
                "failed syncing recovered output file {}",
                self.dir.path().join(&self.tmp_name).display()
            )
        })?;
        drop(self.file);
        PinnedDir::publish_no_replace(&self.dir, &self.tmp_name, &self.dir, &self.name)?;
        drop(self.guard);
        self.dir.sync().with_context(|| {
            format!(
                "the recovered file {} is complete, but a power cut may lose it, because its folder cannot be synced",
                self.dir.path().join(&self.name).display()
            )
        })
    }
}

/// Options for 100% standalone offline `myctx recover-blob`.
#[derive(Debug, Clone)]
pub struct RecoverBlobFromFileOptions {
    pub key_file: PathBuf,
    pub store_id: StoreId,
    /// From the settings of the store. Without it, somebody who can write the key file and the encrypted
    /// file can have made up both.
    pub commitment: Option<GenerationCommitment>,
    pub blob_id: BlobId,
    pub input_path: PathBuf,
    pub output_path: PathBuf,
}

/// Standalone offline LCB2 decryptor (zero PostgreSQL, zero S3, zero `config.toml`).
///
/// Safety guarantees:
/// - Refuses to overwrite an existing `--output` file (preventing `--output == --input`
///   destruction or clobbering unrelated files).
/// - Decrypts into a new temp file next to it, syncs it, and gives it the name
///   `--output` only after full authentication succeeds.
/// - Tries to remove the temp file on every error path, and logs a warning if that fails.
pub fn recover_blob_from_file(
    opts: &RecoverBlobFromFileOptions,
    identities: AgeIdentities,
) -> Result<RecoveredBlobInfo> {
    refuse_existing(&opts.output_path)?;

    let key_meta = fs::metadata(&opts.key_file)
        .with_context(|| format!("failed to stat key file {}", opts.key_file.display()))?;
    if key_meta.len() as usize > MAX_KEY_FILE_BYTES {
        anyhow::bail!(
            "key file {} exceeds maximum size of {MAX_KEY_FILE_BYTES} bytes",
            opts.key_file.display()
        );
    }
    let key_ct = fs::read(&opts.key_file)
        .with_context(|| format!("failed to read key file {}", opts.key_file.display()))?;

    let (contents, generation_key) = KeyFileContents::open_for_store(
        &key_ct,
        &identities,
        opts.store_id,
        None,
        opts.commitment.as_ref(),
    )
    .with_context(|| {
        format!(
            "failed to open generation key file {} for store_id {}",
            opts.key_file.display(),
            opts.store_id
        )
    })?;
    let key_gen_id = contents.gen_id;
    drop(contents);
    // The private keys go away before the file is read, which can take long.
    drop(identities);

    let mut input_file = File::open(&opts.input_path).with_context(|| {
        format!(
            "failed opening encrypted LCB2 input file {}",
            opts.input_path.display()
        )
    })?;

    let mut out_file = NewOutputFile::create(&opts.output_path)?;
    let info = decrypt_lcb2_reader_to_writer(
        &mut input_file,
        &mut out_file.file,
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
            Ok(Arc::new(generation_key))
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
/// - Decrypts into a new temp file next to it, authenticates every 1 MiB
///   record plus full-span plaintext SHA-256, syncs it, and gives it the name `--output` only
///   after full verification succeeds.
/// - Tries to remove the temp file on every error path, and logs a warning if that fails.
pub async fn recover_blob_from_store(
    options: &MaintenanceOptions,
    identities: AgeIdentities,
    wanted: &RecoverBlobFromStoreOptions,
) -> Result<RecoveredBlobInfo> {
    refuse_existing(&wanted.output_path)?;

    let store = EncryptedStore::open(
        options.store_name.clone(),
        options.store.clone(),
        &identities,
    )
    .await
    .with_context(|| format!("failed opening store {:?}", options.store_name))?;
    drop(identities);

    let footer = store
        .verify_blob(wanted.blob_id, None, None, true)
        .await
        .with_context(|| {
            format!(
                "failed authenticating LCB2 EOF footer for blob {} in store {:?}",
                wanted.blob_id, options.store_name
            )
        })?;

    let blob_ref = BlobRef::StoreV1 {
        store: options.store_name.clone(),
        blob_id: wanted.blob_id,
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
                wanted.blob_id, options.store_name
            )
        })?;

    let out_file = NewOutputFile::create(&wanted.output_path)?;
    // Reading the whole file checks its size and its SHA-256.
    let mut file = tokio::fs::File::from_std(out_file.file.try_clone()?);
    tokio::io::copy(&mut stream.reader, &mut file)
        .await
        .with_context(|| {
            format!(
                "failed recovering blob {} to {}",
                wanted.blob_id,
                wanted.output_path.display()
            )
        })?;
    // Waits until all is written.
    file.flush().await?;
    out_file.commit()?;
    Ok(RecoveredBlobInfo {
        store_id: footer.store_id,
        gen_id: footer.gen_id,
        blob_id: wanted.blob_id,
        plaintext_len: footer.plaintext_len,
        plaintext_sha256_hex: footer.plaintext_sha256_hex.into_inner(),
    })
}
