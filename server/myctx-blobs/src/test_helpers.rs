use std::path::{Path, PathBuf};
use std::time::Duration;

use age::secrecy::ExposeSecret as _;
use anyhow::Result;
use myctx_keyfiles::AgeRecipient;
use myctx_types::{GenerationCommitment, S3Bucket, S3Prefix, S3Region, StoreId, StoreName};
use secrecy::SecretString;
use uuid::Uuid;

use crate::crypto::{GenKekEnvelope, encrypt_gen_kek_envelope};
#[cfg(unix)]
use crate::local_encrypted_store::{LocalEncryptedBlobStore, init_local_encrypted_store};
use crate::mock_s3::{DEFAULT_MOCK_MIN_PART_BYTES, MockS3Server};
use crate::options::{
    EncryptedStoreOptions, EncryptionOptions, LocalEncryptedOptions, PinnedGeneration,
    RecipientPolicy, S3Connection, S3Credentials, S3SseMode, S3StoreOptions, StoreOptions,
};
use crate::s3_store::S3EncryptedBlobStore;

/// RAII temporary directory backed by [`tempfile::TempDir`] and cleaned up automatically on drop
/// (preventing `/tmp` leaks on panic).
#[derive(Debug)]
pub struct TestTempDir {
    _guard: Option<tempfile::TempDir>,
    path: PathBuf,
    cleanup_fallback: bool,
}

impl TestTempDir {
    /// Reserve a unique path in `std::env::temp_dir()` and create the directory.
    pub fn new(label: &str) -> Result<Self> {
        let guard = tempfile::Builder::new()
            .prefix(&format!("myctx-{label}-"))
            .tempdir()?;
        let path = guard.path().to_path_buf();
        Ok(Self {
            _guard: Some(guard),
            path,
            cleanup_fallback: false,
        })
    }

    /// Reserve a unique path inside a managed temporary directory without creating the target
    /// subdirectory yet (still cleaned up automatically on drop).
    pub fn uncreated(label: &str) -> Self {
        match tempfile::Builder::new()
            .prefix(&format!("myctx-{label}-"))
            .tempdir()
        {
            Ok(guard) => {
                let path = guard.path().join("root");
                Self {
                    _guard: Some(guard),
                    path,
                    cleanup_fallback: false,
                }
            }
            Err(_) => {
                let path = std::env::temp_dir().join(format!("myctx-{label}-{}", Uuid::now_v7()));
                Self {
                    _guard: None,
                    path,
                    cleanup_fallback: true,
                }
            }
        }
    }

    /// Wrap an externally managed path without removing it on drop.
    pub fn unmanaged(path: PathBuf) -> Self {
        Self {
            _guard: None,
            path,
            cleanup_fallback: false,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn join(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.path.join(rel)
    }
}

impl AsRef<Path> for TestTempDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        if self.cleanup_fallback
            && let Err(err) = std::fs::remove_dir_all(&self.path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %err, "failed to clean up temporary path");
        }
    }
}

pub fn test_s3_credentials(access_key: &str, secret_key: &str) -> S3Credentials {
    S3Credentials {
        access_key_id: SecretString::from(access_key.to_string()),
        secret_access_key: SecretString::from(secret_key.to_string()),
        session_token: None,
    }
}

pub fn test_s3_connection(endpoint: &str, bucket: &str, prefix: &str) -> Result<S3Connection> {
    Ok(S3Connection {
        endpoint: endpoint.parse()?,
        region: S3Region::try_new("auto")?,
        bucket: S3Bucket::try_new(bucket)?,
        prefix: S3Prefix::try_new(prefix)?,
        path_style: true,
        sse: S3SseMode::None,
        request_timeout: Duration::from_secs(120),
        connect_timeout: Duration::from_secs(10),
    })
}

/// Options with the limits of Cloudflare R2, single requests up to 1 MiB, and 5 chunks in a part.
pub fn test_s3_store_options(
    connection: S3Connection,
    encryption: EncryptionOptions,
) -> S3StoreOptions {
    S3StoreOptions {
        connection,
        encryption,
        upload_cutoff_bytes: 1024 * 1024,
        chunks_per_part: 5,
        provider_max_chunks_per_part: 5114,
        provider_max_object_bytes: 5_492_189_429_760,
    }
}

/// Generation 1 is active, and the next one gets the number after the last of `commitments`.
pub fn test_encryption_options(
    store_id: StoreId,
    commitments: &[&GenerationCommitment],
    recipients: &[&AgeRecipient],
) -> EncryptionOptions {
    let generations: Vec<_> = (1..)
        .zip(commitments)
        .map(|(id, commitment)| PinnedGeneration {
            id,
            commitment: (*commitment).clone(),
        })
        .collect();
    EncryptionOptions {
        store_id,
        recipient_policy: RecipientPolicy::PqRequired,
        active_gen: 1,
        min_next_gen: generations.last().map_or(1, |last| last.id) + 1,
        generations,
        recipients: recipients.iter().copied().cloned().collect(),
    }
}

/// Render a `[files.stores.<name>]` + `[files.stores.<name>.encryption]` TOML block for `LocalEncrypted`.
pub fn local_enc_store_toml_block(
    name: &str,
    blob_dir: &Path,
    store_id: StoreId,
    commitment: &GenerationCommitment,
    recipient: &AgeRecipient,
) -> String {
    format!(
        "[files.stores.{name}]\n\
         type = \"local\"\n\
         blob_dir = \"{}\"\n\n\
         [files.stores.{name}.encryption]\n\
         mode = \"encrypted\"\n\
         store_id = \"{store_id}\"\n\
         recipient_policy = \"pq-required\"\n\
         active_gen = 1\n\
         min_next_gen = 2\n\
         generations = [{{ id = 1, commitment = \"{commitment}\" }}]\n\
         recipients = [\"{recipient}\"]\n",
        blob_dir.display()
    )
}

/// Initialized `LocalEncryptedBlobStore` test fixture backed by an RAII [`TestTempDir`].
#[cfg(unix)]
pub struct TestLocalEncFixture {
    pub temp_dir: TestTempDir,
    pub root: PathBuf,
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub options: LocalEncryptedOptions,
    pub pq_id: age::pq::Identity,
    pub recipient: AgeRecipient,
    pub commitment: GenerationCommitment,
    pub identities_raw: SecretString,
    pub store: LocalEncryptedBlobStore,
}

#[cfg(unix)]
impl TestLocalEncFixture {
    /// Initialize and open a fresh `LocalEncryptedBlobStore` inside a new RAII temp directory.
    pub async fn open_new(
        label: &str,
        store_name_str: &str,
        policy: RecipientPolicy,
    ) -> Result<Self> {
        let temp_dir = TestTempDir::uncreated(label);
        let root = temp_dir.path().to_path_buf();
        Self::open_inner(temp_dir, root, store_name_str, policy).await
    }

    /// Initialize and open a fresh `LocalEncryptedBlobStore` at an externally managed `root` path.
    pub async fn open_at(
        root: PathBuf,
        store_name_str: &str,
        policy: RecipientPolicy,
    ) -> Result<Self> {
        let temp_dir = TestTempDir::unmanaged(root.clone());
        Self::open_inner(temp_dir, root, store_name_str, policy).await
    }

    async fn open_inner(
        temp_dir: TestTempDir,
        root: PathBuf,
        store_name_str: &str,
        policy: RecipientPolicy,
    ) -> Result<Self> {
        let store_name = StoreName::try_new(store_name_str)?;
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let env_ct = encrypt_gen_kek_envelope(
            &env,
            std::slice::from_ref(&recipient),
            RecipientPolicy::PqRequired,
        )?;

        let _marker =
            init_local_encrypted_store(&root, &store_name, store_id, &env_ct, &[]).await?;

        let options = LocalEncryptedOptions {
            blob_dir: root.clone(),
            encryption: EncryptionOptions {
                recipient_policy: policy,
                ..test_encryption_options(store_id, &[&commitment], &[&recipient])
            },
            upload_cutoff_bytes: 8 * 1024 * 1024,
        };
        let identities_raw = SecretString::from(pq_id.to_string().expose_secret().to_string());
        let store =
            LocalEncryptedBlobStore::open(store_name.clone(), options.clone(), &identities_raw)
                .await?;
        Ok(Self {
            temp_dir,
            root,
            store_name,
            store_id,
            options,
            pq_id,
            recipient,
            commitment,
            identities_raw,
            store,
        })
    }

    /// To open the same store again in a [`StoreRegistry`](crate::StoreRegistry).
    pub fn store_options(&self) -> StoreOptions {
        StoreOptions::Encrypted {
            store: EncryptedStoreOptions::Local(Box::new(self.options.clone())),
            identities: self.identities_raw.clone(),
        }
    }

    pub fn toml_block(&self) -> String {
        local_enc_store_toml_block(
            self.store_name.as_str(),
            &self.root,
            self.store_id,
            &self.commitment,
            &self.recipient,
        )
    }
}

/// Initialized `S3EncryptedBlobStore` test fixture backed by a live in-process [`MockS3Server`].
pub struct TestS3Fixture {
    pub mock: MockS3Server,
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub options: S3StoreOptions,
    pub credentials: S3Credentials,
    pub pq_id: age::pq::Identity,
    pub recipient: AgeRecipient,
    pub commitment: GenerationCommitment,
    pub identities_raw: SecretString,
    pub store: S3EncryptedBlobStore,
}

impl TestS3Fixture {
    /// Start a [`MockS3Server`], upload `keys/gen-1.age`, and open an [`S3EncryptedBlobStore`].
    pub async fn open_new(
        bucket: &str,
        store_name_str: &str,
        prefix: &str,
        upload_cutoff_bytes: u64,
        chunks_per_part: u32,
        min_mock_part_bytes: usize,
    ) -> Result<Self> {
        Self::open_with_policy(
            bucket,
            store_name_str,
            prefix,
            RecipientPolicy::PqRequired,
            upload_cutoff_bytes,
            chunks_per_part,
            min_mock_part_bytes,
        )
        .await
    }

    /// Start a [`MockS3Server`], upload `keys/gen-1.age`, and open an [`S3EncryptedBlobStore`] with an
    /// explicit [`RecipientPolicy`] (e.g. `LegacyReadOnly` for negative write tests).
    pub async fn open_with_policy(
        bucket: &str,
        store_name_str: &str,
        prefix: &str,
        policy: RecipientPolicy,
        upload_cutoff_bytes: u64,
        chunks_per_part: u32,
        min_mock_part_bytes: usize,
    ) -> Result<Self> {
        let mock = MockS3Server::start_with_min_part_bytes(bucket, min_mock_part_bytes).await?;
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let env_ct = encrypt_gen_kek_envelope(
            &env,
            std::slice::from_ref(&recipient),
            RecipientPolicy::PqRequired,
        )?;

        let store_name = StoreName::try_new(store_name_str)?;
        let options = S3StoreOptions {
            upload_cutoff_bytes,
            chunks_per_part,
            ..test_s3_store_options(
                test_s3_connection(&mock.endpoint(), mock.bucket(), prefix)?,
                EncryptionOptions {
                    recipient_policy: policy,
                    ..test_encryption_options(store_id, &[&commitment], &[&recipient])
                },
            )
        };
        let credentials = test_s3_credentials("AKIA_TEST", "SECRET_TEST");

        mock.put_raw_object(&options.connection.gen_key_object_key(1), env_ct);

        let identities_raw = SecretString::from(pq_id.to_string().expose_secret().to_string());
        let store = S3EncryptedBlobStore::open(
            store_name.clone(),
            options.clone(),
            &credentials,
            &identities_raw,
        )
        .await?;
        Ok(Self {
            mock,
            store_name,
            store_id,
            options,
            credentials,
            pq_id,
            recipient,
            commitment,
            identities_raw,
            store,
        })
    }

    /// Convenience constructor with default `8 MiB` cutoff, 5 chunks/part, and default mock part size.
    pub async fn open_default(bucket: &str, store_name_str: &str) -> Result<Self> {
        Self::open_new(
            bucket,
            store_name_str,
            "",
            8 * 1024 * 1024,
            5,
            DEFAULT_MOCK_MIN_PART_BYTES,
        )
        .await
    }

    /// To open the same store again in a [`StoreRegistry`](crate::StoreRegistry).
    pub fn store_options(&self) -> StoreOptions {
        StoreOptions::Encrypted {
            store: EncryptedStoreOptions::S3 {
                store: Box::new(self.options.clone()),
                credentials: self.credentials.clone(),
            },
            identities: self.identities_raw.clone(),
        }
    }
}
