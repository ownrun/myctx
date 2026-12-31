//! What do the tests of encrypted stores share?
//!
//! The tests inside `myctx-s3` can use only the fake S3 server, and those inside `myctx-blobs` also the connection and the
//! login. The other helpers have types of the crate under test, and its tests are compiled with a second, different copy
//! of them. The tests in the `tests/` of `myctx-blobs` can use everything.

mod mock_s3;

use std::iter;
use std::path::{Path, PathBuf};
use std::time::Duration;

use age::secrecy::ExposeSecret as _;
use anyhow::Result;
use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys};
#[cfg(unix)]
use myctx_blobs::LocalEncryptedBlobStore;
use myctx_blobs::S3EncryptedBlobStore;
use myctx_blobs::maintenance::{NewGeneration, init_keys};
use myctx_blobs::options::{
    EncryptedStoreOptions, EncryptionOptions, KeyLocation, KeySetupOptions, LocalEncryptedOptions,
    PinnedGeneration, RecipientPolicy, S3AccessKeyId, S3Connection, S3Credentials, S3Location,
    S3SecretAccessKey, S3SseMode, S3StoreOptions, StoreOptions,
};
#[cfg(unix)]
use myctx_test_basics::TestTempDir;
use myctx_types::{
    GenerationCommitment, GenerationId, S3Bucket, S3Prefix, S3Region, StoreId, StoreName,
};

pub use crate::mock_s3::{DEFAULT_MOCK_MIN_PART_BYTES, MockS3Server};

pub fn test_s3_credentials(access_key: &str, secret_key: &str) -> S3Credentials {
    S3Credentials {
        access_key_id: S3AccessKeyId::new(access_key.into()),
        secret_access_key: S3SecretAccessKey::new(secret_key.into()),
        session_token: None,
    }
}

pub fn test_s3_connection(endpoint: &str, bucket: &str) -> Result<S3Connection> {
    Ok(S3Connection {
        endpoint: endpoint.parse()?,
        region: S3Region::try_new("auto")?,
        bucket: S3Bucket::try_new(bucket)?,
        path_style: true,
        sse: S3SseMode::None,
        request_timeout: Duration::from_secs(120),
        connect_timeout: Duration::from_secs(10),
    })
}

pub fn test_s3_location(endpoint: &str, bucket: &str, prefix: &str) -> Result<S3Location> {
    Ok(S3Location {
        connection: test_s3_connection(endpoint, bucket)?,
        prefix: S3Prefix::try_new(prefix)?,
    })
}

/// Options with the limits of Cloudflare R2, single requests up to 1 MiB, and 5 chunks in a part.
pub fn test_s3_store_options(
    location: S3Location,
    encryption: EncryptionOptions,
) -> S3StoreOptions {
    S3StoreOptions {
        location,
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
    let generations: Vec<_> = iter::successors(Some(GenerationId::FIRST), |id| id.next())
        .zip(commitments)
        .map(|(id, commitment)| PinnedGeneration {
            id,
            commitment: (*commitment).clone(),
        })
        .collect();
    EncryptionOptions {
        store_id,
        recipient_policy: RecipientPolicy::PqRequired,
        active_gen: GenerationId::FIRST,
        min_next_gen: generations.last().map_or(1, |last| last.id.get()) + 1,
        generations,
        recipients: recipients.iter().copied().cloned().collect(),
    }
}

/// Make generation 1 of a new store, as `myctx keys init` does.
pub async fn init_test_keys(
    store_name: &StoreName,
    location: KeyLocation,
    recipient: &AgeRecipient,
) -> Result<NewGeneration> {
    let setup = KeySetupOptions {
        store_name: store_name.clone(),
        location,
        recipient_policy: RecipientPolicy::PqRequired,
        recipients: vec![recipient.clone()],
        has_pinned_keys: false,
        local_roots: Vec::new(),
    };
    init_keys(&setup, None, false).await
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
    _temp_dir: TestTempDir,
    pub root: PathBuf,
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub options: LocalEncryptedOptions,
    pub pq_id: age::pq::Identity,
    pub recipient: AgeRecipient,
    pub commitment: GenerationCommitment,
    pub identities: AgeIdentities,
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
        let store_name = StoreName::try_new(store_name_str)?;
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let location = KeyLocation::Local {
            blob_dir: root.clone(),
        };
        let NewGeneration {
            store_id,
            commitment,
            ..
        } = init_test_keys(&store_name, location, &recipient).await?;

        let options = LocalEncryptedOptions {
            blob_dir: root.clone(),
            encryption: EncryptionOptions {
                recipient_policy: policy,
                ..test_encryption_options(store_id, &[&commitment], &[&recipient])
            },
            max_bytes_in_memory: 8 * 1024 * 1024,
        };
        let identities = AgeIdentities::parse(
            &pq_id.to_string().expose_secret().into(),
            ClassicalKeys::Refused,
        )?;
        let store =
            LocalEncryptedBlobStore::open(store_name.clone(), options.clone(), &identities).await?;
        Ok(Self {
            _temp_dir: temp_dir,
            root,
            store_name,
            store_id,
            options,
            pq_id,
            recipient,
            commitment,
            identities,
            store,
        })
    }

    /// To open the same store again in a [`StoreRegistry`](myctx_blobs::StoreRegistry).
    pub fn store_options(&self) -> StoreOptions {
        StoreOptions::Encrypted {
            store: EncryptedStoreOptions::Local(Box::new(self.options.clone())),
            identities: self.identities.clone(),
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
    pub options: S3StoreOptions,
    pub credentials: S3Credentials,
    pub identities: AgeIdentities,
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
        let store_name = StoreName::try_new(store_name_str)?;
        let location = test_s3_location(&mock.endpoint(), mock.bucket(), prefix)?;
        let credentials = test_s3_credentials("AKIA_TEST", "SECRET_TEST");
        let keys = KeyLocation::S3 {
            location: Box::new(location.clone()),
            credentials: credentials.clone(),
        };
        let NewGeneration {
            store_id,
            commitment,
            ..
        } = init_test_keys(&store_name, keys, &recipient).await?;
        mock.reset_request_count();
        let options = S3StoreOptions {
            upload_cutoff_bytes,
            chunks_per_part,
            ..test_s3_store_options(
                location,
                EncryptionOptions {
                    recipient_policy: policy,
                    ..test_encryption_options(store_id, &[&commitment], &[&recipient])
                },
            )
        };
        let identities = AgeIdentities::parse(
            &pq_id.to_string().expose_secret().into(),
            ClassicalKeys::Refused,
        )?;
        let store = S3EncryptedBlobStore::open(
            store_name.clone(),
            options.clone(),
            &credentials,
            &identities,
        )
        .await?;
        Ok(Self {
            mock,
            store_name,
            options,
            credentials,
            identities,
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

    /// To open the same store again in a [`StoreRegistry`](myctx_blobs::StoreRegistry).
    pub fn store_options(&self) -> StoreOptions {
        StoreOptions::Encrypted {
            store: EncryptedStoreOptions::S3 {
                store: Box::new(self.options.clone()),
                credentials: self.credentials.clone(),
            },
            identities: self.identities.clone(),
        }
    }
}
