//! What a store needs to know. The caller reads its settings, checks them and fills in these types.

use std::path::PathBuf;

use myctx_age_keys::{AgeIdentities, AgeRecipient};
pub use myctx_s3::{
    S3AccessKeyId, S3Connection, S3Credentials, S3SecretAccessKey, S3SessionToken, S3SseMode,
};
use myctx_types::{BlobId, GenerationCommitment, GenerationId, S3Prefix, StoreId, StoreName};

/// Maximum number of `age` public recipients of one encrypted store.
pub const MAX_STORE_RECIPIENTS: usize = 16;

/// Which keys may open an encrypted store, and whether it takes new files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientPolicy {
    /// Only hybrid post-quantum `age` keys.
    PqRequired,
    /// Classical `age` keys can still open old files. Nothing new is written.
    LegacyReadOnly,
}

/// A generation of the store key that is accepted, and the hash that proves it is the right one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedGeneration {
    pub id: GenerationId,
    pub commitment: GenerationCommitment,
}

/// The keys of an encrypted store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionOptions {
    pub store_id: StoreId,
    pub recipient_policy: RecipientPolicy,
    /// New files are encrypted with this generation.
    pub active_gen: GenerationId,
    /// No new generation gets a lower number. So the number of a deleted one is never used again.
    pub min_next_gen: u32,
    pub generations: Vec<PinnedGeneration>,
    /// The public keys for which a generation is encrypted when it is made or re-wrapped.
    pub recipients: Vec<AgeRecipient>,
}

impl EncryptionOptions {
    pub fn generation(&self, id: GenerationId) -> Option<&PinnedGeneration> {
        self.generations.iter().find(|g| g.id == id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEncryptedOptions {
    pub blob_dir: PathBuf,
    pub encryption: EncryptionOptions,
    /// Files up to this size are decrypted in memory.
    pub max_bytes_in_memory: u64,
}

/// Where an S3 store keeps its objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Location {
    pub connection: S3Connection,
    /// Before the name of each object.
    pub prefix: S3Prefix,
}

impl S3Location {
    /// `<prefix>/blobs/<hh>/<jj>/<uuidv7>`, spread over folders by the random last bytes of the ID.
    pub fn blob_object_key(&self, blob_id: BlobId) -> String {
        let (hh, jj) = blob_id.shard_components();
        self.prefix.join_key(&format!("blobs/{hh}/{jj}/{blob_id}"))
    }

    /// `<prefix>/keys/gen-<N>.age`.
    pub fn gen_key_object_key(&self, gen_id: GenerationId) -> String {
        self.prefix
            .join_key(&format!("keys/{}", gen_id.file_name()))
    }
}

/// S3 wants at least 5 MiB in each part of a file, except the last one.
pub const MIN_CHUNKS_PER_PART: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3StoreOptions {
    pub location: S3Location,
    pub encryption: EncryptionOptions,
    /// Files up to this size are sent in one request. A read without a range is also one, if the caller knows the size.
    pub upload_cutoff_bytes: u64,
    /// `LCB2` chunks in each part of a larger file, except the last one.
    pub chunks_per_part: u32,
    /// The most `LCB2` chunks that fit in a part at this provider.
    pub provider_max_chunks_per_part: u32,
    pub provider_max_object_bytes: u64,
}

#[derive(Debug, Clone)]
pub enum EncryptedStoreOptions {
    Local(Box<LocalEncryptedOptions>),
    S3 {
        store: Box<S3StoreOptions>,
        credentials: S3Credentials,
    },
}

impl EncryptedStoreOptions {
    pub fn encryption(&self) -> &EncryptionOptions {
        match self {
            Self::Local(local) => &local.encryption,
            Self::S3 { store, .. } => &store.encryption,
        }
    }
}

/// One store of a [`StoreRegistry`](crate::StoreRegistry).
#[derive(Debug, Clone)]
pub enum StoreOptions {
    LocalPlaintext {
        blob_dir: PathBuf,
    },
    Encrypted {
        store: EncryptedStoreOptions,
        /// The private `age` keys. They are only needed to open the store.
        identities: AgeIdentities,
    },
}

/// An encrypted store for the commands that care for its keys or recover a file.
#[derive(Debug, Clone)]
pub struct MaintenanceOptions {
    pub store_name: StoreName,
    pub store: EncryptedStoreOptions,
}

/// Where the keys of an encrypted store are.
#[derive(Debug, Clone)]
pub enum KeyLocation {
    Local {
        blob_dir: PathBuf,
    },
    S3 {
        location: Box<S3Location>,
        credentials: S3Credentials,
    },
}

/// An encrypted store that may have no keys yet, for the commands that make or inspect them.
#[derive(Debug, Clone)]
pub struct KeySetupOptions {
    pub store_name: StoreName,
    pub location: KeyLocation,
    pub recipient_policy: RecipientPolicy,
    pub recipients: Vec<AgeRecipient>,
    /// The settings already name the keys of this store, so new ones would replace them.
    pub has_pinned_keys: bool,
    /// The folders of all local stores. A new store must not be inside another one.
    pub local_roots: Vec<(StoreName, PathBuf)>,
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use myctx_test_stores::test_s3_connection;

    use super::*;

    #[test]
    fn object_keys_start_with_the_prefix_and_spread_blobs_over_folders() -> Result<()> {
        let location = S3Location {
            connection: test_s3_connection("https://s3.example.com", "myctx-blobs")?,
            prefix: "prod".parse()?,
        };
        assert_eq!(
            location.gen_key_object_key(GenerationId::FIRST),
            "prod/keys/gen-1.age"
        );
        let blob_id = BlobId::parse("01950a1b-0000-7000-8000-00000000abef")?;
        assert_eq!(
            location.blob_object_key(blob_id),
            "prod/blobs/ab/ef/01950a1b-0000-7000-8000-00000000abef"
        );
        Ok(())
    }
}
