//! What a store needs to know. The caller reads its settings, checks them and fills in these types.

use std::path::PathBuf;

use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys};
pub use myctx_file_encryption::MAX_STORE_RECIPIENTS;
use myctx_file_encryption::{
    LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES, StoreKeys, VerifiedKey,
    lcb2_chunks, lcb2_ciphertext_len,
};
pub use myctx_s3::{
    S3AccessKeyId, S3Connection, S3Credentials, S3Limits, S3SecretAccessKey, S3SessionToken,
    S3SseMode,
};
use myctx_types::blob::BlobError;
use myctx_types::{BlobId, GenerationCommitment, GenerationId, S3Prefix, StoreId, StoreName};

/// A generation of the store key that is accepted, and the hash that proves it is the right one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedGeneration {
    pub id: GenerationId,
    pub commitment: GenerationCommitment,
}

/// Which keys may open an encrypted store, and whether it takes new files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecipientPolicy {
    /// Only hybrid post-quantum `age` keys.
    PqRequired,
    /// Classical `age` keys can still open old files. Nothing new is written.
    LegacyReadOnly,
}

impl RecipientPolicy {
    /// Only an old store that is read and no longer written may still have classical keys.
    pub fn classical_keys(self) -> ClassicalKeys {
        match self {
            Self::LegacyReadOnly => ClassicalKeys::Allowed,
            Self::PqRequired => ClassicalKeys::Refused,
        }
    }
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

    pub(crate) fn accepts_writes(&self) -> bool {
        self.recipient_policy != RecipientPolicy::LegacyReadOnly
    }

    /// The active key, for a new file. Refused in a read-only store.
    pub(crate) fn key_for_writing(
        &self,
        store_name: &StoreName,
        keys: &StoreKeys,
    ) -> Result<VerifiedKey, BlobError> {
        if !self.accepts_writes() {
            return Err(BlobError::Forbidden(format!(
                "Encrypted store {store_name:?} has recipient_policy = \"legacy-read-only\" and cannot accept writes."
            )));
        }
        Ok(keys.active_key().clone())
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

/// The fewest whole chunks that each part of a file must have, except the last one.
pub(crate) const fn min_chunks_per_part(limits: &S3Limits) -> u64 {
    limits.min_part_bytes.div_ceil(LCB2_FULL_RECORD_BYTES)
}

/// The most chunks that fit in a part of this size, also if the end of the file follows.
pub fn max_chunks_per_part(part_bytes: u64) -> u32 {
    let chunks = part_bytes.saturating_sub(LCB2_FOOTER_BYTES) / LCB2_FULL_RECORD_BYTES;
    u32::try_from(chunks).unwrap_or(u32::MAX)
}

/// The bytes of the file itself in so many whole chunks.
pub fn file_bytes_per_part(chunks: u32) -> u64 {
    u64::from(chunks) * LCB2_CHUNK_BYTES
}

/// With the usual limits of S3.
pub const MIN_CHUNKS_PER_PART: u32 = min_chunks_per_part(&S3Limits::DEFAULT) as u32;

/// A provider must take at least a part of this size.
pub const MIN_PROVIDER_MAX_PART_BYTES: u64 =
    MIN_CHUNKS_PER_PART as u64 * LCB2_FULL_RECORD_BYTES + LCB2_FOOTER_BYTES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3StoreOptions {
    pub location: S3Location,
    pub encryption: EncryptionOptions,
    /// Files up to this size are sent in one request. A read without a range is also one, if the caller knows the size.
    pub upload_cutoff_bytes: u64,
    /// `LCB2` chunks in each part of a larger file, except the last one.
    pub chunks_per_part: u32,
}

impl S3StoreOptions {
    pub(crate) fn limits(&self) -> &S3Limits {
        &self.location.connection.limits
    }

    /// The chunks in each part of a file that has up to so many bytes: as many as the settings say, or more if it
    /// would have too many parts.
    pub(crate) fn chunks_per_part_for(&self, plaintext_len: u64) -> Result<u32, BlobError> {
        let ciphertext_len = lcb2_ciphertext_len(plaintext_len).ok_or_else(|| {
            BlobError::PayloadTooLarge("File exceeds LCB2 maximum plaintext size.".to_string())
        })?;
        self.check_object_size(ciphertext_len)?;
        let limits = self.limits();
        let needed = lcb2_chunks(plaintext_len)
            .div_ceil(limits.max_parts.get().into())
            .max(self.chunks_per_part.into())
            .max(min_chunks_per_part(limits));
        let most = max_chunks_per_part(limits.max_part_bytes);
        u32::try_from(needed)
            .ok()
            .filter(|chunks| *chunks <= most)
            .ok_or_else(|| {
                BlobError::PayloadTooLarge(format!(
                    "File requires {needed} chunks per part, exceeding S3 provider ceiling ({most})."
                ))
            })
    }

    pub(crate) fn check_object_size(&self, ciphertext_len: u64) -> Result<(), BlobError> {
        let most = self.limits().max_object_bytes;
        if ciphertext_len > most {
            return Err(BlobError::PayloadTooLarge(format!(
                "Encrypted file has {ciphertext_len} bytes, exceeding S3 provider maximum object size ({most})."
            )));
        }
        Ok(())
    }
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
