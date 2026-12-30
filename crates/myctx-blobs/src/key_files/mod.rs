//! The files `keys/gen-<N>.age` of an encrypted store. Each has one key of the store.

mod local;
mod s3;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use myctx_age_keys::AgeIdentities;
use myctx_types::blob::BoxFuture;
use tokio::task::JoinError;

pub use self::local::LocalKeyEnvelopeBackend;
pub use self::s3::S3KeyEnvelopeBackend;
use crate::crypto::{KeyFileError, StoreKeyRuntime, decrypt_gen_kek_envelope};
use crate::layout::LocalStoreError;
use crate::options::EncryptionOptions;
use crate::pinned_dir::DirError;
use crate::s3::S3Error;

/// Backend-specific optimistic concurrency version token for a `keys/gen-<N>.age` envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeVersion {
    /// Normalized S3 ETag (used with `If-Match` on `PutObject`), or `None` when an S3-compatible
    /// endpoint omitted the `ETag` response header on GET (permitted for runtime opens; CAS
    /// replacement requires `Some(etag)`).
    S3Etag(Option<String>),
    /// Lowercase 64-hex SHA-256 of the local `keys/gen-<N>.age` file.
    LocalSha256(String),
}

impl EnvelopeVersion {
    pub fn as_str(&self) -> &str {
        match self {
            Self::S3Etag(Some(v)) | Self::LocalSha256(v) => v.as_str(),
            Self::S3Etag(None) => "",
        }
    }
}

/// A generation KEK envelope (`keys/gen-<N>.age`) loaded alongside its CAS version token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedEnvelope {
    pub bytes: Vec<u8>,
    pub version: EnvelopeVersion,
}

/// Result of listing `keys/` generation envelopes via [`KeyEnvelopeBackend::list_generations`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListedGenerations {
    /// Canonical `gen-<N>.age` generation IDs (`N >= 1`, no leading zeros), sorted ascending.
    pub canonical: Vec<u32>,
    /// Non-canonical `gen-*.age` filenames observed in `keys/` (e.g. `gen-07.age`, `gen-0.age`,
    /// `gen-abc.age`), sorted ascending.
    pub non_canonical: Vec<String>,
}

/// Why the key files of a store cannot be listed, read or written. The text is the location of the key,
/// as in [`KeyEnvelopeBackend::envelope_location`].
#[derive(Debug, thiserror::Error)]
pub enum KeyStoreError {
    #[error("key {0} not found")]
    Missing(String),
    #[error("key {0} already exists (refusing to overwrite it)")]
    Exists(String),
    #[error("key {0} has changed since it was read (refusing to overwrite it)")]
    Changed(String),
    /// A store in S3 did not send the version with the key.
    #[error("the version of the present key {0} is unknown, so it cannot be replaced safely")]
    UnknownVersion(String),
    #[error(
        "another command is replacing generation {gen_id}, or one stopped halfway. The current key \
         has not changed. If no command is running, delete {} and try again",
        lock.display()
    )]
    Busy { gen_id: u32, lock: PathBuf },
    #[error("the list of keys at {0} does not end or misses a page")]
    BrokenList(String),
    #[error("failed {action} {location}")]
    S3 {
        action: &'static str,
        location: String,
        #[source]
        source: S3Error,
    },
    #[error(transparent)]
    Dir(#[from] DirError),
    #[error("the task that reads or writes {location} failed")]
    Task {
        location: String,
        #[source]
        source: JoinError,
    },
}

/// Why a store cannot be opened.
#[derive(Debug, thiserror::Error)]
pub enum OpenStoreError {
    #[error(transparent)]
    Local(#[from] LocalStoreError),
    #[error("failed preparing the connection to S3")]
    S3(#[from] S3Error),
    #[error(transparent)]
    ReadKey(#[from] KeyStoreError),
    #[error("key {location} cannot be opened")]
    KeyFile {
        location: String,
        #[source]
        source: Box<KeyFileError>,
    },
    /// All key files were opened, but the active one is not among them.
    #[error(transparent)]
    Generations(KeyFileError),
}

/// Narrow backend abstraction for `keys/gen-<N>.age` envelope storage.
///
/// All cryptographic policy (`pq-required`, recipient validation, KEK generation, commitment
/// computation, round-trip verification, monotonic `min_next_gen` allocation) lives once above
/// this trait.
pub trait KeyEnvelopeBackend: Send + Sync {
    /// List canonical `gen-<N>.age` generation IDs and any non-canonical `gen-*.age` filenames
    /// present in `keys/`, sorted ascending.
    fn list_generations(&self) -> BoxFuture<'_, Result<ListedGenerations, KeyStoreError>>;

    /// Read `keys/gen-<gen_id>.age` bounded to [`MAX_GEN_ENVELOPE_BYTES`] with its version token.
    fn read_envelope(&self, gen_id: u32)
    -> BoxFuture<'_, Result<VersionedEnvelope, KeyStoreError>>;

    /// Atomically create a new `keys/gen-<gen_id>.age` failing closed if it already exists.
    fn create_envelope_exclusive(
        &self,
        gen_id: u32,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<EnvelopeVersion, KeyStoreError>>;

    /// Atomically replace `keys/gen-<gen_id>.age` iff its current version matches `expected`.
    fn replace_envelope_cas(
        &self,
        gen_id: u32,
        expected: &EnvelopeVersion,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<EnvelopeVersion, KeyStoreError>>;

    /// Human-readable location string for diagnostics (e.g. `s3://bucket/prefix/keys/gen-1.age`
    /// or `/var/lib/myctx/blobs-encrypted/keys/gen-1.age`).
    fn envelope_location(&self, gen_id: u32) -> String;
}

/// Strictly parse canonical `gen-<N>.age` filename (`N >= 1`, no leading zeros).
pub fn parse_gen_envelope_filename(name: &str) -> Option<u32> {
    let middle = name.strip_prefix("gen-")?.strip_suffix(".age")?;
    if middle.is_empty() || !middle.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if middle.starts_with('0') {
        return None;
    }
    let gen_id: u32 = middle.parse().ok()?;
    if gen_id == 0 {
        return None;
    }
    Some(gen_id)
}

/// Classify a `keys/` entry name into canonical vs non-canonical `gen-*.age` lists.
pub(crate) fn classify_gen_envelope_filename(
    name: &str,
    canonical: &mut Vec<u32>,
    non_canonical: &mut Vec<String>,
) {
    if name.starts_with("gen-") && name.ends_with(".age") {
        if let Some(gen_id) = parse_gen_envelope_filename(name) {
            canonical.push(gen_id);
        } else {
            non_canonical.push(name.to_string());
        }
    }
}

/// Eagerly fetch, decrypt, and constant-time commitment-verify every generation in
/// `encryption.generations` through a [`KeyEnvelopeBackend`], and construct the immutable
/// [`StoreKeyRuntime`]. It does not keep the private `age` keys. The caller drops them.
pub async fn open_runtime_from_envelope_backend(
    encryption: &EncryptionOptions,
    backend: &dyn KeyEnvelopeBackend,
    identities: &AgeIdentities,
) -> Result<Arc<StoreKeyRuntime>, OpenStoreError> {
    let store_id = encryption.store_id;
    let mut gen_keks = HashMap::with_capacity(encryption.generations.len());
    for gen_cfg in &encryption.generations {
        let envelope = backend.read_envelope(gen_cfg.id).await?;
        let kek = decrypt_gen_kek_envelope(
            &envelope.bytes,
            identities,
            store_id,
            gen_cfg.id,
            &gen_cfg.commitment,
        )
        .map_err(|source| OpenStoreError::KeyFile {
            location: backend.envelope_location(gen_cfg.id),
            source: Box::new(source),
        })?;
        gen_keks.insert(gen_cfg.id, Arc::new(kek));
    }

    let runtime = StoreKeyRuntime::new(store_id, encryption.active_gen, gen_keks)
        .map_err(OpenStoreError::Generations)?;
    Ok(Arc::new(runtime))
}

#[cfg(test)]
pub(crate) mod tests {
    use anyhow::Result;
    use myctx_age_keys::{AgeRecipient, ClassicalKeys};
    use myctx_types::StoreId;
    use secrecy::ExposeSecret as _;

    use super::*;
    use crate::crypto::{GenKekEnvelope, encrypt_gen_kek_envelope};
    use crate::options::RecipientPolicy;

    /// The key file of generation 1 for a new store, and who can open it.
    pub(crate) fn new_key() -> Result<(AgeIdentities, StoreId, Vec<u8>)> {
        let identity = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new_pq(identity.to_public().to_string())?;
        let identities = AgeIdentities::parse(
            &identity.to_string().expose_secret().into(),
            ClassicalKeys::Refused,
        )?;
        let store_id = StoreId::now_v7();
        let (envelope, _key, _commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let file = encrypt_gen_kek_envelope(&envelope, &[recipient], RecipientPolicy::PqRequired)?;
        Ok((identities, store_id, file))
    }

    #[test]
    fn parse_gen_envelope_filename_strict() {
        assert_eq!(parse_gen_envelope_filename("gen-1.age"), Some(1));
        assert_eq!(parse_gen_envelope_filename("gen-42.age"), Some(42));
        assert_eq!(parse_gen_envelope_filename("gen-0.age"), None);
        assert_eq!(parse_gen_envelope_filename("gen-01.age"), None);
        assert_eq!(parse_gen_envelope_filename(".gen-1.age.init-abc"), None);
        assert_eq!(parse_gen_envelope_filename("gen-1.age.tmp"), None);
        assert_eq!(parse_gen_envelope_filename("gen-abc.age"), None);
        assert_eq!(parse_gen_envelope_filename("keys/gen-1.age"), None);
    }
}
