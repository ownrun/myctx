//! The files `keys/gen-<N>.age` of an encrypted store. Each has one key of the store.

mod local;
mod s3;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use myctx_age_keys::AgeIdentities;
use myctx_types::blob::BoxFuture;
use tokio::task::JoinError;

pub use self::local::LocalKeyFiles;
pub use self::s3::S3KeyFiles;
use crate::crypto::{KeyFileContents, KeyFileError, StoreKeys};
use crate::layout::LocalStoreError;
use crate::options::EncryptionOptions;
use crate::pinned_dir::DirError;
use crate::s3::S3Error;

/// The version of a key file. With it, a file that changed in the meantime is not replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFileVersion {
    /// The ETag with quotes. `None` if the server did not send one. Such a file can be read, but not
    /// replaced.
    S3Etag(Option<String>),
    /// The SHA-256 of the file in hex.
    LocalSha256(String),
}

impl KeyFileVersion {
    pub fn as_str(&self) -> &str {
        match self {
            Self::S3Etag(Some(v)) | Self::LocalSha256(v) => v.as_str(),
            Self::S3Etag(None) => "",
        }
    }
}

/// A key file as it is stored, with its version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedKeyFile {
    pub bytes: Vec<u8>,
    pub version: KeyFileVersion,
}

/// The key files in `keys/`, from [`KeyFiles::list_generations`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListedGenerations {
    /// Canonical `gen-<N>.age` generation IDs (`N >= 1`, no leading zeros), sorted ascending.
    pub canonical: Vec<u32>,
    /// Non-canonical `gen-*.age` filenames observed in `keys/` (e.g. `gen-07.age`, `gen-0.age`,
    /// `gen-abc.age`), sorted ascending.
    pub non_canonical: Vec<String>,
}

/// Why the key files of a store cannot be listed, read or written. The text is the location of the key,
/// as in [`KeyFiles::location`].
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

/// Where the key files of a store are: in a folder or in S3. It only keeps the files. What is in them, and
/// who can open them, is decided by its callers.
///
/// Of two commands at once, only one can create or replace a file. The exception is an S3 server that has
/// no conditional writes (501): there the file is looked up first and then written.
pub trait KeyFiles: Send + Sync {
    /// List canonical `gen-<N>.age` generation IDs and any non-canonical `gen-*.age` filenames
    /// present in `keys/`, sorted ascending.
    fn list_generations(&self) -> BoxFuture<'_, Result<ListedGenerations, KeyStoreError>>;

    /// At most [`MAX_KEY_FILE_BYTES`] are read.
    fn read(&self, gen_id: u32) -> BoxFuture<'_, Result<VersionedKeyFile, KeyStoreError>>;

    /// Refused if the file already exists.
    fn create(
        &self,
        gen_id: u32,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<KeyFileVersion, KeyStoreError>>;

    /// Refused if the version of the present file is not `expected`.
    fn replace_if_unchanged(
        &self,
        gen_id: u32,
        expected: &KeyFileVersion,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<KeyFileVersion, KeyStoreError>>;

    /// For messages, such as `s3://bucket/prefix/keys/gen-1.age`.
    fn location(&self, gen_id: u32) -> String;
}

/// Strictly parse canonical `gen-<N>.age` filename (`N >= 1`, no leading zeros).
pub fn parse_key_file_name(name: &str) -> Option<u32> {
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
pub(crate) fn classify_key_file_name(
    name: &str,
    canonical: &mut Vec<u32>,
    non_canonical: &mut Vec<String>,
) {
    if name.starts_with("gen-") && name.ends_with(".age") {
        if let Some(gen_id) = parse_key_file_name(name) {
            canonical.push(gen_id);
        } else {
            non_canonical.push(name.to_string());
        }
    }
}

/// Reads and checks the keys of all generations in the settings. The caller drops the private `age` keys.
pub async fn open_store_keys(
    encryption: &EncryptionOptions,
    key_files: &dyn KeyFiles,
    identities: &AgeIdentities,
) -> Result<Arc<StoreKeys>, OpenStoreError> {
    let store_id = encryption.store_id;
    let mut keys = HashMap::with_capacity(encryption.generations.len());
    for gen_cfg in &encryption.generations {
        let file = key_files.read(gen_cfg.id).await?;
        let generation_key = KeyFileContents::open_verified(
            &file.bytes,
            identities,
            store_id,
            gen_cfg.id,
            &gen_cfg.commitment,
        )
        .map_err(|source| OpenStoreError::KeyFile {
            location: key_files.location(gen_cfg.id),
            source: Box::new(source),
        })?;
        keys.insert(gen_cfg.id, Arc::new(generation_key));
    }

    let keys = StoreKeys::new(store_id, encryption.active_gen, keys)
        .map_err(OpenStoreError::Generations)?;
    Ok(Arc::new(keys))
}

#[cfg(test)]
pub(crate) mod tests {
    use anyhow::Result;
    use myctx_age_keys::{AgeRecipient, ClassicalKeys};
    use myctx_types::StoreId;
    use secrecy::ExposeSecret as _;

    use super::*;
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
        let (contents, _key, _commitment) = KeyFileContents::generate(store_id, 1)?;
        let file = contents.seal(&[recipient], RecipientPolicy::PqRequired)?;
        Ok((identities, store_id, file))
    }

    #[test]
    fn only_exact_names_are_key_files() {
        assert_eq!(parse_key_file_name("gen-1.age"), Some(1));
        assert_eq!(parse_key_file_name("gen-42.age"), Some(42));
        assert_eq!(parse_key_file_name("gen-0.age"), None);
        assert_eq!(parse_key_file_name("gen-01.age"), None);
        assert_eq!(parse_key_file_name(".gen-1.age.init-abc"), None);
        assert_eq!(parse_key_file_name("gen-1.age.tmp"), None);
        assert_eq!(parse_key_file_name("gen-abc.age"), None);
        assert_eq!(parse_key_file_name("keys/gen-1.age"), None);
    }
}
