use std::collections::HashSet;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use myctx_age_keys::AgeIdentities;
use myctx_types::blob::{BlobError, BlobMeta, BlobPutResult, BlobRef, BoxFuture};
use myctx_types::{BlobId, StoreId, StoreName};
use tokio::io::AsyncRead;
use tokio::task::JoinError;

use crate::blob_store::{BlobRangeStream, BlobStore};
use crate::crypto::{GenerationKey, KeyFileError, MAX_GEN_ENVELOPE_BYTES, StoreKeyRuntime};
use crate::layout::LocalStoreError;
use crate::lcb2_codec::VerifiedBlobReport;
use crate::local_encrypted_store::LocalEncryptedBlobStore;
use crate::options::{EncryptedStoreOptions, EncryptionOptions, RecipientPolicy, S3Connection};
use crate::s3::{PutCondition, S3Client, S3Error};
use crate::s3_store::S3EncryptedBlobStore;
use crate::safe_fs::DirError;

/// Maximum pagination iterations when listing `keys/gen-*.age` envelopes in S3.
const MAX_KEY_LIST_PAGES: usize = 1000;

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
    pub gen_id: u32,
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

/// Narrow backend abstraction for Tier 1 `keys/gen-<N>.age` envelope storage (RFC 0008 Section 4.2).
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

/// Extract a validated `BlobId` from a `BlobRef` targeting an encrypted store (`S3Encrypted` or
/// `LocalEncrypted`), rejecting mismatched store names and legacy `sha256` refs.
pub(crate) fn extract_encrypted_blob_id(
    store_name: &StoreName,
    blob_ref: &BlobRef,
) -> Result<BlobId, BlobError> {
    match blob_ref {
        BlobRef::StoreV1 { store, blob_id } if store == store_name => Ok(*blob_id),
        BlobRef::StoreV1 { store, .. } => Err(BlobError::BadRequest(format!(
            "Blob reference belongs to store {store:?}, not {store_name:?}."
        ))),
        BlobRef::LocalSha256(_) => Err(BlobError::BadRequest(format!(
            "Local sha256 blob reference cannot be served by encrypted store {store_name:?}."
        ))),
    }
}

/// Enforce `RecipientPolicy` write eligibility and resolve the target (or active) generation KEK.
pub(crate) fn resolve_write_gen_kek(
    store_name: &StoreName,
    policy: RecipientPolicy,
    runtime: &StoreKeyRuntime,
    target_gen_id: Option<u32>,
) -> Result<(u32, Arc<GenerationKey>), BlobError> {
    if policy == RecipientPolicy::LegacyReadOnly {
        return Err(BlobError::Forbidden(format!(
            "Encrypted store {store_name:?} is legacy-read-only and cannot accept writes."
        )));
    }
    match target_gen_id {
        Some(gen_id) => {
            let Some(gen_kek) = runtime.gen_kek(gen_id) else {
                return Err(BlobError::BadRequest(format!(
                    "Generation {gen_id} is not loaded in encrypted store {store_name:?}."
                )));
            };
            Ok((gen_id, Arc::clone(gen_kek)))
        }
        None => Ok(runtime.active_gen_kek()),
    }
}

/// [`KeyEnvelopeBackend`] implementation backed by an S3-compatible bucket.
#[derive(Clone)]
pub struct S3KeyEnvelopeBackend {
    client: S3Client,
    connection: S3Connection,
}

impl std::fmt::Debug for S3KeyEnvelopeBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3KeyEnvelopeBackend")
            .field("bucket", &self.connection.bucket)
            .field("prefix", &self.connection.prefix)
            .finish()
    }
}

impl S3KeyEnvelopeBackend {
    pub fn new(client: S3Client, connection: S3Connection) -> Self {
        Self { client, connection }
    }
}

fn failed(action: &'static str, location: &str) -> impl FnOnce(S3Error) -> KeyStoreError {
    move |source| KeyStoreError::S3 {
        action,
        location: location.to_owned(),
        source,
    }
}

impl KeyEnvelopeBackend for S3KeyEnvelopeBackend {
    fn list_generations(&self) -> BoxFuture<'_, Result<ListedGenerations, KeyStoreError>> {
        Box::pin(async move {
            let keys_dir = self.connection.prefix.join_key("keys");
            let prefix = format!("{keys_dir}/");
            let location = format!("s3://{}/{prefix}", self.connection.bucket);
            let mut canonical = Vec::new();
            let mut non_canonical = Vec::new();
            let mut cursor: Option<String> = None;
            let mut seen_tokens: HashSet<String> = HashSet::new();
            let mut pages = 0usize;

            loop {
                pages += 1;
                if pages > MAX_KEY_LIST_PAGES {
                    return Err(KeyStoreError::BrokenList(location));
                }
                let page = self
                    .client
                    .list_objects_v2(&prefix, cursor.as_deref(), 1000)
                    .await
                    .map_err(failed("listing the keys at", &location))?;
                page.objects.into_iter().for_each(|obj| {
                    if let Some(rel) = obj.key.strip_prefix(&prefix) {
                        classify_gen_envelope_filename(rel, &mut canonical, &mut non_canonical);
                    }
                });
                if page.is_truncated {
                    let next = page
                        .next_continuation_token
                        .filter(|next| !next.is_empty() && seen_tokens.insert(next.clone()));
                    let Some(next) = next else {
                        return Err(KeyStoreError::BrokenList(location));
                    };
                    cursor = Some(next);
                } else {
                    break;
                }
            }

            canonical.sort_unstable();
            canonical.dedup();
            non_canonical.sort();
            non_canonical.dedup();
            Ok(ListedGenerations {
                canonical,
                non_canonical,
            })
        })
    }

    fn read_envelope(
        &self,
        gen_id: u32,
    ) -> BoxFuture<'_, Result<VersionedEnvelope, KeyStoreError>> {
        Box::pin(async move {
            let key = self.connection.gen_key_object_key(gen_id);
            let location = self.envelope_location(gen_id);
            let resp = match self.client.get_object(&key, None, None).await {
                Err(S3Error::NotFound { .. }) => return Err(KeyStoreError::Missing(location)),
                resp => resp.map_err(failed("reading", &location))?,
            };
            let etag = resp.etag.clone();
            let bytes = resp
                .into_bytes_bounded(MAX_GEN_ENVELOPE_BYTES)
                .await
                .map_err(failed("reading", &location))?;
            Ok(VersionedEnvelope {
                gen_id,
                bytes: bytes.to_vec(),
                version: EnvelopeVersion::S3Etag(etag),
            })
        })
    }

    fn create_envelope_exclusive(
        &self,
        gen_id: u32,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<EnvelopeVersion, KeyStoreError>> {
        let payload = Bytes::copy_from_slice(bytes);
        Box::pin(async move {
            let key = self.connection.gen_key_object_key(gen_id);
            let location = self.envelope_location(gen_id);
            let out = match self
                .client
                .put_object(
                    &key,
                    payload.clone(),
                    Some("application/octet-stream"),
                    PutCondition::IfNoneMatchStar,
                )
                .await
            {
                Ok(out) => out,
                Err(err) if err.is_precondition_failed() => {
                    return Err(KeyStoreError::Exists(location));
                }
                Err(err) if err.is_not_implemented() => {
                    tracing::warn!(
                        bucket = self.client.bucket(),
                        key = %key,
                        gen_id,
                        "S3 provider returned 501 NotImplemented for If-None-Match: *; \
                         falling back to HeadObject pre-check + unconditional PutObject (ensure bucket versioning is enabled)"
                    );
                    if self
                        .client
                        .head_object(&key)
                        .await
                        .map_err(failed("looking for", &location))?
                        .is_some()
                    {
                        return Err(KeyStoreError::Exists(location));
                    }
                    self.client
                        .put_object(
                            &key,
                            payload,
                            Some("application/octet-stream"),
                            PutCondition::None,
                        )
                        .await
                        .map_err(failed("creating", &location))?
                }
                Err(err) => return Err(failed("creating", &location)(err)),
            };
            Ok(EnvelopeVersion::S3Etag(Some(out.etag)))
        })
    }

    fn replace_envelope_cas(
        &self,
        gen_id: u32,
        expected: &EnvelopeVersion,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<EnvelopeVersion, KeyStoreError>> {
        let expected = expected.clone();
        let payload = Bytes::copy_from_slice(bytes);
        Box::pin(async move {
            let key = self.connection.gen_key_object_key(gen_id);
            let location = self.envelope_location(gen_id);
            let EnvelopeVersion::S3Etag(Some(expected_etag)) = expected else {
                return Err(KeyStoreError::UnknownVersion(location));
            };
            let out = match self
                .client
                .put_object(
                    &key,
                    payload.clone(),
                    Some("application/octet-stream"),
                    PutCondition::IfMatch(expected_etag.clone()),
                )
                .await
            {
                Ok(out) => out,
                Err(S3Error::NotFound { .. }) => return Err(KeyStoreError::Missing(location)),
                Err(err) if err.is_precondition_failed() => {
                    return Err(KeyStoreError::Changed(location));
                }
                Err(err) if err.is_not_implemented() => {
                    tracing::warn!(
                        bucket = self.client.bucket(),
                        key = %key,
                        gen_id,
                        "S3 provider returned 501 NotImplemented for If-Match on PutObject; \
                         falling back to HeadObject ETag check + unconditional PutObject (ensure bucket versioning is enabled)"
                    );
                    let head = self
                        .client
                        .head_object(&key)
                        .await
                        .map_err(failed("looking for", &location))?;
                    let Some(head) = head else {
                        return Err(KeyStoreError::Missing(location));
                    };
                    let Some(etag) = head.etag else {
                        return Err(KeyStoreError::UnknownVersion(location));
                    };
                    if etag != expected_etag {
                        return Err(KeyStoreError::Changed(location));
                    }
                    self.client
                        .put_object(
                            &key,
                            payload,
                            Some("application/octet-stream"),
                            PutCondition::None,
                        )
                        .await
                        .map_err(failed("replacing", &location))?
                }
                Err(err) => return Err(failed("replacing", &location)(err)),
            };
            Ok(EnvelopeVersion::S3Etag(Some(out.etag)))
        })
    }

    fn envelope_location(&self, gen_id: u32) -> String {
        let key = self.connection.gen_key_object_key(gen_id);
        format!("s3://{}/{key}", self.connection.bucket)
    }
}

/// Unified handle over any application-encrypted (`LCB2` + `age 0.13` PQ) blob store backend
/// (RFC 0008 Section 4.2).
#[derive(Clone, Debug)]
pub enum EncryptedStore {
    S3(Arc<S3EncryptedBlobStore>),
    Local(Arc<LocalEncryptedBlobStore>),
}

impl EncryptedStore {
    /// Open the store and all its generations. `identities` are not kept.
    pub async fn open(
        store_name: StoreName,
        options: EncryptedStoreOptions,
        identities: &AgeIdentities,
    ) -> Result<Self, OpenStoreError> {
        Ok(match options {
            EncryptedStoreOptions::Local(local) => Self::Local(Arc::new(
                LocalEncryptedBlobStore::open(store_name, *local, identities).await?,
            )),
            EncryptedStoreOptions::S3 { store, credentials } => Self::S3(Arc::new(
                S3EncryptedBlobStore::open(store_name, *store, &credentials, identities).await?,
            )),
        })
    }

    pub fn store_name(&self) -> &StoreName {
        match self {
            Self::S3(s) => s.store_name(),
            Self::Local(l) => l.store_name(),
        }
    }

    pub fn encryption(&self) -> &EncryptionOptions {
        match self {
            Self::S3(s) => &s.options().encryption,
            Self::Local(l) => &l.options().encryption,
        }
    }

    pub fn store_id(&self) -> StoreId {
        self.encryption().store_id
    }

    /// What is unusual about the keys and the name of this store, but does not stop it.
    pub async fn warnings(&self) -> Result<Vec<String>, KeyStoreError> {
        let (listed, location, marker) = match self {
            Self::S3(s) => (
                s.key_envelope_backend().list_generations().await?,
                "S3",
                None,
            ),
            Self::Local(l) => (
                l.key_envelope_backend().list_generations().await?,
                "keys/",
                Some(l.marker()),
            ),
        };
        let encryption = self.encryption();
        let min_next_gen = encryption.min_next_gen;
        let renamed = marker
            .filter(|marker| &marker.initial_store_name != self.store_name())
            .map(|marker| {
                format!(
                    "marker initial_store_name {:?} differs from configured store name {:?} \
                     (destructive gc-blobs will fail closed until names align)",
                    marker.initial_store_name,
                    self.store_name()
                )
            });
        let other_names = listed
            .non_canonical
            .iter()
            .map(|name| format!("non-canonical key filename {name:?} in {location}"));
        let unlisted = listed
            .canonical
            .iter()
            .filter(|id| encryption.generation(**id).is_none())
            .map(|id| format!("unlisted/retired gen-{id}.age present in {location}"));
        let too_new = listed
            .canonical
            .iter()
            .filter(|id| **id >= min_next_gen)
            .map(|id| {
                format!("gen-{id}.age in {location} has id >= min_next_gen ({min_next_gen})")
            });
        Ok(renamed
            .into_iter()
            .chain(other_names)
            .chain(unlisted)
            .chain(too_new)
            .collect())
    }

    /// Encrypt and write a stream explicitly under `target_gen_id`.
    pub async fn put_with_gen(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
        target_gen_id: u32,
    ) -> Result<BlobPutResult, BlobError> {
        match self {
            Self::S3(s) => s.put_with_gen(reader, max_bytes, target_gen_id).await,
            Self::Local(l) => l.put_with_gen(reader, max_bytes, target_gen_id).await,
        }
    }

    /// Verify a single `LCB2` blob's 160-byte EOF footer (and optionally every encrypted record +
    /// whole-object SHA-256).
    pub async fn verify_blob(
        &self,
        blob_id: BlobId,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
        headers_only: bool,
    ) -> Result<VerifiedBlobReport, BlobError> {
        match self {
            Self::S3(s) => {
                s.verify_blob(
                    blob_id,
                    expected_external_size,
                    expected_sha256,
                    headers_only,
                )
                .await
            }
            Self::Local(l) => {
                l.verify_blob(
                    blob_id,
                    expected_external_size,
                    expected_sha256,
                    headers_only,
                )
                .await
            }
        }
    }
}

impl BlobStore for EncryptedStore {
    fn put(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<BlobPutResult, BlobError>> {
        match self {
            Self::S3(s) => s.put(reader, max_bytes),
            Self::Local(l) => l.put(reader, max_bytes),
        }
    }

    fn open_range(
        &self,
        blob_ref: &BlobRef,
        start: u64,
        end_inclusive: Option<u64>,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> BoxFuture<'_, Result<BlobRangeStream, BlobError>> {
        match self {
            Self::S3(s) => s.open_range(
                blob_ref,
                start,
                end_inclusive,
                expected_external_size,
                expected_sha256,
            ),
            Self::Local(l) => l.open_range(
                blob_ref,
                start,
                end_inclusive,
                expected_external_size,
                expected_sha256,
            ),
        }
    }

    fn stat(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<BlobMeta>, BlobError>> {
        match self {
            Self::S3(s) => s.stat(blob_ref),
            Self::Local(l) => l.stat(blob_ref),
        }
    }

    fn delete(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, BlobError>> {
        match self {
            Self::S3(s) => s.delete(blob_ref),
            Self::Local(l) => l.delete(blob_ref),
        }
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use myctx_test_stores::MockS3Server;

    use super::*;
    use crate::s3::tests::test_s3_connection_and_creds;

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

    fn s3_keys(mock: &MockS3Server) -> Result<S3KeyEnvelopeBackend> {
        let (connection, login) =
            test_s3_connection_and_creds(mock.endpoint(), mock.bucket(), 120)?;
        let client = S3Client::new(&connection, &login)?;
        Ok(S3KeyEnvelopeBackend::new(client, connection))
    }

    #[tokio::test]
    async fn the_list_of_keys_in_s3_has_only_exact_names() -> Result<()> {
        let mock = MockS3Server::start("key-names").await?;
        [
            "gen-1.age",
            "gen-2.age",
            "gen-0.age",
            "gen-07.age",
            "other.txt",
        ]
        .into_iter()
        .for_each(|name| {
            mock.put_raw_object(&format!("prod/keys/{name}"), b"key".to_vec());
        });
        assert_eq!(
            s3_keys(&mock)?.list_generations().await?,
            ListedGenerations {
                canonical: vec![1, 2],
                non_canonical: vec!["gen-0.age".to_string(), "gen-07.age".to_string()],
            }
        );
        Ok(())
    }

    #[tokio::test]
    async fn s3_replaces_a_key_only_if_its_version_is_known() -> Result<()> {
        let mock = MockS3Server::start("key-versions").await?;
        let backend = s3_keys(&mock)?;
        // Backblaze B2 refuses a condition with 501.
        for (gen_id, refuses_conditions) in [(1, false), (2, true)] {
            mock.set_reject_conditional_put(refuses_conditions);
            let missing = backend.read_envelope(gen_id).await;
            assert!(matches!(missing, Err(KeyStoreError::Missing(_))));
            let other_version = EnvelopeVersion::S3Etag(Some("\"stale\"".to_string()));
            let missing = backend
                .replace_envelope_cas(gen_id, &other_version, b"stale")
                .await;
            assert!(matches!(missing, Err(KeyStoreError::Missing(_))));
            backend.create_envelope_exclusive(gen_id, b"first").await?;
            let second = backend.create_envelope_exclusive(gen_id, b"second").await;
            assert!(matches!(second, Err(KeyStoreError::Exists(_))));
            let stale = backend
                .replace_envelope_cas(gen_id, &other_version, b"stale")
                .await;
            assert!(matches!(stale, Err(KeyStoreError::Changed(_))));

            mock.set_omit_etags(true);
            let unknown = backend.read_envelope(gen_id).await?;
            mock.set_omit_etags(false);
            assert_eq!(unknown.version, EnvelopeVersion::S3Etag(None));
            assert_eq!(unknown.version.as_str(), "");
            let refused = backend
                .replace_envelope_cas(gen_id, &unknown.version, b"unknown")
                .await;
            assert!(matches!(refused, Err(KeyStoreError::UnknownVersion(_))));

            let current = backend.read_envelope(gen_id).await?;
            assert_eq!(current.bytes, b"first");
            if refuses_conditions {
                // Nobody can say whether the key has changed.
                mock.set_omit_etags(true);
                let refused = backend
                    .replace_envelope_cas(gen_id, &current.version, b"unknown")
                    .await;
                mock.set_omit_etags(false);
                assert!(matches!(refused, Err(KeyStoreError::UnknownVersion(_))));
            }
            backend
                .replace_envelope_cas(gen_id, &current.version, b"replaced")
                .await?;
            assert_eq!(backend.read_envelope(gen_id).await?.bytes, b"replaced");
        }
        Ok(())
    }
}
