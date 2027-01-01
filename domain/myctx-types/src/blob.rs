use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};
use strum::{AsRefStr, Display, EnumString, IntoStaticStr, VariantArray};

use crate::storage::{
    BlobId, GenerationCommitment, GenerationId, Sha256Hex, StoreBlobUri, StoreId, StoreName,
};

/// Convenience boxed future alias for object-safe async traits across `db`, `files`, `oauth`, and `mcp`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Storage-layer error returned by blob parsing and blob storage engines.
#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    #[error("{0}")]
    BadRequest(String),

    #[error("{0}")]
    Forbidden(String),

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    PayloadTooLarge(String),

    #[error("i/o error")]
    Io(#[from] std::io::Error),

    #[error("internal error")]
    Internal(#[from] anyhow::Error),
}

/// Whether a file has stored contents or only links to another system.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    AsRefStr,
    IntoStaticStr,
    Display,
    EnumString,
    VariantArray,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum FileStorageKind {
    Blob,
    External,
}

impl FileStorageKind {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Typed reference to a server-managed blob across local filesystem and named remote stores.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BlobRef {
    /// Legacy/local content-addressed blob: `blob:sha256/<64-lowercase-hex>`.
    LocalSha256(Sha256Hex),
    /// Named remote store blob (v1 URI; payload format LCB2): `store:<name>/v1/<uuidv7>`.
    StoreV1 { store: StoreName, blob_id: BlobId },
}

impl BlobRef {
    /// Parse a managed blob URI (`blob:sha256/<64-hex>` or `store:<name>/v1/<uuidv7>`).
    pub fn parse(uri: &str) -> Option<Self> {
        if let Some(hex) = uri.strip_prefix("blob:sha256/") {
            let sha = Sha256Hex::try_new(hex).ok()?;
            return Some(Self::LocalSha256(sha));
        }
        if let Ok(parsed) = StoreBlobUri::parse(uri) {
            return Some(Self::StoreV1 {
                store: parsed.store_name().clone(),
                blob_id: parsed.blob_id(),
            });
        }
        None
    }

    /// Alias for [`BlobRef::parse`].
    pub fn parse_uri(uri: &str) -> Option<Self> {
        Self::parse(uri)
    }

    /// Format into the form of `context.record_versions.external_uri`.
    pub fn to_uri(&self) -> String {
        self.to_string()
    }

    /// Return the named store for `StoreV1` references, or `None` for legacy `LocalSha256`.
    pub fn store_name(&self) -> Option<&StoreName> {
        match self {
            Self::LocalSha256(_) => None,
            Self::StoreV1 { store, .. } => Some(store),
        }
    }

    /// The ID of this file in the encrypted store `name`. Refused for a file of another store, and for one
    /// of an unencrypted store, which has a checksum and no ID.
    pub fn blob_id_in(&self, name: &StoreName) -> Result<BlobId, BlobError> {
        match self {
            Self::StoreV1 { store, blob_id } if store == name => Ok(*blob_id),
            Self::StoreV1 { store, .. } => Err(BlobError::BadRequest(format!(
                "Blob reference belongs to store {store:?}, not {name:?}."
            ))),
            Self::LocalSha256(_) => Err(BlobError::BadRequest(format!(
                "Local sha256 blob reference cannot be served by encrypted store {name:?}."
            ))),
        }
    }
}

impl fmt::Display for BlobRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalSha256(hex) => write!(f, "blob:sha256/{hex}"),
            Self::StoreV1 { store, blob_id } => write!(f, "store:{store}/v1/{blob_id}"),
        }
    }
}

impl FromStr for BlobRef {
    type Err = BlobError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            BlobError::BadRequest(
                "Invalid managed blob URI (expected blob:sha256/<64-hex> or store:<name>/v1/<uuidv7>)."
                    .to_string(),
            )
        })
    }
}

impl Serialize for BlobRef {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for BlobRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).ok_or_else(|| serde::de::Error::custom("invalid managed blob URI"))
    }
}

/// Result of writing a blob to the active default store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobPutResult {
    pub blob_ref: BlobRef,
    pub sha256_hex: Sha256Hex,
    /// Plaintext byte length `L_p` (persisted into `context.blobs.size_bytes`).
    pub size_bytes: u64,
    /// Backend stored/ciphertext byte size when tracked (e.g. `L_c` for `LCB2` S3 objects,
    /// or `None` for local filesystem blobs).
    pub stored_size_bytes: Option<u64>,
}

/// What an encrypted store needs to go on with an upload in parts, in the form it is saved between the requests.
///
/// Whoever saves it must protect it from changes. The store checks that it is its own, and that its prefix and the key
/// are the same. The wrapped key opens only for the same store, generation, blob and size. But a checkpoint of another
/// upload is not noticed, and gives the file a wrong hash.
#[derive(Clone)]
pub struct SavedUpload {
    pub store_id: StoreId,
    pub blob_id: BlobId,
    pub s3_key: String,
    /// Empty until S3 opened the upload.
    pub s3_upload_id: Option<String>,
    pub chunks_per_part: u32,
    pub gen_id: GenerationId,
    pub gen_commitment: GenerationCommitment,
    /// The key of the file, encrypted with the key of the store. Empty once the upload ended.
    pub encrypted_dek: Option<Vec<u8>>,
    pub total_size_bytes: u64,
    pub part_size_bytes: u64,
    pub total_parts: u32,
    /// The running hash after the last part that was stored. Empty after the final one.
    pub sha256_checkpoint: Option<Vec<u8>>,
    /// The hash of the whole file, once the final part was stored.
    pub computed_sha256: Option<Sha256Hex>,
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::valid_lowercase_hex(format!("blob:sha256/{}", "a".repeat(64)), Some("a".repeat(64)))]
    #[case::valid_digits_and_hex(
        format!("blob:sha256/{}", "0123456789abcdef".repeat(4)),
        Some("0123456789abcdef".repeat(4))
    )]
    #[case::rejects_uppercase(format!("blob:sha256/{}", "A".repeat(64)), None)]
    #[case::rejects_short_63(format!("blob:sha256/{}", "a".repeat(63)), None)]
    #[case::rejects_long_65(format!("blob:sha256/{}", "a".repeat(65)), None)]
    #[case::rejects_non_hex(format!("blob:sha256/{}g", "a".repeat(63)), None)]
    #[case::rejects_traversal("blob:sha256/../../etc/passwd".to_string(), None)]
    #[case::rejects_other_scheme("paperless:doc/142".to_string(), None)]
    #[case::rejects_short_literal("blob:sha256/abc".to_string(), None)]
    fn blob_uri_parser_cases(#[case] uri: String, #[case] expected: Option<String>) {
        let parsed = match BlobRef::parse(&uri) {
            Some(BlobRef::LocalSha256(sha256)) => Some(sha256.to_string()),
            _ => None,
        };
        assert_eq!(parsed, expected);
    }

    #[rstest]
    #[case::the_same_store("store:local_enc/v1/01950a1b-0000-7000-8000-000000000001".into(), true)]
    #[case::another_store("store:my_r2/v1/01950a1b-0000-7000-8000-000000000001".into(), false)]
    #[case::an_unencrypted_store(format!("blob:sha256/{}", "a".repeat(64)), false)]
    fn a_blob_id_is_only_for_its_own_store(
        #[case] uri: String,
        #[case] found: bool,
    ) -> anyhow::Result<()> {
        let id = BlobId::parse("01950a1b-0000-7000-8000-000000000001")?;
        let result = uri
            .parse::<BlobRef>()?
            .blob_id_in(&StoreName::try_new("local_enc")?);
        if found {
            assert_eq!(result?, id);
        } else {
            assert!(
                matches!(result, Err(BlobError::BadRequest(_))),
                "{result:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn blob_ref_parses_local_and_store_v1_and_rejects_external() -> anyhow::Result<()> {
        let sha_hex = "0123456789abcdef".repeat(4);
        let local_uri = format!("blob:sha256/{sha_hex}");
        let local_ref =
            BlobRef::parse(&local_uri).ok_or_else(|| anyhow::anyhow!("local URI must parse"))?;
        assert_eq!(local_ref.to_uri(), local_uri);
        assert_eq!(local_ref.store_name(), None);
        assert_eq!(local_uri.parse::<BlobRef>()?, local_ref);

        let bid = BlobId::now_v7();
        let store_uri = format!("store:my_r2/v1/{bid}");
        let store_ref = BlobRef::parse_uri(&store_uri)
            .ok_or_else(|| anyhow::anyhow!("store URI must parse"))?;
        assert_eq!(store_ref.to_uri(), store_uri);
        assert_eq!(store_ref.store_name().map(StoreName::as_str), Some("my_r2"));
        assert_eq!(store_uri.parse::<BlobRef>()?, store_ref);

        // Serde roundtrip
        let json = serde_json::to_string(&store_ref)?;
        assert_eq!(serde_json::from_str::<BlobRef>(&json)?, store_ref);

        // Serde invalid error preserves exact custom message
        let serde_err = serde_json::from_str::<BlobRef>("\"paperless:doc/42\"")
            .err()
            .ok_or_else(|| anyhow::anyhow!("invalid URI must fail serde"))?;
        assert!(serde_err.to_string().contains("invalid managed blob URI"));

        // FromStr returns BlobError::BadRequest
        let parse_err = "paperless:doc/42"
            .parse::<BlobRef>()
            .err()
            .ok_or_else(|| anyhow::anyhow!("invalid URI must fail FromStr"))?;
        assert!(matches!(parse_err, BlobError::BadRequest(_)));

        // External/malformed URIs are NOT managed blobs
        [
            "paperless:doc/42",
            "immich:asset/123",
            "https://example.com/file.pdf",
            "store:My_R2/v1/01950a1b-0000-7000-8000-000000000001",
            "store:my-r2/v1/01950a1b-0000-7000-8000-000000000001",
            "store:my_r2/v1/550e8400-e29b-41d4-a716-446655440000",
            "blob:sha256/../../etc/passwd",
        ]
        .into_iter()
        .for_each(|bad| {
            assert_eq!(BlobRef::parse(bad), None, "must reject {bad}");
        });
        Ok(())
    }
}
