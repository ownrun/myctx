//! How are bytes kept safely?
//!
//! Never knows: Whose bytes they are.
//!
//! Standalone-oriented encrypted blob storage engine.
//!
//! `myctx-blobs` stores opaque blobs on a hardened POSIX local disk (content-addressed or
//! PQ-`age` + `LCB2` streaming-encrypted) or in S3-compatible object storage via a lightweight
//! SigV4 client.
//!
//! Design boundary (keep it so the crate can later be extracted and published as an independent
//! open-source crate):
//! - Zero `unsafe` code.
//! - Zero `axum`/`sqlx`/database coupling and no HTTP server framework. `deny.toml` rejects `axum`,
//!   `sqlx` and `myctx-db`.
//! - Depends only on the leaf `myctx-types`, `myctx-age-keys` and `myctx-secret` crates; never on `myctx-db`,
//!   `myctx-config` or any app/HTTP crate. The caller turns its settings into the types of [`options`].
//! - Public types and errors stay app-agnostic: no RLS, user, session, or MCP concepts, and no
//!   app-specific error mapping (callers map errors at their own boundary).

mod blob_store;
mod crypto;
mod encrypted_store;
mod layout;
mod lcb2_codec;
#[cfg(unix)]
mod local_encrypted_store;
#[cfg(unix)]
pub mod maintenance;
pub mod options;
mod registry;
mod s3;
mod s3_store;
mod safe_fs;
pub mod uploads;

pub use blob_store::{BlobRangeStream, BlobStore, BlobStoreGc, LocalPlaintextBlobStore};
pub use encrypted_store::{EncryptedStore, OpenStoreError};
pub use layout::LocalStoreError;
#[cfg(unix)]
pub use layout::local_store_backup_paths;
pub use lcb2_codec::VerifiedBlobReport;
#[cfg(unix)]
pub use local_encrypted_store::{
    LocalEncryptedBlobStore, LocalEncryptedGcStore, LocalQualifyCheck, LocalQualifyReport,
    TmpSweepStats, run_local_filesystem_qualification,
};
pub use registry::{OpenRegistryError, StoreRegistry};
pub use s3::{S3QualificationReport, run_s3_provider_qualification};
pub use s3_store::{S3EncryptedBlobStore, S3EncryptedGcStore};
#[cfg(unix)]
pub use safe_fs::{OverlapError, validate_local_store_dirfd_overlaps};
