use anyhow::{Context as _, Result};
use myctx_types::blob::BoxFuture;
use rustix::fs::FileType;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use crate::blob_store::encode_hex_lower;
use crate::crypto::MAX_GEN_ENVELOPE_BYTES;
use crate::encrypted_store::{
    EnvelopeVersion, KeyEnvelopeBackend, ListedGenerations, VersionedEnvelope,
    classify_gen_envelope_filename, parse_gen_envelope_filename,
};
use crate::safe_fs::{SafeDir, StoreLockGuard, StoreLockHandle, StoreLockMode, WeakStoreLock};

/// [`KeyEnvelopeBackend`] implementation backed by `<blob_dir>/keys/` via [`SafeDir`].
///
/// Stages all temporary envelope files strictly inside `keys/` so separate `keys/` mounts never
/// fail with `EXDEV`.
#[derive(Clone, Debug)]
pub struct LocalKeyEnvelopeBackend {
    keys_dir: SafeDir,
    lock_ref: Option<WeakStoreLock>,
}

impl LocalKeyEnvelopeBackend {
    pub fn new(keys_dir: SafeDir) -> Self {
        Self {
            keys_dir,
            lock_ref: None,
        }
    }

    /// Construct a `LocalKeyEnvelopeBackend` bound to an active exclusive [`StoreLockGuard`].
    ///
    /// Does not keep the lock alive while idle (holds a weak reference), and upgrades to a strong
    /// [`StoreLockHandle`] inside every blocking mutation closure so async cancellation cannot
    /// release the flock before an in-flight filesystem mutation completes.
    pub fn with_lock(keys_dir: SafeDir, lock: &StoreLockGuard) -> Self {
        Self {
            keys_dir,
            lock_ref: Some(lock.downgrade()),
        }
    }

    pub fn keys_dir(&self) -> &SafeDir {
        &self.keys_dir
    }

    fn upgrade_lock_if_bound(&self) -> Result<Option<StoreLockHandle>> {
        let Some(ref weak) = self.lock_ref else {
            return Ok(None);
        };
        if weak.mode() != StoreLockMode::Exclusive {
            anyhow::bail!(
                "key envelope mutation on store {:?} requires an exclusive maintenance lock",
                weak.store_name()
            );
        }
        let handle = weak.upgrade().ok_or_else(|| {
            anyhow::anyhow!(
                "exclusive maintenance lock for store {:?} was released before key envelope mutation",
                weak.store_name()
            )
        })?;
        Ok(Some(handle))
    }

    fn read_envelope_sync(&self, gen_id: u32) -> Result<VersionedEnvelope> {
        let filename = format!("gen-{gen_id}.age");
        let Some(bytes) = self
            .keys_dir
            .read_owner_only_regular_file_bounded(&filename, MAX_GEN_ENVELOPE_BYTES)
            .with_context(|| {
                format!(
                    "failed reading generation {gen_id} KEK envelope {}",
                    self.keys_dir.path().join(&filename).display()
                )
            })?
        else {
            anyhow::bail!(
                "generation {gen_id} KEK envelope {} not found",
                self.keys_dir.path().join(&filename).display()
            );
        };
        let sha_hex = encode_hex_lower(&Sha256::digest(&bytes));
        Ok(VersionedEnvelope {
            gen_id,
            bytes,
            version: EnvelopeVersion::LocalSha256(sha_hex),
        })
    }
}

impl KeyEnvelopeBackend for LocalKeyEnvelopeBackend {
    fn list_generations(&self) -> BoxFuture<'_, Result<ListedGenerations>> {
        let keys_dir = self.keys_dir.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<ListedGenerations> {
                let names = keys_dir.read_dir_names().with_context(|| {
                    format!("failed enumerating keys dir {}", keys_dir.path().display())
                })?;
                let mut canonical = Vec::new();
                let mut non_canonical = Vec::new();
                names.into_iter().try_for_each(|name| {
                    if let Some(gen_id) = parse_gen_envelope_filename(&name) {
                        let Some(st) = keys_dir.lstat_child(&name)? else {
                            return anyhow::Ok(());
                        };
                        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                            non_canonical.push(format!("{name} (non-regular)"));
                            return anyhow::Ok(());
                        }
                        canonical.push(gen_id);
                    } else {
                        classify_gen_envelope_filename(&name, &mut canonical, &mut non_canonical);
                    }
                    anyhow::Ok(())
                })?;
                canonical.sort_unstable();
                canonical.dedup();
                non_canonical.sort();
                non_canonical.dedup();
                Ok(ListedGenerations {
                    canonical,
                    non_canonical,
                })
            })
            .await
            .map_err(|e| anyhow::anyhow!("list_generations task failed: {e}"))?
        })
    }

    fn read_envelope(&self, gen_id: u32) -> BoxFuture<'_, Result<VersionedEnvelope>> {
        let this = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || this.read_envelope_sync(gen_id))
                .await
                .map_err(|e| anyhow::anyhow!("read_envelope task failed: {e}"))?
        })
    }

    fn create_envelope_exclusive(
        &self,
        gen_id: u32,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<EnvelopeVersion>> {
        let this = self.clone();
        let payload = bytes.to_vec();
        Box::pin(async move {
            if payload.is_empty() || payload.len() > MAX_GEN_ENVELOPE_BYTES {
                anyhow::bail!(
                    "generation {gen_id} envelope size {} out of valid range 1..={MAX_GEN_ENVELOPE_BYTES}",
                    payload.len()
                );
            }
            let lock_handle = this.upgrade_lock_if_bound()?;
            let keys_dir = this.keys_dir.clone();
            tokio::task::spawn_blocking(move || -> Result<EnvelopeVersion> {
                let _lock = lock_handle;
                let final_name = format!("gen-{gen_id}.age");
                let tmp_name = format!(".gen-{gen_id}.age.init-{}", Uuid::now_v7());
                let _ = keys_dir
                    .write_and_publish_no_replace_0600(&tmp_name, &final_name, &payload)
                    .with_context(|| {
                        format!(
                            "failed publishing generation {gen_id} envelope {}",
                            keys_dir.path().join(&final_name).display()
                        )
                    })?;
                let sha_hex = encode_hex_lower(&Sha256::digest(&payload));
                Ok(EnvelopeVersion::LocalSha256(sha_hex))
            })
            .await
            .map_err(|e| anyhow::anyhow!("create_envelope_exclusive task failed: {e}"))?
        })
    }

    fn replace_envelope_cas(
        &self,
        gen_id: u32,
        expected: &EnvelopeVersion,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<EnvelopeVersion>> {
        let this = self.clone();
        let expected = expected.clone();
        let payload = bytes.to_vec();
        Box::pin(async move {
            let EnvelopeVersion::LocalSha256(expected_sha) = expected else {
                anyhow::bail!(
                    "LocalKeyEnvelopeBackend::replace_envelope_cas requires EnvelopeVersion::LocalSha256"
                );
            };
            if payload.is_empty() || payload.len() > MAX_GEN_ENVELOPE_BYTES {
                anyhow::bail!(
                    "generation {gen_id} envelope size {} out of valid range 1..={MAX_GEN_ENVELOPE_BYTES}",
                    payload.len()
                );
            }
            let lock_handle = this.upgrade_lock_if_bound()?;
            tokio::task::spawn_blocking(move || -> Result<EnvelopeVersion> {
                let _lock = lock_handle;
                let current = this.read_envelope_sync(gen_id)?;
                if !bool::from(
                    current
                        .version
                        .as_str()
                        .as_bytes()
                        .ct_eq(expected_sha.as_bytes()),
                ) {
                    anyhow::bail!(
                        "CAS mismatch replacing generation {gen_id} envelope {}: expected SHA-256 \
                         {}, observed {}",
                        this.keys_dir
                            .path()
                            .join(format!("gen-{gen_id}.age"))
                            .display(),
                        expected_sha,
                        current.version.as_str()
                    );
                }

                let final_name = format!("gen-{gen_id}.age");
                let tmp_name = format!(".gen-{gen_id}.age.rewrap-{}", Uuid::now_v7());
                this.keys_dir
                    .write_and_replace_atomic_0600(&tmp_name, &final_name, &payload)
                    .with_context(|| {
                        format!(
                            "failed replacing generation {gen_id} envelope {}",
                            this.keys_dir.path().join(&final_name).display()
                        )
                    })?;

                let new_sha = encode_hex_lower(&Sha256::digest(&payload));
                Ok(EnvelopeVersion::LocalSha256(new_sha))
            })
            .await
            .map_err(|e| anyhow::anyhow!("replace_envelope_cas task failed: {e}"))?
        })
    }

    fn envelope_location(&self, gen_id: u32) -> String {
        self.keys_dir
            .path()
            .join(format!("gen-{gen_id}.age"))
            .display()
            .to_string()
    }
}
