use myctx_types::blob::BoxFuture;
use rustix::fs::FileType;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use crate::crypto::MAX_GEN_ENVELOPE_BYTES;
use crate::key_files::{
    EnvelopeVersion, KeyEnvelopeBackend, KeyStoreError, ListedGenerations, VersionedEnvelope,
    classify_gen_envelope_filename, parse_gen_envelope_filename,
};
use crate::pinned_dir::{DirError, SafeDir};

/// [`KeyEnvelopeBackend`] implementation backed by `<blob_dir>/keys/` via [`SafeDir`].
///
/// Stages all temporary envelope files strictly inside `keys/` so separate `keys/` mounts never
/// fail with `EXDEV`.
#[derive(Clone, Debug)]
pub struct LocalKeyEnvelopeBackend {
    keys_dir: SafeDir,
}

impl LocalKeyEnvelopeBackend {
    pub fn new(keys_dir: SafeDir) -> Self {
        Self { keys_dir }
    }

    fn read_envelope_sync(&self, gen_id: u32) -> Result<VersionedEnvelope, KeyStoreError> {
        let filename = format!("gen-{gen_id}.age");
        let Some(bytes) = self
            .keys_dir
            .read_owner_only_regular_file_bounded(&filename, MAX_GEN_ENVELOPE_BYTES)?
        else {
            return Err(KeyStoreError::Missing(self.envelope_location(gen_id)));
        };
        let sha_hex = hex::encode(Sha256::digest(&bytes));
        Ok(VersionedEnvelope {
            bytes,
            version: EnvelopeVersion::LocalSha256(sha_hex),
        })
    }
}

async fn blocking<T: Send + 'static>(
    location: String,
    work: impl FnOnce() -> Result<T, KeyStoreError> + Send + 'static,
) -> Result<T, KeyStoreError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|source| KeyStoreError::Task { location, source })?
}

impl KeyEnvelopeBackend for LocalKeyEnvelopeBackend {
    fn list_generations(&self) -> BoxFuture<'_, Result<ListedGenerations, KeyStoreError>> {
        let keys_dir = self.keys_dir.clone();
        Box::pin(async move {
            let location = keys_dir.path().display().to_string();
            blocking(location, move || {
                let names = keys_dir
                    .read_dir_names()
                    .map_err(|err| DirError::io("listing the keys in", keys_dir.path(), err))?;
                let mut canonical = Vec::new();
                let mut non_canonical = Vec::new();
                names.into_iter().try_for_each(|name| {
                    if let Some(gen_id) = parse_gen_envelope_filename(&name) {
                        let Some(st) = keys_dir.lstat_child(&name).map_err(|err| {
                            DirError::io("finding", keys_dir.path().join(&name), err)
                        })?
                        else {
                            return Ok(());
                        };
                        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                            non_canonical.push(format!("{name} (non-regular)"));
                            return Ok(());
                        }
                        canonical.push(gen_id);
                    } else {
                        classify_gen_envelope_filename(&name, &mut canonical, &mut non_canonical);
                    }
                    Ok::<_, DirError>(())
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
        })
    }

    fn read_envelope(
        &self,
        gen_id: u32,
    ) -> BoxFuture<'_, Result<VersionedEnvelope, KeyStoreError>> {
        let this = self.clone();
        Box::pin(async move {
            let location = this.envelope_location(gen_id);
            blocking(location, move || this.read_envelope_sync(gen_id)).await
        })
    }

    fn create_envelope_exclusive(
        &self,
        gen_id: u32,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<EnvelopeVersion, KeyStoreError>> {
        let this = self.clone();
        let payload = bytes.to_vec();
        Box::pin(async move {
            blocking(this.envelope_location(gen_id), move || {
                let final_name = format!("gen-{gen_id}.age");
                let tmp_name = format!(".gen-{gen_id}.age.init-{}", Uuid::now_v7());
                match this.keys_dir.write_and_publish_no_replace_0600(
                    &tmp_name,
                    &final_name,
                    &payload,
                ) {
                    Err(DirError::Exists(_)) => {
                        return Err(KeyStoreError::Exists(this.envelope_location(gen_id)));
                    }
                    published => published?,
                };
                let sha_hex = hex::encode(Sha256::digest(&payload));
                Ok(EnvelopeVersion::LocalSha256(sha_hex))
            })
            .await
        })
    }

    fn replace_envelope_cas(
        &self,
        gen_id: u32,
        expected: &EnvelopeVersion,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<EnvelopeVersion, KeyStoreError>> {
        let this = self.clone();
        let expected = expected.clone();
        let payload = bytes.to_vec();
        Box::pin(async move {
            let EnvelopeVersion::LocalSha256(expected_sha) = expected else {
                return Err(KeyStoreError::UnknownVersion(
                    this.envelope_location(gen_id),
                ));
            };
            blocking(this.envelope_location(gen_id), move || {
                let final_name = format!("gen-{gen_id}.age");
                // Only one command can create this file, so the check and the rename belong together.
                let tmp_name = format!(".gen-{gen_id}.age.rewrap");
                let check = || {
                    let current = this.read_envelope_sync(gen_id)?;
                    let unchanged = current
                        .version
                        .as_str()
                        .as_bytes()
                        .ct_eq(expected_sha.as_bytes());
                    if !bool::from(unchanged) {
                        return Err(KeyStoreError::Changed(this.envelope_location(gen_id)));
                    }
                    Ok(())
                };
                match this.keys_dir.write_and_replace_atomic_0600(
                    &tmp_name,
                    &final_name,
                    &payload,
                    check,
                ) {
                    Err(KeyStoreError::Dir(DirError::Exists(lock))) => {
                        return Err(KeyStoreError::Busy { gen_id, lock });
                    }
                    replaced => replaced?,
                }

                let new_sha = hex::encode(Sha256::digest(&payload));
                Ok(EnvelopeVersion::LocalSha256(new_sha))
            })
            .await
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use anyhow::{Context as _, Result};
    use myctx_test_basics::TestTempDir;
    use myctx_types::StoreName;

    use super::*;
    use crate::key_files::tests::new_key;
    use crate::local_encrypted_store::{
        init_local_encrypted_store, open_local_key_envelope_backend_for_maintenance,
    };

    #[tokio::test]
    async fn the_list_of_keys_has_only_regular_files_with_exact_names() -> Result<()> {
        let root = TestTempDir::uncreated("local-enc-list-keys");
        let store_name = StoreName::try_new("local_enc")?;
        let (_identities, store_id, file) = new_key()?;
        init_local_encrypted_store(root.path(), &store_name, store_id, &file, &[]).await?;
        let backend =
            open_local_key_envelope_backend_for_maintenance(root.path(), &store_name, store_id)?;
        backend.create_envelope_exclusive(2, &file).await?;
        fs::write(root.join("keys/gen-07.age"), "")?;
        fs::create_dir(root.join("keys/gen-9.age"))?;
        symlink("/nonexistent/gen-12.age", root.join("keys/gen-12.age"))?;
        assert_eq!(
            backend.list_generations().await?,
            ListedGenerations {
                canonical: vec![1, 2],
                non_canonical: vec![
                    "gen-07.age".to_string(),
                    "gen-12.age (non-regular)".to_string(),
                    "gen-9.age (non-regular)".to_string(),
                ],
            }
        );
        Ok(())
    }

    #[tokio::test]
    async fn only_one_command_replaces_a_key() -> Result<()> {
        let root = TestTempDir::uncreated("local-enc-two-rewraps");
        let store_name = StoreName::try_new("local_enc")?;
        let (_identities, store_id, file) = new_key()?;
        init_local_encrypted_store(root.path(), &store_name, store_id, &file, &[]).await?;
        let backend =
            open_local_key_envelope_backend_for_maintenance(root.path(), &store_name, store_id)?;
        let first = backend.read_envelope(1).await?;
        let other_version = EnvelopeVersion::LocalSha256("0".repeat(64));
        assert!(matches!(
            backend
                .replace_envelope_cas(1, &other_version, &first.bytes)
                .await,
            Err(KeyStoreError::Changed(_))
        ));
        assert!(matches!(
            backend.create_envelope_exclusive(1, &first.bytes).await,
            Err(KeyStoreError::Exists(_))
        ));
        assert!(matches!(
            backend.read_envelope(2).await,
            Err(KeyStoreError::Missing(_))
        ));

        // They all have read the same key.
        let keys: Vec<Vec<u8>> = (0..16).map(|n| vec![n; 4096]).collect();
        let results = futures_util::future::join_all(
            keys.iter()
                .map(|key| backend.replace_envelope_cas(1, &first.version, key)),
        )
        .await;
        let replaced: Vec<_> = results.iter().flatten().collect();
        let current = backend.read_envelope(1).await?;
        assert_eq!(replaced, [&current.version]);
        assert!(
            results
                .iter()
                .flat_map(|result| result.as_ref().err())
                .all(|err| {
                    matches!(err, KeyStoreError::Busy { .. } | KeyStoreError::Changed(_))
                })
        );

        // A command was stopped halfway.
        let left = root.join("keys/.gen-1.age.rewrap");
        fs::write(&left, "half a key")?;
        let refused = backend
            .replace_envelope_cas(1, &current.version, &first.bytes)
            .await
            .err()
            .context("replaced a key that another command is replacing")?;
        assert!(matches!(
            &refused,
            KeyStoreError::Busy { gen_id: 1, lock } if *lock == left
        ));
        assert!(refused.to_string().contains(".gen-1.age.rewrap"));
        assert!(left.exists());
        assert_eq!(backend.read_envelope(1).await?.version, current.version);
        fs::remove_file(left)?;
        backend
            .replace_envelope_cas(1, &current.version, &first.bytes)
            .await?;
        Ok(())
    }
}
