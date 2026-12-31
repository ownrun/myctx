use myctx_file_encryption::MAX_KEY_FILE_BYTES;
use myctx_pinned_dir::{DirError, PinnedDir};
use myctx_types::GenerationId;
use myctx_types::blob::BoxFuture;
use rustix::fs::FileType;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use crate::encrypted_store::key_files::{
    KeyFileVersion, KeyFiles, KeyStoreError, ListedGenerations, VersionedKeyFile,
    classify_key_file_name,
};

/// [`KeyFiles`] implementation backed by `<blob_dir>/keys/` via [`PinnedDir`].
///
/// Stages all temporary files strictly inside `keys/` so separate `keys/` mounts never
/// fail with `EXDEV`.
#[derive(Clone, Debug)]
pub struct LocalKeyFiles {
    keys_dir: PinnedDir,
}

impl LocalKeyFiles {
    pub fn new(keys_dir: PinnedDir) -> Self {
        Self { keys_dir }
    }

    fn read_sync(&self, gen_id: GenerationId) -> Result<VersionedKeyFile, KeyStoreError> {
        let filename = gen_id.file_name();
        let Some(bytes) = self
            .keys_dir
            .read_owner_only_regular_file_bounded(&filename, MAX_KEY_FILE_BYTES)?
        else {
            return Err(KeyStoreError::Missing(self.location(gen_id)));
        };
        let sha_hex = hex::encode(Sha256::digest(&bytes));
        Ok(VersionedKeyFile {
            bytes,
            version: KeyFileVersion::LocalSha256(sha_hex),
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

impl KeyFiles for LocalKeyFiles {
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
                    if let Some(gen_id) = GenerationId::from_file_name(&name) {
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
                        classify_key_file_name(&name, &mut canonical, &mut non_canonical);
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

    fn read(&self, gen_id: GenerationId) -> BoxFuture<'_, Result<VersionedKeyFile, KeyStoreError>> {
        let this = self.clone();
        Box::pin(async move {
            let location = this.location(gen_id);
            blocking(location, move || this.read_sync(gen_id)).await
        })
    }

    fn create(
        &self,
        gen_id: GenerationId,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<KeyFileVersion, KeyStoreError>> {
        let this = self.clone();
        let payload = bytes.to_vec();
        Box::pin(async move {
            blocking(this.location(gen_id), move || {
                let final_name = gen_id.file_name();
                let tmp_name = format!(".{final_name}.init-{}", Uuid::now_v7());
                match this.keys_dir.write_and_publish_no_replace_0600(
                    &tmp_name,
                    &final_name,
                    &payload,
                ) {
                    Err(DirError::Exists(_)) => {
                        return Err(KeyStoreError::Exists(this.location(gen_id)));
                    }
                    published => published?,
                };
                let sha_hex = hex::encode(Sha256::digest(&payload));
                Ok(KeyFileVersion::LocalSha256(sha_hex))
            })
            .await
        })
    }

    fn replace_if_unchanged(
        &self,
        gen_id: GenerationId,
        expected: &KeyFileVersion,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<KeyFileVersion, KeyStoreError>> {
        let this = self.clone();
        let expected = expected.clone();
        let payload = bytes.to_vec();
        Box::pin(async move {
            let KeyFileVersion::LocalSha256(expected_sha) = expected else {
                return Err(KeyStoreError::UnknownVersion(this.location(gen_id)));
            };
            blocking(this.location(gen_id), move || {
                let final_name = gen_id.file_name();
                // Only one command can create this file, so the check and the rename belong together.
                let tmp_name = format!(".{final_name}.rewrap");
                let check = || {
                    let current = this.read_sync(gen_id)?;
                    let unchanged = current
                        .version
                        .as_str()
                        .as_bytes()
                        .ct_eq(expected_sha.as_bytes());
                    if !bool::from(unchanged) {
                        return Err(KeyStoreError::Changed(this.location(gen_id)));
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
                Ok(KeyFileVersion::LocalSha256(new_sha))
            })
            .await
        })
    }

    fn location(&self, gen_id: GenerationId) -> String {
        self.keys_dir
            .path()
            .join(gen_id.file_name())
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
    use crate::encrypted_store::key_files::tests::new_key;
    use crate::encrypted_store::local::{init_local_encrypted_store, open_local_key_files};

    #[tokio::test]
    async fn the_list_of_keys_has_only_regular_files_with_exact_names() -> Result<()> {
        let root = TestTempDir::uncreated("local-enc-list-keys");
        let store_name = StoreName::try_new("local_enc")?;
        let (_identities, store_id, file) = new_key()?;
        init_local_encrypted_store(root.path(), &store_name, store_id, &file, &[]).await?;
        let key_files = open_local_key_files(root.path(), &store_name, store_id)?;
        key_files.create(GenerationId::try_from(2)?, &file).await?;
        fs::write(root.join("keys/gen-07.age"), "")?;
        fs::create_dir(root.join("keys/gen-9.age"))?;
        symlink("/nonexistent/gen-12.age", root.join("keys/gen-12.age"))?;
        assert_eq!(
            key_files.list_generations().await?,
            ListedGenerations {
                canonical: vec![GenerationId::FIRST, GenerationId::try_from(2)?],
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
        let key_files = open_local_key_files(root.path(), &store_name, store_id)?;
        let first = key_files.read(GenerationId::FIRST).await?;
        let other_version = KeyFileVersion::LocalSha256("0".repeat(64));
        assert!(matches!(
            key_files
                .replace_if_unchanged(GenerationId::FIRST, &other_version, &first.bytes)
                .await,
            Err(KeyStoreError::Changed(_))
        ));
        assert!(matches!(
            key_files.create(GenerationId::FIRST, &first.bytes).await,
            Err(KeyStoreError::Exists(_))
        ));
        assert!(matches!(
            key_files.read(GenerationId::try_from(2)?).await,
            Err(KeyStoreError::Missing(_))
        ));

        // They all have read the same key.
        let keys: Vec<Vec<u8>> = (0..16).map(|n| vec![n; 4096]).collect();
        let results =
            futures_util::future::join_all(keys.iter().map(|key| {
                key_files.replace_if_unchanged(GenerationId::FIRST, &first.version, key)
            }))
            .await;
        let replaced: Vec<_> = results.iter().flatten().collect();
        let current = key_files.read(GenerationId::FIRST).await?;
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
        let refused = key_files
            .replace_if_unchanged(GenerationId::FIRST, &current.version, &first.bytes)
            .await
            .err()
            .context("replaced a key that another command is replacing")?;
        assert!(matches!(
            &refused,
            KeyStoreError::Busy { gen_id: GenerationId::FIRST, lock } if *lock == left
        ));
        assert!(refused.to_string().contains(".gen-1.age.rewrap"));
        assert!(left.exists());
        assert_eq!(
            key_files.read(GenerationId::FIRST).await?.version,
            current.version
        );
        fs::remove_file(left)?;
        key_files
            .replace_if_unchanged(GenerationId::FIRST, &current.version, &first.bytes)
            .await?;
        Ok(())
    }
}
