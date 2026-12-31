use std::collections::HashSet;

use bytes::Bytes;
use myctx_file_encryption::MAX_KEY_FILE_BYTES;
use myctx_s3::{PutCondition, S3Client, S3Error};
use myctx_types::GenerationId;
use myctx_types::blob::BoxFuture;

use crate::encrypted_store::key_files::{
    KeyFileVersion, KeyFiles, KeyStoreError, ListedGenerations, VersionedKeyFile,
    classify_key_file_name,
};
use crate::options::S3Location;

/// Maximum pagination iterations when listing `keys/gen-*.age` in S3.
const MAX_KEY_LIST_PAGES: usize = 1000;

/// [`KeyFiles`] implementation backed by an S3-compatible bucket.
#[derive(Clone, Debug)]
pub struct S3KeyFiles {
    client: S3Client,
    store: S3Location,
}

impl S3KeyFiles {
    pub fn new(client: S3Client, store: S3Location) -> Self {
        Self { client, store }
    }

    async fn refuse_existing(&self, key: &str, location: &str) -> Result<(), KeyStoreError> {
        let found = self
            .client
            .head_object(key)
            .await
            .map_err(failed("looking for", location))?;
        match found {
            Some(_) => Err(KeyStoreError::Exists(location.to_owned())),
            None => Ok(()),
        }
    }
}

fn failed(action: &'static str, location: &str) -> impl FnOnce(S3Error) -> KeyStoreError {
    move |source| KeyStoreError::S3 {
        action,
        location: location.to_owned(),
        source,
    }
}

impl KeyFiles for S3KeyFiles {
    fn list_generations(&self) -> BoxFuture<'_, Result<ListedGenerations, KeyStoreError>> {
        Box::pin(async move {
            let keys_dir = self.store.prefix.join_key("keys");
            let prefix = format!("{keys_dir}/");
            let location = format!("s3://{}/{prefix}", self.store.connection.bucket);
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
                        classify_key_file_name(rel, &mut canonical, &mut non_canonical);
                    }
                });
                let Some(next) = page.next_continuation_token else {
                    break;
                };
                if !seen_tokens.insert(next.clone()) {
                    return Err(KeyStoreError::BrokenList(location));
                }
                cursor = Some(next);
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

    fn read(&self, gen_id: GenerationId) -> BoxFuture<'_, Result<VersionedKeyFile, KeyStoreError>> {
        Box::pin(async move {
            let key = self.store.gen_key_object_key(gen_id);
            let location = self.location(gen_id);
            let resp = match self.client.get_object(&key).await {
                Err(S3Error::NotFound { .. }) => return Err(KeyStoreError::Missing(location)),
                resp => resp.map_err(failed("reading", &location))?,
            };
            let etag = resp.etag.clone();
            let bytes = resp
                .into_bytes_bounded(MAX_KEY_FILE_BYTES)
                .await
                .map_err(failed("reading", &location))?;
            Ok(VersionedKeyFile {
                bytes: bytes.to_vec(),
                version: KeyFileVersion::S3Etag(etag),
            })
        })
    }

    fn create(
        &self,
        gen_id: GenerationId,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<KeyFileVersion, KeyStoreError>> {
        let payload = Bytes::copy_from_slice(bytes);
        Box::pin(async move {
            let key = self.store.gen_key_object_key(gen_id);
            let location = self.location(gen_id);
            // A provider may ignore the condition of the request below without an error. The condition
            // stays, because only it stops two commands that run at the same time.
            self.refuse_existing(&key, &location).await?;
            let out = match self
                .client
                .put_object(&key, payload.clone(), PutCondition::IfNoneMatchStar)
                .await
            {
                Ok(out) => out,
                Err(err) if err.is_precondition_failed() => {
                    return Err(KeyStoreError::Exists(location));
                }
                Err(err) if err.is_not_implemented() => {
                    tracing::warn!(
                        bucket = %self.store.connection.bucket,
                        key = %key,
                        gen_id = gen_id.get(),
                        "S3 provider returned 501 NotImplemented for If-None-Match: *; \
                         falling back to HeadObject pre-check + unconditional PutObject (ensure bucket versioning is enabled)"
                    );
                    // Again, because the refused request can have taken long.
                    self.refuse_existing(&key, &location).await?;
                    self.client
                        .put_object(&key, payload, PutCondition::None)
                        .await
                        .map_err(failed("creating", &location))?
                }
                Err(err) => return Err(failed("creating", &location)(err)),
            };
            Ok(KeyFileVersion::S3Etag(Some(out.etag)))
        })
    }

    fn replace_if_unchanged(
        &self,
        gen_id: GenerationId,
        expected: &KeyFileVersion,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<KeyFileVersion, KeyStoreError>> {
        let expected = expected.clone();
        let payload = Bytes::copy_from_slice(bytes);
        Box::pin(async move {
            let key = self.store.gen_key_object_key(gen_id);
            let location = self.location(gen_id);
            let KeyFileVersion::S3Etag(Some(expected_etag)) = expected else {
                return Err(KeyStoreError::UnknownVersion(location));
            };
            let out = match self
                .client
                .put_object(
                    &key,
                    payload.clone(),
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
                        bucket = %self.store.connection.bucket,
                        key = %key,
                        gen_id = gen_id.get(),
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
                        .put_object(&key, payload, PutCondition::None)
                        .await
                        .map_err(failed("replacing", &location))?
                }
                Err(err) => return Err(failed("replacing", &location)(err)),
            };
            Ok(KeyFileVersion::S3Etag(Some(out.etag)))
        })
    }

    fn location(&self, gen_id: GenerationId) -> String {
        let key = self.store.gen_key_object_key(gen_id);
        format!("s3://{}/{key}", self.store.connection.bucket)
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use http::StatusCode;
    use myctx_test_stores::{MockS3Server, test_s3_connection, test_s3_credentials};

    use super::*;

    fn s3_keys(mock: &MockS3Server) -> Result<S3KeyFiles> {
        let store = S3Location {
            connection: test_s3_connection(&mock.endpoint(), mock.bucket())?,
            prefix: "prod".parse()?,
        };
        let client = S3Client::new(&store.connection, &test_s3_credentials("AKIA", "SECRET"))?;
        Ok(S3KeyFiles::new(client, store))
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
                canonical: vec![GenerationId::FIRST, GenerationId::try_from(2)?],
                non_canonical: vec!["gen-0.age".to_string(), "gen-07.age".to_string()],
            }
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_new_key_never_replaces_one_in_s3() -> Result<()> {
        let mock = MockS3Server::start("key-create").await?;
        let key_files = s3_keys(&mock)?;
        // The provider stores the object as if the request had no condition.
        mock.set_ignore_if_none_match(true);
        key_files.create(GenerationId::FIRST, b"first").await?;
        let second = key_files.create(GenerationId::FIRST, b"second").await;
        assert!(matches!(second, Err(KeyStoreError::Exists(_))));
        assert_eq!(key_files.read(GenerationId::FIRST).await?.bytes, b"first");

        // Another command creates the key right after the first look.
        mock.set_ignore_if_none_match(false);
        for refuses_conditions in [false, true] {
            mock.set_reject_conditional_put(refuses_conditions);
            mock.inject_next_error(StatusCode::NOT_FOUND, "", "");
            let second = key_files.create(GenerationId::FIRST, b"second").await;
            assert!(matches!(second, Err(KeyStoreError::Exists(_))));
            assert_eq!(key_files.read(GenerationId::FIRST).await?.bytes, b"first");
        }
        Ok(())
    }

    #[tokio::test]
    async fn s3_replaces_a_key_only_if_its_version_is_known() -> Result<()> {
        let mock = MockS3Server::start("key-versions").await?;
        let key_files = s3_keys(&mock)?;
        // Backblaze B2 refuses a condition with 501.
        for (gen_id, refuses_conditions) in [(1, false), (2, true)] {
            let gen_id = GenerationId::try_from(gen_id)?;
            mock.set_reject_conditional_put(refuses_conditions);
            let missing = key_files.read(gen_id).await;
            assert!(matches!(missing, Err(KeyStoreError::Missing(_))));
            let other_version = KeyFileVersion::S3Etag(Some("\"stale\"".to_string()));
            let missing = key_files
                .replace_if_unchanged(gen_id, &other_version, b"stale")
                .await;
            assert!(matches!(missing, Err(KeyStoreError::Missing(_))));
            key_files.create(gen_id, b"first").await?;
            let second = key_files.create(gen_id, b"second").await;
            assert!(matches!(second, Err(KeyStoreError::Exists(_))));
            let stale = key_files
                .replace_if_unchanged(gen_id, &other_version, b"stale")
                .await;
            assert!(matches!(stale, Err(KeyStoreError::Changed(_))));

            mock.set_omit_etags(true);
            let unknown = key_files.read(gen_id).await?;
            mock.set_omit_etags(false);
            assert_eq!(unknown.version, KeyFileVersion::S3Etag(None));
            assert_eq!(unknown.version.as_str(), "");
            let refused = key_files
                .replace_if_unchanged(gen_id, &unknown.version, b"unknown")
                .await;
            assert!(matches!(refused, Err(KeyStoreError::UnknownVersion(_))));

            let current = key_files.read(gen_id).await?;
            assert_eq!(current.bytes, b"first");
            if refuses_conditions {
                // Nobody can say whether the key has changed.
                mock.set_omit_etags(true);
                let refused = key_files
                    .replace_if_unchanged(gen_id, &current.version, b"unknown")
                    .await;
                mock.set_omit_etags(false);
                assert!(matches!(refused, Err(KeyStoreError::UnknownVersion(_))));
            }
            key_files
                .replace_if_unchanged(gen_id, &current.version, b"replaced")
                .await?;
            assert_eq!(key_files.read(gen_id).await?.bytes, b"replaced");
        }
        Ok(())
    }
}
