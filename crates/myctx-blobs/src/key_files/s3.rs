use std::collections::HashSet;

use bytes::Bytes;
use myctx_types::blob::BoxFuture;

use crate::crypto::MAX_GEN_ENVELOPE_BYTES;
use crate::key_files::{
    EnvelopeVersion, KeyEnvelopeBackend, KeyStoreError, ListedGenerations, VersionedEnvelope,
    classify_gen_envelope_filename,
};
use crate::options::S3Connection;
use crate::s3::{PutCondition, S3Client, S3Error};

/// Maximum pagination iterations when listing `keys/gen-*.age` envelopes in S3.
const MAX_KEY_LIST_PAGES: usize = 1000;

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
                .put_object(&key, payload.clone(), PutCondition::IfNoneMatchStar)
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
                        .put_object(&key, payload, PutCondition::None)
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
                        .put_object(&key, payload, PutCondition::None)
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

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use myctx_test_stores::MockS3Server;

    use super::*;
    use crate::options::tests::test_s3_connection_and_creds;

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
