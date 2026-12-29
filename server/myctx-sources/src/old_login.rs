//! Opens logins as versions before the database key stored them. Only `myctx db migrate` needs it.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result};
use myctx_types::SourceUuid;
use zeroize::Zeroizing;

use crate::store::SourceConfig;

pub struct OldLogin<'a> {
    pub source: SourceUuid,
    /// The username or ID of the owner when the source was added.
    pub owner: &'a str,
    pub config: &'a SourceConfig,
    /// The first version did not bind the login to its server.
    pub version: i16,
    pub ciphertext: &'a [u8],
    pub nonce: &'a [u8],
}

impl OldLogin<'_> {
    /// Returns the JSON of the login.
    pub fn open(&self, key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        let nonce: [u8; 12] = self
            .nonce
            .try_into()
            .with_context(|| format!("invalid nonce length {}", self.nonce.len()))?;
        Aes256Gcm::new(key.into())
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: self.ciphertext,
                    aad: self.place()?.as_bytes(),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_opaque| {
                anyhow::anyhow!("the login does not open with this key, or its row was changed")
            })
    }

    fn place(&self) -> Result<String> {
        let (owner, source) = (self.owner, self.source);
        Ok(match (self.version, self.config) {
            (1, _) => format!("myctx:ingest.sources:v1:{owner}:{source}"),
            (2, SourceConfig::Imap(imap)) => format!(
                "myctx:ingest.sources:v2:{owner}:{source}:{}:{}:{}",
                imap.host.trim().to_ascii_lowercase(),
                imap.port,
                imap.tls_mode.as_str(),
            ),
            (2, SourceConfig::Paperless(paperless)) => format!(
                "myctx:ingest.sources:v2:paperless:{owner}:{source}:{}",
                paperless.base_url.trim().trim_end_matches('/'),
            ),
            (version, _) => anyhow::bail!("unknown version {version} of an encrypted login"),
        })
    }
}

#[cfg(test)]
mod tests {
    use myctx_types::SourceKind;
    use rstest::rstest;
    use serde_json::json;

    use super::*;

    const SOURCE: &str = "01a2d000-0000-7000-8000-000000000051";

    /// `place` is what the old version wrote, so it must not come from the code above.
    #[rstest]
    #[case(
        1,
        "imap",
        "myctx:ingest.sources:v1:alice:01a2d000-0000-7000-8000-000000000051"
    )]
    #[case(
        2,
        "imap",
        "myctx:ingest.sources:v2:alice:01a2d000-0000-7000-8000-000000000051:imap.example.com:993:implicit"
    )]
    #[case(
        2,
        "paperless",
        "myctx:ingest.sources:v2:paperless:alice:01a2d000-0000-7000-8000-000000000051:https://paperless.example.com"
    )]
    fn an_old_login_opens_only_at_its_place(
        #[case] version: i16,
        #[case] kind: &str,
        #[case] place: &str,
    ) -> Result<()> {
        let (key, nonce) = ([0x42; 32], [7; 12]);
        let ciphertext = Aes256Gcm::new(&key.into())
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: b"{}",
                    aad: place.as_bytes(),
                },
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let config = if kind == "imap" {
            SourceConfig::from_kind_and_json(
                SourceKind::Imap,
                json!({"host": "IMAP.example.com", "port": 993, "tls_mode": "implicit"}),
            )?
        } else {
            SourceConfig::from_kind_and_json(
                SourceKind::Paperless,
                json!({"base_url": "https://paperless.example.com/"}),
            )?
        };
        let login = OldLogin {
            source: SourceUuid::parse(SOURCE)?,
            owner: "alice",
            config: &config,
            version,
            ciphertext: &ciphertext,
            nonce: &nonce,
        };
        assert_eq!(login.open(&key)?.as_slice(), b"{}");
        assert!(login.open(&[0x99; 32]).is_err(), "another key");
        assert!(
            OldLogin {
                owner: "bob",
                ..login
            }
            .open(&key)
            .is_err()
        );
        Ok(())
    }
}
