//! Opens logins as versions before the data key stored them. Only `myctx db migrate` needs it.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result};
use myctx_config::OldSourcesKey;
use myctx_secret::SecretBytes;
use myctx_types::ConnectedAccountUuid;

pub struct OldLogin<'a> {
    pub source: ConnectedAccountUuid,
    /// The username or ID of the owner when the source was added.
    pub owner: &'a str,
    /// The server that gets the login, as in the settings that its connector reads.
    pub endpoint: &'a str,
    /// The first version did not bind the login to its server.
    pub version: i16,
    pub ciphertext: &'a [u8],
    pub nonce: &'a [u8],
}

impl OldLogin<'_> {
    /// Returns the JSON of the login.
    pub fn open(&self, key: &OldSourcesKey) -> Result<SecretBytes> {
        let nonce: [u8; 12] = self
            .nonce
            .try_into()
            .with_context(|| format!("invalid nonce length {}", self.nonce.len()))?;
        let place = self.place()?;
        key.as_ref()
            .expose_to(|key| {
                Aes256Gcm::new(key.into()).decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: self.ciphertext,
                        aad: place.as_bytes(),
                    },
                )
            })
            .map(SecretBytes::from)
            .map_err(|_opaque| {
                anyhow::anyhow!("the login does not open with this key, or its row was changed")
            })
    }

    fn place(&self) -> Result<String> {
        let (owner, source) = (self.owner, self.source);
        Ok(match (self.version, self.endpoint.split_once(':')) {
            (1, _) => format!("myctx:ingest.sources:v1:{owner}:{source}"),
            (2, Some(("imap", server))) => {
                format!("myctx:ingest.sources:v2:{owner}:{source}:{server}")
            }
            (2, Some(("paperless", server))) => {
                format!("myctx:ingest.sources:v2:paperless:{owner}:{source}:{server}")
            }
            (version, _) => anyhow::bail!("unknown version {version} of an encrypted login"),
        })
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    const SOURCE: &str = "01a2d000-0000-7000-8000-000000000051";

    /// `place` is what the old version wrote, so it must not come from the code above.
    #[rstest]
    #[case(
        1,
        "imap:imap.example.com:993:implicit",
        "myctx:ingest.sources:v1:alice:01a2d000-0000-7000-8000-000000000051"
    )]
    #[case(
        2,
        "imap:imap.example.com:993:implicit",
        "myctx:ingest.sources:v2:alice:01a2d000-0000-7000-8000-000000000051:imap.example.com:993:implicit"
    )]
    #[case(
        2,
        "paperless:https://paperless.example.com",
        "myctx:ingest.sources:v2:paperless:alice:01a2d000-0000-7000-8000-000000000051:https://paperless.example.com"
    )]
    fn an_old_login_opens_only_at_its_place(
        #[case] version: i16,
        #[case] endpoint: &str,
        #[case] place: &str,
    ) -> Result<()> {
        let (key, nonce) = (OldSourcesKey::new(vec![0x42; 32].try_into()?), [7; 12]);
        let other_key = OldSourcesKey::new(vec![0x99; 32].try_into()?);
        let ciphertext = Aes256Gcm::new(key.as_ref().expose().into())
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: b"{}",
                    aad: place.as_bytes(),
                },
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let login = OldLogin {
            source: ConnectedAccountUuid::parse(SOURCE)?,
            owner: "alice",
            endpoint,
            version,
            ciphertext: &ciphertext,
            nonce: &nonce,
        };
        assert_eq!(login.open(&key)?.expose(), b"{}");
        assert!(login.open(&other_key).is_err());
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
