use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context as _, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use myctx_config::OldSecretsKey;
use myctx_schema::EncryptedValue;
use myctx_types::RecordUuid;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

const NONCE_BYTES: usize = 12;

/// Opens the values of former secret fields, so that `myctx db migrate` can add them to the text of their document.
/// They are encrypted with AES-256-GCM, each bound to its document and field.
pub struct SecretCipher {
    cipher: Aes256Gcm,
    key_id: String,
}

impl SecretCipher {
    pub fn new(key: &OldSecretsKey) -> Self {
        let digest = Sha256::new()
            .chain_update(b"myctx:secrets-key-id:v1:")
            .chain_update(key.as_ref().expose())
            .finalize();
        Self {
            cipher: Aes256Gcm::new(key.as_ref().expose().into()),
            key_id: hex::encode(&digest[..8]),
        }
    }

    /// Decrypt a stored field value.
    pub fn open(
        &self,
        document: RecordUuid,
        field: &str,
        stored: &EncryptedValue,
    ) -> Result<Value> {
        let (key_id, payload) = stored
            .as_str()
            .strip_prefix("v1:")
            .and_then(|text| text.split_once(':'))
            .context("the stored secret value is damaged")?;
        anyhow::ensure!(
            key_id == self.key_id,
            "the secret value was encrypted with key {key_id}, but MYCTX_SECRETS_KEY is key {}",
            self.key_id
        );
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .context("the stored secret value is damaged")?;
        let (nonce, ciphertext) = bytes
            .split_first_chunk::<NONCE_BYTES>()
            .context("the stored secret value is damaged")?;
        let json = Zeroizing::new(
            self.cipher
                .decrypt(
                    &Nonce::from(*nonce),
                    Payload {
                        msg: ciphertext,
                        aad: binding(document, field).as_bytes(),
                    },
                )
                .context(
                    "the stored secret value is damaged or belongs to another document or field",
                )?,
        );
        serde_json::from_slice(&json).context("the decrypted secret value is not JSON")
    }
}

fn binding(document: RecordUuid, field: &str) -> String {
    format!("myctx:vault.secrets:v1:{document}:{field}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values that an older version saved for the demo, with its public key.
    #[test]
    fn a_value_opens_only_with_its_key_document_and_field() -> Result<()> {
        let document = RecordUuid::parse("01a2d000-0000-7000-8000-000000000042")?;
        let other = RecordUuid::parse("01a2d000-0000-7000-8000-000000000043")?;
        let cipher = SecretCipher::new(&OldSecretsKey::new(vec![0xde; 32].try_into()?));
        let wifi = "v1:9b3738f3e41c42d4:TipvQSNOwr09WNrdWuqgKxzk4bBWzhlknG4MveESNhotl1OvAbWIMiukdw";
        let pin = "v1:9b3738f3e41c42d4:XQBI7VvfrpWMfRZpKq1JWpgjSchixZxHNvCcGjSE4KrWl9uIziAQlSx4";
        assert_eq!(
            cipher.open(document, "wifi_password", &wifi.parse()?)?,
            "DEMO-maple-42"
        );
        assert_eq!(
            cipher.open(document, "router_pin", &pin.parse()?)?,
            "DEMO-private"
        );

        assert!(cipher.open(other, "router_pin", &pin.parse()?).is_err());
        assert!(cipher.open(document, "code", &pin.parse()?).is_err());
        let wrong_key = SecretCipher::new(&OldSecretsKey::new(vec![8; 32].try_into()?));
        assert!(
            wrong_key
                .open(document, "router_pin", &pin.parse()?)
                .is_err()
        );
        // Also with a forged key ID.
        let forged = pin.replace(&cipher.key_id, &wrong_key.key_id);
        assert!(
            wrong_key
                .open(document, "router_pin", &forged.parse()?)
                .is_err()
        );
        [
            "v1:9b3738f3e41c42d4:AA",
            "v1:9b3738f3e41c42d4:A",
            "v1:no-second-colon-here",
        ]
        .iter()
        .try_for_each(|damaged| {
            assert!(
                cipher
                    .open(document, "router_pin", &damaged.parse()?)
                    .is_err()
            );
            Ok(())
        })
    }
}
