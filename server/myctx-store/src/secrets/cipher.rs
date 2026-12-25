use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context as _, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use myctx_core::config::Config;
use myctx_core::validated::DocumentUuid;
use rand::RngExt as _;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

const NONCE_BYTES: usize = 12;

/// Encrypts secret field values with AES-256-GCM before they reach PostgreSQL.
///
/// A stored value is `v1:<key ID>:<nonce and ciphertext>`. It is bound to its document and field,
/// so a copy under another one cannot be decrypted.
pub struct SecretCipher {
    cipher: Aes256Gcm,
    key_id: String,
}

impl SecretCipher {
    pub fn new(key: &[u8; 32]) -> Self {
        let digest = Sha256::new()
            .chain_update(b"myctx:secrets-key-id:v1:")
            .chain_update(key)
            .finalize();
        Self {
            cipher: Aes256Gcm::new(&(*key).into()),
            key_id: hex::encode(&digest[..8]),
        }
    }

    pub fn from_config(config: &Config) -> Result<Self> {
        let key = config
            .secrets
            .parse_secrets_key()?
            .context("missing MYCTX_SECRETS_KEY_FILE or MYCTX_SECRETS_KEY")?;
        Ok(Self::new(&key))
    }

    /// Fingerprint stored with each value. It does not reveal the key.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Encrypt the JSON text of a field value.
    pub fn seal(&self, document: DocumentUuid, field: &str, json: &[u8]) -> Result<String> {
        let mut nonce = [0u8; NONCE_BYTES];
        rand::rng().fill(&mut nonce);
        let ciphertext = self
            .cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: json,
                    aad: binding(document, field).as_bytes(),
                },
            )
            .context("failed to encrypt a secret value")?;
        let payload = URL_SAFE_NO_PAD.encode([nonce.as_slice(), &ciphertext].concat());
        Ok(format!("v1:{}:{payload}", self.key_id))
    }

    /// Decrypt a stored field value.
    pub fn open(&self, document: DocumentUuid, field: &str, stored: &Value) -> Result<Value> {
        let (key_id, payload) = stored
            .as_str()
            .and_then(|text| text.strip_prefix("v1:"))
            .and_then(|text| text.split_once(':'))
            .context("the stored secret value is not encrypted")?;
        anyhow::ensure!(
            key_id == self.key_id,
            "the secret value was encrypted with key {key_id}, but the server uses key {}",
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

fn binding(document: DocumentUuid, field: &str) -> String {
    format!("myctx:vault.secrets:v1:{document}:{field}")
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn a_value_opens_only_with_its_key_document_and_field() -> Result<()> {
        let cipher = SecretCipher::new(&[7; 32]);
        let document = DocumentUuid::from_non_nil(Uuid::now_v7())?;
        let other = DocumentUuid::from_non_nil(Uuid::now_v7())?;
        let value = json!({"nested": ["1234", 5, null]});
        let json = serde_json::to_vec(&value)?;

        let first = cipher.seal(document, "pin", &json)?;
        assert!(first.starts_with(&format!("v1:{}:", cipher.key_id())));
        assert_ne!(first, cipher.seal(document, "pin", &json)?);
        let stored = Value::from(first.clone());
        assert_eq!(cipher.open(document, "pin", &stored)?, value);

        assert!(cipher.open(other, "pin", &stored).is_err());
        assert!(cipher.open(document, "code", &stored).is_err());
        let wrong_key = SecretCipher::new(&[8; 32]);
        assert_ne!(wrong_key.key_id(), cipher.key_id());
        assert!(wrong_key.open(document, "pin", &stored).is_err());
        // Also with a forged key ID.
        let forged = first.replace(cipher.key_id(), wrong_key.key_id());
        assert!(
            wrong_key
                .open(document, "pin", &Value::from(forged))
                .is_err()
        );
        [
            json!("1234"),
            json!(1),
            json!("v1:"),
            json!("v1:00:"),
            json!(format!("v1:{}:AA", cipher.key_id())),
        ]
        .iter()
        .for_each(|damaged| assert!(cipher.open(document, "pin", damaged).is_err()));
        Ok(())
    }
    // The demo inserts its secret with SQL.
    #[test]
    fn the_demo_secret_opens_with_the_demo_key() -> Result<()> {
        let demo = include_str!("../../../../examples/demo/approval.sql");
        let line = demo
            .lines()
            .find(|line| line.contains("wifi_password\":\"v1:"))
            .context("demo secret")?;
        let quoted: Vec<&str> = line.split('\'').collect();
        let document = DocumentUuid::from_non_nil(quoted[1].parse()?)?;
        let data: Value = serde_json::from_str(quoted[3])?;
        let key = include_str!("../../../../examples/demo/compose.yaml")
            .lines()
            .find_map(|line| line.trim().strip_prefix("MYCTX_SECRETS_KEY: "))
            .context("demo key")?;
        let cipher = SecretCipher::new(&*myctx_core::config::parse_32_byte_key(key)?);
        [
            ("wifi_password", "DEMO-maple-42"),
            ("router_pin", "DEMO-private"),
        ]
        .into_iter()
        .try_for_each(|(field, value)| {
            assert_eq!(cipher.open(document, field, &data[field])?, value);
            Ok(())
        })
    }
}
