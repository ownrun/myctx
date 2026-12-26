use std::str::FromStr;

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context as _, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use myctx_config::Config;
use myctx_types::DocumentUuid;
use rand::RngExt as _;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

const NONCE_BYTES: usize = 12;

/// A stored value: `v1:<key ID>:<nonce and ciphertext>`. The check only keeps plain text out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedValue(String);

#[derive(Debug, thiserror::Error)]
#[error("the secret value is not encrypted")]
pub struct NotEncrypted;

impl EncryptedValue {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for EncryptedValue {
    type Err = NotEncrypted;

    fn from_str(text: &str) -> Result<Self, NotEncrypted> {
        if !text.starts_with("v1:")
            || text.chars().count() < 21
            || !text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
        {
            return Err(NotEncrypted);
        }
        Ok(Self(text.to_owned()))
    }
}

/// Encrypts secret field values with AES-256-GCM before they reach PostgreSQL.
///
/// A value is bound to its document and field, so a copy under another one cannot be decrypted.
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

    /// `None` if the server has no key. Secret files do not need one.
    pub fn from_config(config: &Config) -> Result<Option<Self>> {
        let key = config.secrets.parse_secrets_key()?;
        Ok(key.map(|key| Self::new(&key)))
    }

    /// Fingerprint stored with each value. It does not reveal the key.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Encrypt the JSON text of a field value.
    pub fn seal(&self, document: DocumentUuid, field: &str, json: &[u8]) -> Result<EncryptedValue> {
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
        Ok(format!("v1:{}:{payload}", self.key_id).parse()?)
    }

    /// Decrypt a stored field value.
    pub fn open(
        &self,
        document: DocumentUuid,
        field: &str,
        stored: &EncryptedValue,
    ) -> Result<Value> {
        let (key_id, payload) = stored
            .0
            .strip_prefix("v1:")
            .and_then(|text| text.split_once(':'))
            .context("the stored secret value is damaged")?;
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

        let stored = cipher.seal(document, "pin", &json)?;
        let prefix = format!("v1:{}:", cipher.key_id());
        assert!(stored.as_str().starts_with(&prefix));
        assert_ne!(stored, cipher.seal(document, "pin", &json)?);
        assert_eq!(cipher.open(document, "pin", &stored)?, value);

        assert!(cipher.open(other, "pin", &stored).is_err());
        assert!(cipher.open(document, "code", &stored).is_err());
        let wrong_key = SecretCipher::new(&[8; 32]);
        assert_ne!(wrong_key.key_id(), cipher.key_id());
        assert!(wrong_key.open(document, "pin", &stored).is_err());
        // Also with a forged key ID.
        let forged = stored.as_str().replace(cipher.key_id(), wrong_key.key_id());
        assert!(wrong_key.open(document, "pin", &forged.parse()?).is_err());
        [
            format!("{prefix}AA"),
            format!("{prefix}A"),
            "v1:no-second-colon-here".into(),
        ]
        .iter()
        .try_for_each(|damaged| {
            assert!(cipher.open(document, "pin", &damaged.parse()?).is_err());
            anyhow::Ok(())
        })?;
        ["", "1234", "v1:", &prefix, "v1:a password with spaces"]
            .iter()
            .for_each(|plain| assert!(plain.parse::<EncryptedValue>().is_err()));
        Ok(())
    }
    // The demo inserts its secret with SQL.
    #[test]
    fn the_demo_secret_opens_with_the_demo_key() -> Result<()> {
        let demo = include_str!("../../../../examples/demo/approval.sql");
        let key = include_str!("../../../../examples/demo/compose.yaml")
            .lines()
            .find_map(|line| line.trim().strip_prefix("MYCTX_SECRETS_KEY: "))
            .context("demo key")?;
        let cipher = SecretCipher::new(&*myctx_config::parse_32_byte_key(key)?);
        [
            ("wifi_password", "DEMO-maple-42"),
            ("router_pin", "DEMO-private"),
        ]
        .into_iter()
        .try_for_each(|(field, value)| {
            let line = demo
                .lines()
                .find(|line| line.contains(&format!("'{field}', 'v1:")))
                .context("demo secret")?;
            let quoted: Vec<&str> = line.split('\'').collect();
            let document = DocumentUuid::from_non_nil(quoted[1].parse()?)?;
            assert_eq!(cipher.open(document, field, &quoted[5].parse()?)?, value);
            Ok(())
        })
    }
}
