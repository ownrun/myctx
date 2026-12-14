use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, anyhow};
use rand::RngExt;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::store::ImapTlsMode;

/// Authenticated encryption key/AAD schema version persisted in `ingest.sources.key_version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i16)]
pub enum CredentialKeyVersion {
    /// Legacy AAD binding `(owner_role, source_id)` (read-compatible).
    V1Legacy = 1,
    /// Current AAD binding `(owner_role, source_id, host, port, tls_mode)`.
    V2EndpointBound = 2,
}

impl CredentialKeyVersion {
    pub const fn as_i16(self) -> i16 {
        self as i16
    }
}

impl TryFrom<i16> for CredentialKeyVersion {
    type Error = anyhow::Error;

    fn try_from(value: i16) -> Result<Self> {
        match value {
            1 => Ok(Self::V1Legacy),
            2 => Ok(Self::V2EndpointBound),
            other => Err(anyhow!(
                "unsupported credentials key_version {other} (expected 1 or 2)"
            )),
        }
    }
}

/// Typed endpoint identity bound into AES-256-GCM AAD (`CredentialKeyVersion::V2EndpointBound`).
#[derive(Debug, Clone, Copy)]
pub struct EndpointBinding<'a> {
    pub owner_role: &'a str,
    pub source_id: Uuid,
    pub host: &'a str,
    pub port: u16,
    pub tls_mode: ImapTlsMode,
}

/// Typed Paperless-ngx endpoint identity bound into AES-256-GCM AAD (`CredentialKeyVersion::V2EndpointBound`).
#[derive(Debug, Clone, Copy)]
pub struct PaperlessEndpointBinding<'a> {
    pub owner_role: &'a str,
    pub source_id: Uuid,
    pub base_url: &'a str,
}

/// Decrypted Paperless-ngx API token credentials (zeroized on drop; token never logged).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PaperlessCredentials {
    pub api_token: String,
}

impl fmt::Debug for PaperlessCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaperlessCredentials")
            .field("api_token", &"[REDACTED]")
            .finish()
    }
}

impl PaperlessCredentials {
    pub fn validate(&self) -> Result<()> {
        let trimmed = self.api_token.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("API token must not be empty"));
        }
        if trimmed.len() > 1024 || trimmed.chars().any(char::is_control) {
            return Err(anyhow!(
                "API token contains invalid control characters or is too long"
            ));
        }
        Ok(())
    }
}

/// Decrypted IMAP login credentials (zeroized on drop; password never logged).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ImapCredentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for ImapCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapCredentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl ImapCredentials {
    pub fn validate(&self) -> Result<()> {
        if self.username.trim().is_empty() {
            return Err(anyhow!("username must not be empty"));
        }
        if self.username.len() > 254 || self.username.chars().any(char::is_control) {
            return Err(anyhow!("username is invalid or too long"));
        }
        if self.password.is_empty() {
            return Err(anyhow!("password must not be empty"));
        }
        if self.password.len() > 1024
            || self
                .password
                .chars()
                .any(|c| matches!(c, '\r' | '\n' | '\0'))
        {
            return Err(anyhow!(
                "password contains invalid control characters or is too long"
            ));
        }
        Ok(())
    }
}

/// Encrypted credential blob persisted in `ingest.sources`.
#[derive(Debug, Clone)]
pub struct EncryptedCredentials {
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 12],
    pub key_version: CredentialKeyVersion,
}

/// AES-256-GCM cipher for encrypting per-user source credentials at rest in PostgreSQL.
/// Ciphertexts are authenticated with AAD binding `(key_version, owner_role, source_id)` so rows
/// cannot be replayed or swapped across users.
pub struct SourceCipher {
    cipher: Aes256Gcm,
    key_id: String,
}

impl SourceCipher {
    pub fn new(key: &[u8; 32]) -> Result<Self> {
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|e| anyhow!("failed to initialize AES-256-GCM cipher: {e}"))?;
        let mut hasher = Sha256::new();
        hasher.update(b"lifecontext:sources-key-id:v1:");
        hasher.update(key);
        let digest = hasher.finalize();
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut hex = String::with_capacity(16);
        for b in &digest[..8] {
            hex.push(HEX[(b >> 4) as usize] as char);
            hex.push(HEX[(b & 0x0f) as usize] as char);
        }
        let key_id = format!("v{}:{hex}", CredentialKeyVersion::V1Legacy.as_i16());
        Ok(Self { cipher, key_id })
    }

    /// Non-secret key fingerprint (`v<version>:<16-hex>`) for audit attribution.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn encrypt(
        &self,
        owner_role: &str,
        source_id: Uuid,
        creds: &ImapCredentials,
    ) -> Result<EncryptedCredentials> {
        self.encrypt_with_aad(
            CredentialKeyVersion::V1Legacy,
            &build_aad_v1(owner_role, source_id),
            creds,
        )
    }

    /// Encrypt credentials with AAD binding `(key_version=2, owner_role, source_id, host, port, tls_mode)`
    /// so DB-level endpoint tampering fails AEAD decryption.
    pub fn encrypt_for_endpoint(
        &self,
        binding: &EndpointBinding<'_>,
        creds: &ImapCredentials,
    ) -> Result<EncryptedCredentials> {
        let aad = build_aad_v2(binding);
        self.encrypt_with_aad(CredentialKeyVersion::V2EndpointBound, &aad, creds)
    }

    /// Encrypt Paperless-ngx API token with AAD binding `(key_version=2, paperless, owner_role, source_id, base_url)`
    /// so DB-level URL tampering fails AEAD decryption.
    pub fn encrypt_paperless_for_endpoint(
        &self,
        binding: &PaperlessEndpointBinding<'_>,
        creds: &PaperlessCredentials,
    ) -> Result<EncryptedCredentials> {
        let aad = build_paperless_aad_v2(binding);
        self.encrypt_with_aad(CredentialKeyVersion::V2EndpointBound, &aad, creds)
    }

    fn encrypt_with_aad<T: Serialize>(
        &self,
        key_version: CredentialKeyVersion,
        aad: &str,
        creds: &T,
    ) -> Result<EncryptedCredentials> {
        let mut nonce_bytes = [0u8; 12];
        rand::rng().fill(&mut nonce_bytes);

        let plaintext = Zeroizing::new(
            serde_json::to_vec(creds).context("failed to serialize source credentials")?,
        );

        let ciphertext = self
            .cipher
            .encrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("failed to encrypt source credentials"))?;

        Ok(EncryptedCredentials {
            ciphertext,
            nonce: nonce_bytes,
            key_version,
        })
    }

    pub fn decrypt(
        &self,
        owner_role: &str,
        source_id: Uuid,
        key_version: CredentialKeyVersion,
        ciphertext: &[u8],
        nonce: &[u8],
    ) -> Result<ImapCredentials> {
        if key_version != CredentialKeyVersion::V1Legacy {
            return Err(anyhow!(
                "unsupported credentials key_version {} for v1 decrypt",
                key_version.as_i16()
            ));
        }
        let aad = build_aad_v1(owner_role, source_id);
        self.decrypt_with_aad(source_id, &aad, ciphertext, nonce)
    }

    /// Decrypt credentials supporting both v2 endpoint-bound AAD and legacy v1 AAD rows.
    pub fn decrypt_for_endpoint(
        &self,
        binding: &EndpointBinding<'_>,
        key_version: CredentialKeyVersion,
        ciphertext: &[u8],
        nonce: &[u8],
    ) -> Result<ImapCredentials> {
        let aad = match key_version {
            CredentialKeyVersion::V2EndpointBound => build_aad_v2(binding),
            CredentialKeyVersion::V1Legacy => build_aad_v1(binding.owner_role, binding.source_id),
        };
        self.decrypt_with_aad(binding.source_id, &aad, ciphertext, nonce)
    }

    /// Decrypt Paperless-ngx credentials verifying v2 endpoint-bound AAD (`base_url`).
    pub fn decrypt_paperless_for_endpoint(
        &self,
        binding: &PaperlessEndpointBinding<'_>,
        key_version: CredentialKeyVersion,
        ciphertext: &[u8],
        nonce: &[u8],
    ) -> Result<PaperlessCredentials> {
        let aad = match key_version {
            CredentialKeyVersion::V2EndpointBound => build_paperless_aad_v2(binding),
            CredentialKeyVersion::V1Legacy => build_aad_v1(binding.owner_role, binding.source_id),
        };
        self.decrypt_with_aad(binding.source_id, &aad, ciphertext, nonce)
    }

    fn decrypt_with_aad<T: DeserializeOwned>(
        &self,
        source_id: Uuid,
        aad: &str,
        ciphertext: &[u8],
        nonce: &[u8],
    ) -> Result<T> {
        let nonce_arr: [u8; 12] = nonce
            .try_into()
            .map_err(|_| anyhow!("invalid AES-256-GCM nonce length {}", nonce.len()))?;

        let plaintext = Zeroizing::new(
            self.cipher
                .decrypt(
                    &Nonce::from(nonce_arr),
                    Payload {
                        msg: ciphertext,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| {
                    anyhow!(
                        "failed to decrypt credentials for source {source_id} (key mismatch or tampered row)"
                    )
                })?,
        );

        let creds: T = serde_json::from_slice(plaintext.as_slice())
            .context("decrypted source credentials JSON is malformed")?;
        Ok(creds)
    }
}

fn build_aad_v1(owner_role: &str, source_id: Uuid) -> String {
    format!("lifecontext:ingest.sources:v1:{owner_role}:{source_id}")
}

fn build_aad_v2(binding: &EndpointBinding<'_>) -> String {
    format!(
        "lifecontext:ingest.sources:v2:{}:{}:{}:{}:{}",
        binding.owner_role,
        binding.source_id,
        binding.host.trim().to_ascii_lowercase(),
        binding.port,
        binding.tls_mode.as_str(),
    )
}

fn build_paperless_aad_v2(binding: &PaperlessEndpointBinding<'_>) -> String {
    format!(
        "lifecontext:ingest.sources:v2:paperless:{}:{}:{}",
        binding.owner_role,
        binding.source_id,
        binding.base_url.trim().trim_end_matches('/'),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_and_aad_binding() -> anyhow::Result<()> {
        let key = [0x42u8; 32];
        let cipher = SourceCipher::new(&key)?;
        let id = Uuid::now_v7();
        let creds = ImapCredentials {
            username: "alice@example.com".to_string(),
            password: "app-password-secret".to_string(),
        };

        let enc = cipher.encrypt("alice", id, &creds)?;
        assert_ne!(enc.ciphertext, b"app-password-secret");

        let dec = cipher.decrypt("alice", id, enc.key_version, &enc.ciphertext, &enc.nonce)?;
        assert_eq!(dec.username, "alice@example.com");
        assert_eq!(dec.password, "app-password-secret");

        // Swapping owner_role or source_id MUST fail AEAD authentication.
        assert!(
            cipher
                .decrypt("bob", id, enc.key_version, &enc.ciphertext, &enc.nonce)
                .is_err()
        );
        assert!(
            cipher
                .decrypt(
                    "alice",
                    Uuid::now_v7(),
                    enc.key_version,
                    &enc.ciphertext,
                    &enc.nonce
                )
                .is_err()
        );

        // Wrong key MUST fail.
        let other = SourceCipher::new(&[0x99u8; 32])?;
        assert!(
            other
                .decrypt("alice", id, enc.key_version, &enc.ciphertext, &enc.nonce)
                .is_err()
        );

        // Endpoint-bound v2 encryption rejects DB-level host/port/tls_mode tampering,
        // while decrypt_for_endpoint remains backwards-compatible with legacy v1 rows.
        let binding = EndpointBinding {
            owner_role: "alice",
            source_id: id,
            host: "imap.gmail.com",
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
        };
        let enc_v2 = cipher.encrypt_for_endpoint(&binding, &creds)?;
        assert_eq!(enc_v2.key_version, CredentialKeyVersion::V2EndpointBound);
        let dec_v2 = cipher.decrypt_for_endpoint(
            &binding,
            enc_v2.key_version,
            &enc_v2.ciphertext,
            &enc_v2.nonce,
        )?;
        assert_eq!(dec_v2.password, "app-password-secret");
        assert!(
            cipher
                .decrypt_for_endpoint(
                    &EndpointBinding {
                        host: "evil.example",
                        ..binding
                    },
                    enc_v2.key_version,
                    &enc_v2.ciphertext,
                    &enc_v2.nonce,
                )
                .is_err()
        );
        assert!(
            cipher
                .decrypt_for_endpoint(
                    &EndpointBinding {
                        port: 1993,
                        ..binding
                    },
                    enc_v2.key_version,
                    &enc_v2.ciphertext,
                    &enc_v2.nonce,
                )
                .is_err()
        );
        assert!(
            cipher
                .decrypt_for_endpoint(
                    &EndpointBinding {
                        tls_mode: ImapTlsMode::StartTls,
                        ..binding
                    },
                    enc_v2.key_version,
                    &enc_v2.ciphertext,
                    &enc_v2.nonce,
                )
                .is_err()
        );
        let dec_legacy =
            cipher.decrypt_for_endpoint(&binding, enc.key_version, &enc.ciphertext, &enc.nonce)?;
        assert_eq!(dec_legacy.password, "app-password-secret");
        Ok(())
    }

    #[test]
    fn debug_redacts_password() {
        let creds = ImapCredentials {
            username: "alice@example.org".to_string(),
            password: "super-secret-value".to_string(),
        };
        let dbg = format!("{creds:?}");
        assert!(dbg.contains("alice@example.org"));
        assert!(!dbg.contains("super-secret-value"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn paperless_credentials_debug_redacts_token_and_validates_aad_binding() -> anyhow::Result<()> {
        let creds = PaperlessCredentials {
            api_token: "plx-secret-token-987654".to_string(),
        };
        creds.validate()?;
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("plx-secret-token-987654"));
        assert!(dbg.contains("[REDACTED]"));

        assert!(
            PaperlessCredentials {
                api_token: "   ".to_string()
            }
            .validate()
            .is_err()
        );
        assert!(
            PaperlessCredentials {
                api_token: "tok\r\nX-Injected: 1".to_string()
            }
            .validate()
            .is_err()
        );

        let cipher = SourceCipher::new(&[0x55u8; 32])?;
        let id = Uuid::now_v7();
        let binding = PaperlessEndpointBinding {
            owner_role: "alice",
            source_id: id,
            base_url: "https://paperless.example.com",
        };
        let enc = cipher.encrypt_paperless_for_endpoint(&binding, &creds)?;
        assert_eq!(enc.key_version, CredentialKeyVersion::V2EndpointBound);
        assert_ne!(enc.ciphertext, b"plx-secret-token-987654");

        let dec = cipher.decrypt_paperless_for_endpoint(
            &binding,
            enc.key_version,
            &enc.ciphertext,
            &enc.nonce,
        )?;
        assert_eq!(dec.api_token, "plx-secret-token-987654");

        // Swapping base_url, owner_role, or source_id MUST fail AEAD decryption.
        assert!(
            cipher
                .decrypt_paperless_for_endpoint(
                    &PaperlessEndpointBinding {
                        base_url: "https://evil.example.com",
                        ..binding
                    },
                    enc.key_version,
                    &enc.ciphertext,
                    &enc.nonce,
                )
                .is_err()
        );
        assert!(
            cipher
                .decrypt_paperless_for_endpoint(
                    &PaperlessEndpointBinding {
                        owner_role: "bob",
                        ..binding
                    },
                    enc.key_version,
                    &enc.ciphertext,
                    &enc.nonce,
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn key_id_is_deterministic_non_secret_v1_hex_fingerprint() -> anyhow::Result<()> {
        let k1 = [0x42u8; 32];
        let k2 = [0x99u8; 32];
        let c1a = SourceCipher::new(&k1)?;
        let c1b = SourceCipher::new(&k1)?;
        let c2 = SourceCipher::new(&k2)?;

        assert_eq!(c1a.key_id(), c1b.key_id());
        assert_ne!(c1a.key_id(), c2.key_id());
        assert!(c1a.key_id().starts_with("v1:"));
        let hex_part = c1a
            .key_id()
            .strip_prefix("v1:")
            .context("key_id should have v1: prefix")?;
        assert_eq!(hex_part.len(), 16);
        assert!(
            hex_part
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        Ok(())
    }
}
