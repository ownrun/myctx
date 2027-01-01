//! The encryption of Bitwarden, only the half that reads. Written after its white paper:
//! <https://bitwarden.com/help/bitwarden-security-white-paper/>
//!
//! It reads the two types that the servers and apps use today. The older ones without a MAC are refused, so a
//! server cannot get an unprotected value accepted. Accounts with the new encryption (type 7) do not work yet.

use aes::Aes256;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt as _, KeyIvInit as _};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, KeyInit as _, Mac as _};
use myctx_secret::{SecretBytes, SecretKey, SecretText};
use nutype::nutype;
use rsa::PrivateKey;
use rsa::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, EncodePublicKey as _};
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroizing;

/// AES-256-CBC, then HMAC-SHA256 over the IV and the encrypted bytes: `2.<iv>|<bytes>|<mac>`.
const AES_CBC_HMAC: &str = "2";
/// RSA-OAEP with SHA-1: `4.<bytes>`. Type 3 with SHA-256 exists on paper only.
const RSA_OAEP_SHA1: &str = "4";
const RSA_BITS: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum CryptoError {
    #[error("an encrypted value is malformed")]
    Malformed,
    #[error("a value has an encryption type that is not supported")]
    UnsupportedType,
    #[error("a value was changed or belongs to another key")]
    WrongKey,
    #[error("a key or text inside an encrypted value is not valid")]
    InvalidContent,
    #[error("a new key could not be made")]
    NoNewKey,
}

/// The key of an account, an organization or a single item: 32 bytes for AES, then 32 bytes for the MAC.
#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
pub(crate) struct SymmetricKey(SecretKey<64>);

impl SymmetricKey {
    fn from_bytes(raw: Vec<u8>) -> Result<Self, CryptoError> {
        SecretKey::try_from(raw)
            .map(Self::new)
            .map_err(|_wrong_length| CryptoError::InvalidContent)
    }

    fn open(&self, sealed: &str) -> Result<SecretBytes, CryptoError> {
        let parts = content(sealed, AES_CBC_HMAC)?
            .split('|')
            .map(|part| BASE64.decode(part))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_not_base64| CryptoError::Malformed)?;
        let [iv, encrypted, tag] =
            <[_; 3]>::try_from(parts).map_err(|_other_count| CryptoError::Malformed)?;
        self.as_ref().expose_to(|key| {
            let (aes_key, mac_key) = key.split_at(32);

            let mut mac = Hmac::<Sha256>::new_from_slice(mac_key)
                .map_err(|_wrong_length| CryptoError::InvalidContent)?;
            mac.update(&iv);
            mac.update(&encrypted);
            // In constant time, and before anything is decrypted.
            mac.verify_slice(&tag)
                .map_err(|_other_mac| CryptoError::WrongKey)?;

            cbc::Decryptor::<Aes256>::new_from_slices(aes_key, &iv)
                .map_err(|_wrong_length| CryptoError::Malformed)?
                .decrypt_padded_vec::<Pkcs7>(&encrypted)
                .map(SecretBytes::from)
                .map_err(|_bad_padding| CryptoError::Malformed)
        })
    }

    pub(crate) fn open_text(&self, sealed: &str) -> Result<SecretText, CryptoError> {
        let bytes = self.open(sealed)?;
        str::from_utf8(bytes.expose())
            .map(SecretText::from)
            .map_err(|_not_text| CryptoError::InvalidContent)
    }

    /// The key of a single item, sealed with the key of its account or organization.
    pub(crate) fn open_key(&self, sealed: &str) -> Result<Self, CryptoError> {
        Self::from_bytes(self.open(sealed)?.expose().to_vec())
    }

    pub(crate) fn open_private_key(&self, sealed: &str) -> Result<PrivateKey, CryptoError> {
        self.open(sealed)?
            .expose_to(PrivateKey::from_pkcs8_der)
            .map_err(|_not_a_key| CryptoError::InvalidContent)
    }

    /// Opens a key that somebody sealed for the owner of `private_key`. This does not say who sealed it.
    pub(crate) fn from_shared(sealed: &str, private_key: &PrivateKey) -> Result<Self, CryptoError> {
        let encrypted = BASE64
            .decode(content(sealed, RSA_OAEP_SHA1)?)
            .map_err(|_not_base64| CryptoError::Malformed)?;
        let raw = private_key
            .oaep_decrypt::<Sha1>(&encrypted)
            .map_err(|_other_key| CryptoError::WrongKey)?;
        Self::from_bytes(raw)
    }
}

/// The part after the type. Any other type is refused.
fn content<'a>(sealed: &'a str, expected_type: &str) -> Result<&'a str, CryptoError> {
    match sealed.split_once('.') {
        Some((found, content)) if found == expected_type => Ok(content),
        Some(_) => Err(CryptoError::UnsupportedType),
        None => Err(CryptoError::Malformed),
    }
}

/// Opens the answer of the phone to one request. PKCS #8 in Base64, so that it can be saved with the request.
#[nutype(constructor(visibility = private), derive(Debug, AsRef, Deserialize))]
pub(crate) struct RequestKey(SecretText);

impl RequestKey {
    pub(crate) fn open(&self) -> Result<PrivateKey, CryptoError> {
        self.as_ref().expose_to(|text| {
            let der = BASE64
                .decode(text)
                .map(Zeroizing::new)
                .map_err(|_not_base64| CryptoError::Malformed)?;
            PrivateKey::from_pkcs8_der(&der).map_err(|_not_a_key| CryptoError::InvalidContent)
        })
    }
}

/// A key pair for one approval. The phone seals the key of the account for it.
pub(crate) struct NewKeyPair {
    pub(crate) private_key: RequestKey,
    /// The `SubjectPublicKeyInfo`, as the server and the fingerprint phrase expect it.
    pub(crate) public_key: Vec<u8>,
}

impl NewKeyPair {
    /// Slow. Call it outside the async runtime.
    pub(crate) fn generate() -> Result<Self, CryptoError> {
        let private_key = PrivateKey::new(&mut rand::rng(), RSA_BITS)
            .map_err(|_no_primes| CryptoError::NoNewKey)?;
        let public_key = private_key
            .to_public_key()
            .to_public_key_der()
            .map_err(|_not_encoded| CryptoError::NoNewKey)?;
        let private_key = private_key
            .to_pkcs8_der()
            .map_err(|_not_encoded| CryptoError::NoNewKey)?;
        Ok(Self {
            private_key: RequestKey::new(BASE64.encode(private_key.as_bytes()).into()),
            public_key: public_key.as_bytes().to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::fake_server::{organization_key_bytes, user_key_bytes, vault};

    // "Gruesse" with umlaut and sharp s, made with Python: AES key 00..1f, MAC key 20..3f, 16 bytes a5 as IV.
    const HELLO: &str = "2.paWlpaWlpaWlpaWlpaWlpQ==|x9wkZl+tgJU5dZeLY40TMg==|TpdKdG7Ppe/0bvBU/N0m+d/e8DJrLBSxyXz4R3EYF8E=";

    fn user_key() -> Result<SymmetricKey, CryptoError> {
        SymmetricKey::from_bytes(user_key_bytes().to_vec())
    }

    #[test]
    fn opens_a_text_from_another_implementation() -> anyhow::Result<()> {
        assert_eq!(user_key()?.open_text(HELLO)?.expose(), "Gr\u{fc}\u{df}e");
        Ok(())
    }

    #[rstest]
    #[case::iv(0)]
    #[case::bytes(1)]
    #[case::mac(2)]
    fn refuses_a_changed_part(#[case] changed: usize) -> anyhow::Result<()> {
        let parts = HELLO[2..]
            .split('|')
            .enumerate()
            .map(|(at, part)| {
                let mut bytes = BASE64.decode(part)?;
                if at == changed {
                    bytes[0] ^= 1;
                }
                Ok(BASE64.encode(bytes))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let changed = format!("2.{}", parts.join("|"));
        assert_eq!(
            user_key()?.open_text(&changed).err(),
            Some(CryptoError::WrongKey)
        );
        Ok(())
    }

    #[test]
    fn refuses_a_shortened_mac_and_another_key() -> anyhow::Result<()> {
        let (start, _mac) = HELLO.rsplit_once('|').unwrap_or_default();
        let without_mac = format!("{start}|");
        assert_eq!(
            user_key()?.open_text(&without_mac).err(),
            Some(CryptoError::WrongKey)
        );
        let other = SymmetricKey::from_bytes(organization_key_bytes().to_vec())?;
        assert_eq!(other.open_text(HELLO).err(), Some(CryptoError::WrongKey));
        Ok(())
    }

    #[test]
    fn refuses_types_without_a_mac_and_unknown_types() -> anyhow::Result<()> {
        let parts: Vec<_> = HELLO[2..].split('|').collect();
        let old = format!("0.{}|{}", parts[0], parts[1]);
        let new = format!("7.{}", parts[1]);
        [old.as_str(), &new, "02.a|b|c", "4.AAAA", ".a|b|c"]
            .into_iter()
            .try_for_each(|sealed| {
                let found = user_key()?.open_text(sealed).err();
                assert_eq!(found, Some(CryptoError::UnsupportedType), "{sealed}");
                anyhow::Ok(())
            })
    }

    #[rstest]
    #[case("")]
    #[case("2")]
    #[case("2.")]
    #[case("2.AAAA|AAAA")]
    #[case("2.AAAA|AAAA|AAAA|AAAA")]
    #[case("2.not base64|AAAA|AAAA")]
    fn refuses_malformed_values(#[case] sealed: &str) -> anyhow::Result<()> {
        assert_eq!(
            user_key()?.open_text(sealed).err(),
            Some(CryptoError::Malformed)
        );
        Ok(())
    }

    #[test]
    fn opens_shared_keys_only_with_sha1() -> anyhow::Result<()> {
        let vault = vault()?;
        let sealed = |at: &str| {
            vault
                .pointer(at)
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
        };
        let private_key = user_key()?.open_private_key(sealed("/profile/privateKey"))?;
        let organization =
            SymmetricKey::from_shared(sealed("/profile/organizations/0/key"), &private_key)?;
        assert_eq!(organization.as_ref().expose(), &organization_key_bytes());

        // The same key sealed with SHA-256: refused by its type, and it does not open under the other name.
        let sha256 = sealed("/profile/organizations/1/key");
        assert_eq!(
            SymmetricKey::from_shared(sha256, &private_key).err(),
            Some(CryptoError::UnsupportedType)
        );
        assert_eq!(
            SymmetricKey::from_shared(&sha256.replacen('3', "4", 1), &private_key).err(),
            Some(CryptoError::WrongKey)
        );
        Ok(())
    }

    #[test]
    fn a_key_needs_its_full_length() {
        [0, 32, 63, 65].into_iter().for_each(|length| {
            assert_eq!(
                SymmetricKey::from_bytes(vec![0; length]).err(),
                Some(CryptoError::InvalidContent)
            );
        });
    }
}
