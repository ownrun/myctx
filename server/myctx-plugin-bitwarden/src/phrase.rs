//! The five words that a person compares with the ones on the phone.
//!
//! They stand for the public key of the request, so nobody between us and the phone can replace it unseen:
//! <https://bitwarden.com/help/fingerprint-phrase/>
//!
//! The word list is from the Electronic Frontier Foundation, CC BY 4.0. See the file `NOTICE`.

use hkdf::Hkdf;
use sha2::{Digest as _, Sha256};

use crate::crypto::CryptoError;

const WORDS: &str = include_str!("eff_large_wordlist.txt");
const WORD_COUNT: u32 = 7776;
const PHRASE_WORDS: usize = 5;

/// `email` must come from the person, not from the server. A server that can choose it can look for one that gives
/// the same words for a key of its own.
pub(crate) fn fingerprint(email: &str, public_key: &[u8]) -> Result<String, CryptoError> {
    let mut number = [0; 32];
    Hkdf::<Sha256>::from_prk(&Sha256::digest(public_key))
        .map_err(|_too_short| CryptoError::InvalidContent)?
        .expand(email.as_bytes(), &mut number)
        .map_err(|_too_long| CryptoError::InvalidContent)?;

    let words: Vec<_> = WORDS.lines().collect();
    let phrase: Vec<_> = (0..PHRASE_WORDS)
        .map(|_| words[divide(&mut number, WORD_COUNT) as usize])
        .collect();
    Ok(phrase.join("-"))
}

/// Divides a big-endian number in place and returns the rest.
fn divide(number: &mut [u8], divisor: u32) -> u32 {
    number.iter_mut().fold(0, |rest, byte| {
        let part = (rest << 8) | u32::from(*byte);
        *byte = (part / divisor) as u8;
        part % divisor
    })
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;

    use super::*;

    const PUBLIC_KEY: &str = concat!(
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2tMxZnJsOAnXANvtIvyUe+f/67soxOdwEE1PIb3nz/BmPG6081Fba7",
        "ZDM+R1qh0PkUMVB5RhTqeGsDF97ooAqE1x7y+5P97OdcAWvFC/UKWSuqnOc9rK2hDwtiUIRR3TvhjCD85qPwomEU0VV05YsPnq",
        "rAr6/y/bYx7+Ytlohnp83QJTntUUssRbbQVXWq3XTP8orCqywbmqsK/lAh4dweqHiCRB2nfh2hFXOFtj1j2PGHef8s/A0bIXSA",
        "iKxNa2hXTDx+g4w0O5VY78/Y1rCNe8rZ54oQahLCNaGvVjjbeiLgxDK/TDs2jcPnvsX3mND0tXDP1kG2lsBbcv52kSJQIDAQAB",
    );

    #[test]
    fn the_word_list_is_complete() {
        let words: Vec<_> = WORDS.lines().collect();
        assert_eq!(words.len(), WORD_COUNT as usize);
        assert_eq!((words[0], words[7775]), ("abacus", "zoom"));
    }

    // A key made for this test, and its words, both from Python. The same script gives the words that Bitwarden
    // publishes for its own test key.
    #[test]
    fn gives_the_words_of_another_implementation() -> anyhow::Result<()> {
        let mut key = BASE64.decode(PUBLIC_KEY)?;
        assert_eq!(key.len(), 294);
        let phrase = fingerprint("alice@example.com", &key)?;
        assert_eq!(phrase, "crank-tattered-tibia-syndrome-abroad");
        assert_ne!(phrase, fingerprint("bob@example.com", &key)?);
        key[100] ^= 1;
        assert_ne!(phrase, fingerprint("alice@example.com", &key)?);
        Ok(())
    }
}
