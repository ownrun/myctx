//! One-time codes: RFC 6238 and the variant of Steam.
//!
//! An item keeps the bare secret in Base32, an `otpauth://totp/` address or `steam://` with the secret.

use data_encoding::Specification;
use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
use myctx_connector_api::{Revealed, RevealedSecret};
use myctx_secret::{SecretBytes, SecretText};
use nutype::nutype;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use url::form_urlencoded;
use zeroize::Zeroizing;

const STEAM_LETTERS: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";
const STEAM_LENGTH: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum TotpError {
    #[error("the item has no valid secret for one-time codes")]
    InvalidSecret,
    #[error("the item asks for one-time codes of another kind than TOTP")]
    NotTotp,
    #[error("the item asks for an unknown hash")]
    UnknownHash,
    #[error("the item asks for a number of digits outside 5 to 10")]
    InvalidDigits,
    #[error("the item asks for a period outside 1 second to 1 hour")]
    InvalidPeriod,
    #[error("the clock of the server is wrong")]
    InvalidTime,
}

/// What the one-time codes are made of. It never leaves this crate.
#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
struct TotpSecret(SecretBytes);

impl TotpSecret {
    /// Websites show secrets in groups, in small letters, and without the padding.
    fn from_base32(secret: &str) -> Result<Self, TotpError> {
        let mut base32 = Specification::new();
        base32.symbols.push_str("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567");
        // Some websites leave bits in the last letter that mean nothing.
        base32.check_trailing_bits = false;
        base32.ignore.push_str(" -=");
        base32.translate.from.push_str("abcdefghijklmnopqrstuvwxyz");
        base32.translate.to.push_str("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        base32
            .encoding()
            .map_err(|_fixed_and_valid| TotpError::InvalidSecret)?
            .decode(secret.as_bytes())
            .map(SecretBytes::from)
            .ok()
            .filter(|secret| !secret.expose().is_empty())
            .map(Self::new)
            .ok_or(TotpError::InvalidSecret)
    }
}

enum Hash {
    Sha1,
    Sha256,
    Sha512,
}

struct Config {
    secret: TotpSecret,
    hash: Hash,
    digits: u32,
    period: i64,
    steam: bool,
}

pub(crate) fn code_at(config: &SecretText, now: Timestamp) -> Result<Revealed, TotpError> {
    config.expose_to(|config| make_code(config, now))
}

fn make_code(config: &str, now: Timestamp) -> Result<Revealed, TotpError> {
    let config = Config::parse(config.trim())?;
    if now < Timestamp::UNIX_EPOCH {
        return Err(TotpError::InvalidTime);
    }
    let step = now.as_second() / config.period;
    let counter = step.unsigned_abs();
    let secret = config.secret.as_ref().expose();
    let mac = match config.hash {
        Hash::Sha1 => mac::<Hmac<Sha1>>(secret, counter),
        Hash::Sha256 => mac::<Hmac<Sha256>>(secret, counter),
        Hash::Sha512 => mac::<Hmac<Sha512>>(secret, counter),
    }?;
    // RFC 4226, section 5.3: the last four bits say where the four bytes of the code start.
    let start = usize::from(mac.last().copied().unwrap_or_default() & 0x0f);
    let bytes = mac[start..].first_chunk().ok_or(TotpError::InvalidSecret)?;
    let number = u32::from_be_bytes(*bytes) & 0x7fff_ffff;

    let code: String = if config.steam {
        (0..STEAM_LENGTH)
            .scan(number, |rest, _| {
                let letter = STEAM_LETTERS[(*rest % 26) as usize];
                *rest /= 26;
                Some(char::from(letter))
            })
            .collect()
    } else {
        let width = config.digits as usize;
        format!("{:0width$}", u64::from(number) % 10_u64.pow(config.digits))
    };
    Ok(Revealed {
        secret: RevealedSecret::new(code.into()),
        valid_until: Some(
            Timestamp::from_second((step + 1) * config.period)
                .map_err(|_too_late| TotpError::InvalidTime)?,
        ),
    })
}

fn mac<M: Mac + KeyInit>(secret: &[u8], counter: u64) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    let mut mac = <M as KeyInit>::new_from_slice(secret)
        .map_err(|_any_length_is_fine| TotpError::InvalidSecret)?;
    mac.update(&counter.to_be_bytes());
    Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
}

impl Config {
    fn parse(config: &str) -> Result<Self, TotpError> {
        if let Some(secret) = strip_prefix(config, "steam://") {
            return Ok(Self {
                steam: true,
                ..Self::plain(secret)?
            });
        }
        let Some(address) = strip_prefix(config, "otpauth://") else {
            return Self::plain(config);
        };
        let (path, options) = address.split_once('?').ok_or(TotpError::InvalidSecret)?;
        let kind = path.split('/').next().unwrap_or_default();
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(TotpError::NotTotp);
        }
        let option = |name: &str| {
            form_urlencoded::parse(options.as_bytes())
                .find(|(found, _)| found.eq_ignore_ascii_case(name))
                .map(|(_, value)| Zeroizing::new(value.into_owned()))
        };
        let plain = Self::plain(&option("secret").ok_or(TotpError::InvalidSecret)?)?;
        Ok(Self {
            hash: option("algorithm").map_or(Ok(Hash::Sha1), |name| Hash::parse(&name))?,
            digits: option("digits")
                .map_or(Ok(plain.digits), |digits| digits.parse())
                .ok()
                .filter(|digits| (5..=10).contains(digits))
                .ok_or(TotpError::InvalidDigits)?,
            period: option("period")
                .map_or(Ok(plain.period), |period| period.parse())
                .ok()
                .filter(|period| (1..=3600).contains(period))
                .ok_or(TotpError::InvalidPeriod)?,
            steam: option("encoder").is_some_and(|encoder| encoder.eq_ignore_ascii_case("steam")),
            ..plain
        })
    }

    fn plain(secret: &str) -> Result<Self, TotpError> {
        Ok(Self {
            secret: TotpSecret::from_base32(secret)?,
            hash: Hash::Sha1,
            digits: 6,
            period: 30,
            steam: false,
        })
    }
}

impl Hash {
    fn parse(name: &str) -> Result<Self, TotpError> {
        match name.to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(TotpError::UnknownHash),
        }
    }
}

fn strip_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let (start, rest) = text.split_at_checked(prefix.len())?;
    start.eq_ignore_ascii_case(prefix).then_some(rest)
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    // The secrets of RFC 6238, appendix B, in Base32.
    const SHA1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const SHA256: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
    const SHA512: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";

    fn code(config: &str, second: i64) -> anyhow::Result<String> {
        let now = Timestamp::from_second(second)?;
        Ok(code_at(&config.into(), now)?
            .secret
            .as_ref()
            .expose()
            .to_owned())
    }

    #[rstest]
    #[case(59, "94287082", "46119246", "90693936")]
    #[case(1_111_111_109, "07081804", "68084774", "25091201")]
    #[case(1_111_111_111, "14050471", "67062674", "99943326")]
    #[case(1_234_567_890, "89005924", "91819424", "93441116")]
    #[case(2_000_000_000, "69279037", "90698825", "38618901")]
    #[case(20_000_000_000, "65353130", "77737706", "47863826")]
    fn gives_the_codes_of_rfc_6238(
        #[case] second: i64,
        #[case] sha1: &str,
        #[case] sha256: &str,
        #[case] sha512: &str,
    ) -> anyhow::Result<()> {
        [
            ("SHA1", SHA1, sha1),
            ("sha-256", SHA256, sha256),
            ("SHA512", SHA512, sha512),
        ]
        .into_iter()
        .try_for_each(|(hash, secret, expected)| {
            let config = format!(
                "otpauth://totp/Shop:alice@example.com?secret={secret}&digits=8&period=30&algorithm={hash}"
            );
            assert_eq!(code(&config, second)?, expected, "{hash}");
            Ok(())
        })
    }

    #[rstest]
    #[case("gezd gnbv gy3t qojq gezd gnbv gy3t qojq====", "287082")]
    #[case(
        "otpauth://totp/Shop?secret=GEZD+GNBV%20GY3TQOJQGEZDGNBVGY3TQOJQ",
        "287082"
    )]
    #[case("steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "PV9M4")]
    #[case(
        "otpauth://totp/Steam:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&encoder=steam",
        "PV9M4"
    )]
    fn reads_all_forms(#[case] config: &str, #[case] expected: &str) -> anyhow::Result<()> {
        assert_eq!(code(config, 59)?, expected);
        Ok(())
    }

    #[test]
    fn a_code_ends_with_its_period() -> anyhow::Result<()> {
        let config = format!("otpauth://totp/Shop?secret={SHA1}&period=60");
        let code = code_at(&config.into(), Timestamp::from_second(119)?)?;
        assert_eq!(code.valid_until, Some(Timestamp::from_second(120)?));
        Ok(())
    }

    #[rstest]
    #[case(-1)]
    #[case(-30_000)]
    fn refuses_times_before_1970(#[case] millisecond: i64) -> anyhow::Result<()> {
        let now = Timestamp::from_millisecond(millisecond)?;
        assert_eq!(
            code_at(&SHA1.into(), now).err(),
            Some(TotpError::InvalidTime)
        );
        Ok(())
    }

    #[rstest]
    #[case("", TotpError::InvalidSecret)]
    #[case("not base32!", TotpError::InvalidSecret)]
    #[case("otpauth://totp/Shop", TotpError::InvalidSecret)]
    #[case("otpauth://totp/Shop?secret=", TotpError::InvalidSecret)]
    #[case("otpauth://hotp/Shop?secret=GEZDGNBV", TotpError::NotTotp)]
    #[case(
        "otpauth://totp/Shop?secret=GEZDGNBV&algorithm=MD5",
        TotpError::UnknownHash
    )]
    #[case(
        "otpauth://totp/Shop?secret=GEZDGNBV&digits=11",
        TotpError::InvalidDigits
    )]
    #[case(
        "otpauth://totp/Shop?secret=GEZDGNBV&digits=x",
        TotpError::InvalidDigits
    )]
    #[case(
        "otpauth://totp/Shop?secret=GEZDGNBV&period=0",
        TotpError::InvalidPeriod
    )]
    #[case(
        "otpauth://totp/Shop?secret=GEZDGNBV&period=-30",
        TotpError::InvalidPeriod
    )]
    fn refuses_other_settings(#[case] config: &str, #[case] expected: TotpError) {
        assert_eq!(
            code_at(&config.into(), Timestamp::UNIX_EPOCH).err(),
            Some(expected)
        );
    }
}
