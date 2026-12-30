use anyhow::{Context as _, Result};
use bech32::{Bech32, ByteIterExt as _, Fe32IterExt as _, Hrp};

pub fn test_encode_bech32(hrp: &str, payload: &[u8]) -> Result<String> {
    let hrp = Hrp::parse(hrp)
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("invalid test bech32 HRP {hrp:?}"))?;
    // `bech32::encode` refuses texts as long as a post-quantum key.
    Ok(payload
        .iter()
        .copied()
        .bytes_to_fes()
        .with_checksum::<Bech32>(&hrp)
        .chars()
        .collect())
}

pub fn test_pq_age_recipient(seed: u8) -> Result<String> {
    // Small bytes, because `age` refuses a key with a number above its limit.
    let payload: [u8; 1216] = std::array::from_fn(|i| seed.wrapping_add((i % 251) as u8) % 13);
    test_encode_bech32("age1pq", &payload)
}

pub fn test_classical_age_recipient(seed: u8) -> Result<String> {
    let payload: [u8; 32] = std::array::from_fn(|i| seed.wrapping_add(i as u8));
    test_encode_bech32("age", &payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_fixture_prefix_returns_the_parse_error() -> Result<()> {
        let Err(error) = test_encode_bech32("", &[0; 32]) else {
            anyhow::bail!("an empty prefix was accepted");
        };
        assert!(error.source().is_some());
        Ok(())
    }
}
