use std::fs;

use anyhow::{Context as _, Result};
use secrecy::ExposeSecret as _;

use crate::*;

#[test]
fn age_recipient_validates_pq_classical_and_rejects_secret_keys()
-> Result<(), Box<dyn std::error::Error>> {
    let real_classical = "age1pyhcel9ehjhzuztkfgh0aepk8ld627m2403x2qfts9s3dad5gqjscvjkxu";
    let classical = AgeRecipient::try_new(format!("  {real_classical}  "))?;
    assert_eq!(classical.as_str(), real_classical);
    assert!(!classical.is_post_quantum());
    assert!(classical.is_classical());
    assert_eq!(
        classical.require_post_quantum(),
        Err(AgeRecipientError::ClassicalDisallowed)
    );
    assert_eq!(
        AgeRecipient::try_new_pq(real_classical),
        Err(AgeRecipientError::ClassicalDisallowed)
    );

    let pq_str = test_pq_age_recipient(0x42)?;
    assert_eq!(pq_str.len(), 1959);
    let pq = AgeRecipient::try_new_pq(&pq_str)?;
    assert!(pq.is_post_quantum());
    assert!(!pq.is_classical());
    assert!(pq.require_post_quantum().is_ok());

    let mut bad_pq = pq_str.clone();
    bad_pq.pop();
    bad_pq.push(if pq_str.ends_with('q') { 'p' } else { 'q' });
    assert_eq!(
        AgeRecipient::try_new(&bad_pq),
        Err(AgeRecipientError::InvalidRecipient)
    );

    assert_eq!(
        AgeRecipient::try_new("AGE-SECRET-KEY-PQ-1QQQQQQQQQQQQ"),
        Err(AgeRecipientError::SecretKeyInConfig)
    );
    assert_eq!(
        AgeRecipient::try_new("age-secret-key-1qqqqqqqqqqqq"),
        Err(AgeRecipientError::SecretKeyInConfig)
    );
    assert_eq!(AgeRecipient::try_new("   "), Err(AgeRecipientError::Empty));
    assert_eq!(
        AgeRecipient::try_new("Паспорт1234567890"),
        Err(AgeRecipientError::InvalidRecipient)
    );
    assert_eq!(
        AgeRecipient::try_new(real_classical.to_ascii_uppercase()),
        Err(AgeRecipientError::InvalidRecipient)
    );
    let bad_len_pq = test_encode_bech32("age1pq", &[0u8; 32])?;
    assert_eq!(
        AgeRecipient::try_new(&bad_len_pq),
        Err(AgeRecipientError::InvalidRecipient)
    );
    Ok(())
}

#[test]
fn invalid_fixture_prefix_returns_the_parse_error() -> anyhow::Result<()> {
    let Err(error) = test_encode_bech32("", &[0; 32]) else {
        anyhow::bail!("an empty prefix was accepted");
    };
    assert!(error.source().is_some());
    Ok(())
}

#[cfg(unix)]
#[test]
fn read_secret_file_enforces_owner_only_mode_and_size_cap() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir()?;
    let key_path = dir.path().join("identities.key");
    let pq_id = age::pq::Identity::generate();
    let raw_key = pq_id.to_string().expose_secret().to_string();
    fs::write(&key_path, &raw_key)?;

    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644))?;
    assert!(ParsedIdentities::read_secret_file(&key_path).is_err());

    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
    let secret = ParsedIdentities::read_secret_file(&key_path)?;
    assert_eq!(secret.expose_secret(), raw_key);
    let parsed = ParsedIdentities::from_file(&key_path, false)?;
    assert_eq!(parsed.pq_count(), 1);

    let oversized = dir.path().join("oversized.key");
    fs::write(&oversized, vec![b'a'; MAX_IDENTITIES_BYTES + 1])?;
    fs::set_permissions(&oversized, fs::Permissions::from_mode(0o600))?;
    assert!(ParsedIdentities::read_secret_file(&oversized).is_err());
    Ok(())
}

#[test]
fn identities_follow_the_policy_and_never_show_the_keys() -> Result<()> {
    let id = age::pq::Identity::generate();
    let secret = id.to_string();
    let classical = test_encode_bech32("age-secret-key-", &[0x42; 32])?.to_ascii_uppercase();
    let text = format!("# offline copy\n\n{0}\n{0}\n", secret.expose_secret());

    let parsed = ParsedIdentities::parse(&text, false)?;
    let recipients = parsed.recipients()?;
    assert_eq!(recipients.len(), 1);
    assert_eq!(recipients[0].as_str(), id.to_public().to_string());
    assert!(!format!("{parsed:?}").contains(secret.expose_secret()));

    assert!(ParsedIdentities::parse(&classical, false).is_err());
    assert!(ParsedIdentities::parse(&classical, true).is_ok());
    assert!(ParsedIdentities::parse("# nothing\n", false).is_err());
    Ok(())
}

#[test]
fn a_private_key_is_refused_as_a_public_key_and_not_shown() -> Result<()> {
    fn from_json<T: serde::de::DeserializeOwned>(text: &str) -> serde_json::Result<T> {
        serde_json::from_value(text.into())
    }
    let id = age::pq::Identity::generate();
    let public = id.to_public().to_string();
    assert_eq!(from_json::<AgeRecipient>(&public)?.as_str(), public);

    let secret = id.to_string();
    let secret = secret.expose_secret();
    let error = from_json::<AgeRecipient>(secret)
        .err()
        .context("a private key was accepted")?;
    assert!(!error.to_string().contains(secret));
    assert_eq!(
        AgeRecipient::try_new(secret),
        Err(AgeRecipientError::SecretKeyInConfig)
    );
    Ok(())
}
