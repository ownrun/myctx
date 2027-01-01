//! What the claims of a token say about a person.

use myctx_types::{AllowedEmailError, DisplayName, DisplayNameError, OidcEmail, Username};
use sha2::{Digest as _, Sha256};

/// Only a boolean true from the provider establishes a verified address.
pub fn verified_email(
    email: Option<&str>,
    verified: Option<&serde_json::Value>,
) -> Result<Option<OidcEmail>, AllowedEmailError> {
    if verified.and_then(serde_json::Value::as_bool) != Some(true) {
        return Ok(None);
    }
    email.map(OidcEmail::try_new).transpose()
}

pub fn extract_groups_from_claims(
    extra: &serde_json::Map<String, serde_json::Value>,
    claim_path: &str,
) -> Vec<String> {
    let resolved = if let Some(direct) = extra.get(claim_path) {
        Some(direct)
    } else if claim_path.contains('.') {
        let mut segments = claim_path.split('.');
        let first = segments.next();
        segments.fold(first.and_then(|seg| extra.get(seg)), |cur, seg| {
            cur.and_then(|v| v.get(seg))
        })
    } else {
        None
    };

    let Some(serde_json::Value::Array(items)) = resolved else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Normalize whitespace and strip non-printing characters from an OIDC name claim.
fn clean_display_claim(raw: &str) -> Option<String> {
    let printable: String = raw
        .chars()
        .filter(|ch| ch.is_whitespace() || !ch.is_control())
        .collect();
    let out = printable.split_whitespace().collect::<Vec<_>>().join(" ");
    (!out.is_empty()).then_some(out)
}

pub fn derive_jit_username_and_display(
    issuer: &str,
    sub: &str,
    preferred_username: Option<&str>,
    email: Option<&str>,
    name: Option<&str>,
) -> Result<(String, String), DisplayNameError> {
    let fallback_sub_slug = || {
        let mut hasher = Sha256::new();
        hasher.update(issuer.as_bytes());
        hasher.update([0x1f]);
        hasher.update(sub.as_bytes());
        let digest = hasher.finalize();
        format!("u_{}", hex::encode(&digest[..6]))
    };
    let has_hint = [preferred_username, email, name]
        .into_iter()
        .flatten()
        .any(|s| !s.trim().is_empty());
    let preferred = if has_hint {
        let candidate = Username::derive_candidate(preferred_username, email, name);
        if candidate == "u_user" {
            fallback_sub_slug()
        } else {
            candidate
        }
    } else {
        fallback_sub_slug()
    };
    let display = [name, preferred_username, email, Some(&preferred)]
        .into_iter()
        .flatten()
        .find_map(clean_display_claim)
        .unwrap_or_default();
    let display = DisplayName::try_truncated(display)?;
    Ok((preferred, display.into_inner()))
}

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};
    use rstest::rstest;

    use super::*;

    #[test]
    fn verified_email_preserves_complete_addresses_and_requires_a_boolean_claim() -> Result<()> {
        let yes = serde_json::json!(true);
        let full = format!("{}@Example.com", "X".repeat(308));
        let parsed = verified_email(Some(&full), Some(&yes))?.context("verified address")?;
        assert_eq!(parsed.as_str(), full);
        assert!(verified_email(Some("lee@localhost"), Some(&yes))?.is_some());
        [
            format!("x{full}"),
            "lee\n@example.com".into(),
            "lee@@example.com".into(),
            " ".into(),
        ]
        .into_iter()
        .try_for_each(|invalid| {
            assert!(verified_email(Some(&invalid), Some(&yes)).is_err());
            assert_eq!(
                verified_email(Some(&invalid), Some(&serde_json::json!("true")))?,
                None
            );
            assert_eq!(verified_email(Some(&invalid), None)?, None);
            anyhow::Ok(())
        })?;
        assert_eq!(verified_email(None, Some(&yes))?, None);
        Ok(())
    }

    /// Some providers send a claim without a value as an empty text.
    #[rstest]
    #[case::name(Some("alice"), Some("Alice Smith"), "Alice Smith")]
    #[case::username(Some("alice"), Some(" "), "alice")]
    #[case::email(Some(" "), None, "lee@example.com")]
    fn an_empty_claim_does_not_hide_the_next_one(
        #[case] username: Option<&str>,
        #[case] name: Option<&str>,
        #[case] expected: &str,
    ) -> Result<()> {
        let email = Some("lee@example.com");
        let (_, display) = derive_jit_username_and_display(
            "https://id.example.com",
            "sub",
            username,
            email,
            name,
        )?;
        assert_eq!(display, expected);
        Ok(())
    }

    #[test]
    fn oidc_display_names_are_cleaned_before_shortening() -> Result<()> {
        let derive = |name: &str| {
            derive_jit_username_and_display(
                "https://id.example.com",
                "sub",
                Some("alice"),
                None,
                Some(name),
            )
            .map(|(_, display)| display)
        };
        assert_eq!(derive("  Alice\n\tSmith\x07 ")?, "Alice Smith");
        assert_eq!(derive("Al\u{AD}ice\u{202E}")?, "Alice\u{FFFD}");
        assert_eq!(derive("   ")?, "alice");
        let long = "É".repeat(150);
        assert_eq!(
            derive(&format!("\n{long}"))?,
            DisplayName::try_truncated(&long)?.as_str()
        );
        Ok(())
    }
}
