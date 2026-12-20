use super::*;
use crate::validated::ValidationError;

#[test]
fn username_covers_all_variants_sanitization_and_serde() -> Result<(), Box<dyn std::error::Error>> {
    let u = Username::try_new("  alice_1  ")?;
    assert_eq!(u.as_str(), "alice_1");
    assert_eq!(u.to_string(), "alice_1");
    assert_eq!(
        Username::parse_normalized("  Alice_2 ")?.as_str(),
        "alice_2"
    );

    let max_len = "a".repeat(Username::MAX_CHARS);
    assert_eq!(Username::try_new(&max_len)?.as_str(), max_len);

    assert_eq!(Username::try_new("   "), Err(UsernameError::Empty));
    assert_eq!(
        Username::try_new("a".repeat(Username::MAX_CHARS + 1)),
        Err(UsernameError::TooLong {
            max: Username::MAX_CHARS,
            actual: Username::MAX_CHARS + 1
        })
    );
    assert_eq!(Username::try_new("Alice"), Err(UsernameError::InvalidStart));
    assert_eq!(Username::try_new("1bob"), Err(UsernameError::InvalidStart));
    assert_eq!(
        Username::try_new("alice-1"),
        Err(UsernameError::InvalidCharacters)
    );
    assert_eq!(
        Username::try_new("alice_B"),
        Err(UsernameError::InvalidCharacters)
    );

    for reserved in [
        "postgres",
        "context",
        "myctx_mcp",
        "myctx_user",
        "myctx_vault",
        "myctx_app",
        "public",
        "space_family",
        "pg_monitor",
    ] {
        let err = Username::try_new(reserved);
        assert_eq!(err, Err(UsernameError::Reserved(reserved.to_string())));
    }

    // Serde roundtrip + rejection
    let json = serde_json::to_string(&u)?;
    assert_eq!(json, "\"alice_1\"");
    let back: Username = serde_json::from_str(&json)?;
    assert_eq!(back, u);
    assert!(serde_json::from_str::<Username>("\"postgres\"").is_err());

    // Unified ValidationError conversion
    let ve: ValidationError = UsernameError::Empty.into();
    assert_eq!(ve.to_string(), "username must not be empty");
    Ok(())
}

#[test]
fn display_name_covers_all_variants_and_serde() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(DisplayName::default().as_str(), "");
    let dn = DisplayName::try_new("  Alice Smith  ")?;
    assert_eq!(dn.as_str(), "Alice Smith");
    assert_eq!(dn.to_string(), "Alice Smith");
    assert_eq!(
        DisplayName::try_new("a".repeat(DisplayName::MAX_CHARS))?.len(),
        DisplayName::MAX_CHARS
    );

    assert_eq!(
        DisplayName::try_new("a".repeat(DisplayName::MAX_CHARS + 1)),
        Err(DisplayNameError::TooLong {
            max: DisplayName::MAX_CHARS,
            actual: DisplayName::MAX_CHARS + 1
        })
    );
    assert_eq!(
        DisplayName::try_new("Alice\nBob"),
        Err(DisplayNameError::ControlCharacters)
    );
    assert_eq!(
        DisplayName::try_new("Alice\0"),
        Err(DisplayNameError::ControlCharacters)
    );
    assert_eq!(
        DisplayName::try_new("Alice\x1b[31m"),
        Err(DisplayNameError::ControlCharacters)
    );

    let json = serde_json::to_string(&dn)?;
    let back: DisplayName = serde_json::from_str(&json)?;
    assert_eq!(back, dn);
    assert!(serde_json::from_str::<DisplayName>("\"bad\\nname\"").is_err());

    let ve: ValidationError = DisplayNameError::ControlCharacters.into();
    assert!(ve.to_string().contains("control characters"));
    Ok(())
}

#[test]
fn derive_username_and_sanitize_display_name_handle_edge_cases() -> Result<(), DisplayNameError> {
    assert_eq!(
        Username::derive_candidate(Some("Alice.Smith"), Some("other@example.com"), Some("A")),
        "alice_smith"
    );
    assert_eq!(
        Username::derive_candidate(Some("alice@corp.example.com"), None, None),
        "alice"
    );
    assert_eq!(
        Username::derive_candidate(None, Some("Bob.Jones+1@Example.com"), Some("Bob")),
        "bob_jones_1"
    );
    assert_eq!(
        Username::derive_candidate(Some("   "), None, Some("Jane Doe!")),
        "jane_doe"
    );
    assert_eq!(
        Username::derive_candidate(Some("postgres"), None, None),
        "u_postgres"
    );
    assert_eq!(
        Username::derive_candidate(Some("space_home"), None, None),
        "u_space_home"
    );
    assert_eq!(
        Username::derive_candidate(Some("pg_stat"), None, None),
        "u_pg_stat"
    );
    assert_eq!(
        Username::derive_candidate(Some("12345"), None, None),
        "u_12345"
    );
    assert_eq!(Username::derive_candidate(None, None, None), "u_user");
    assert_eq!(
        Username::derive_candidate(Some("!!!"), Some("@@@"), Some("---")),
        "u_user"
    );

    let long = "a".repeat(100);
    let derived_long = Username::derive_candidate(Some(&long), None, None);
    assert_eq!(derived_long.len(), Username::MAX_CHARS);
    assert!(Username::parse(&derived_long).is_ok());

    for (p, e, n) in [
        (Some("postgres"), None, None),
        (Some("12345"), None, None),
        (None, Some("myctx_mcp@example.com"), None),
        (None, None, Some("___")),
    ] {
        let candidate = Username::derive_candidate(p, e, n);
        assert!(
            Username::parse(&candidate).is_ok(),
            "invalid derived candidate: {candidate:?}"
        );
    }

    assert_eq!(
        DisplayName::from_claims(Some("  Alice\n\tSmith\x07 "), Some("alice"))?.as_str(),
        "Alice Smith"
    );
    assert_eq!(
        DisplayName::from_claims(Some("   "), Some("alice_smith"))?.as_str(),
        "alice_smith"
    );
    assert_eq!(DisplayName::from_claims(None, None)?.as_str(), "");
    let long_name = "É".repeat(150);
    assert_eq!(
        DisplayName::from_claims(Some(&long_name), None)?
            .as_str()
            .chars()
            .count(),
        DisplayName::MAX_CHARS
    );
    Ok(())
}

#[test]
fn user_id_covers_all_variants_conversions_and_serde() -> Result<(), Box<dyn std::error::Error>> {
    let raw = Uuid::now_v7();
    let uid = UserId::from_non_nil(raw)?;
    assert_eq!(uid.as_uuid(), raw);
    assert_eq!(uid.into_uuid(), raw);
    assert_eq!(Uuid::from(uid), raw);
    assert_eq!(*uid.as_ref(), raw);
    assert_eq!(uid.to_string(), raw.to_string());

    let padded = format!("  {raw}  ");
    assert_eq!(UserId::try_new(&padded)?, uid);
    assert_eq!(UserId::parse(&padded)?, uid);
    assert_eq!(padded.parse::<UserId>()?, uid);
    assert_eq!(UserId::try_from(raw)?, uid);
    assert_eq!(UserId::try_from(padded.as_str())?, uid);
    assert_eq!(UserId::try_from(padded)?, uid);

    assert_eq!(UserId::try_new(""), Err(UserIdError::Empty));
    assert_eq!(UserId::try_new("   "), Err(UserIdError::Empty));
    assert_eq!(UserId::try_new("not-a-uuid"), Err(UserIdError::InvalidUuid));
    assert_eq!(
        UserId::try_new("00000000-0000-0000-0000-000000000000"),
        Err(UserIdError::NilUuid)
    );
    assert_eq!(UserId::from_non_nil(Uuid::nil()), Err(UserIdError::NilUuid));
    assert_eq!(UserId::try_from(Uuid::nil()), Err(UserIdError::NilUuid));

    let json = serde_json::to_string(&uid)?;
    assert_eq!(json, format!("\"{raw}\""));
    let back: UserId = serde_json::from_str(&json)?;
    assert_eq!(back, uid);
    assert!(serde_json::from_str::<UserId>("\"00000000-0000-0000-0000-000000000000\"").is_err());
    assert!(serde_json::from_str::<UserId>("\"not-a-uuid\"").is_err());
    assert!(serde_json::from_str::<UserId>("\"\"").is_err());

    let ve: ValidationError = UserIdError::NilUuid.into();
    assert_eq!(ve.to_string(), "user_id must not be the nil UUID");
    Ok(())
}
