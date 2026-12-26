use super::*;
use crate::access::AgentId;
use crate::error::ValidationError;
use crate::macros::assert_enum_roundtrip;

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

    [
        "postgres",
        "context",
        "myctx_mcp",
        "myctx_user",
        "myctx_vault",
        "myctx_app",
        "public",
        "space_family",
        "pg_monitor",
    ]
    .into_iter()
    .for_each(|reserved| {
        let err = Username::try_new(reserved);
        assert_eq!(err, Err(UsernameError::Reserved(reserved.to_string())));
    });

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
fn derive_username_handles_edge_cases() {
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

    [
        (Some("postgres"), None, None),
        (Some("12345"), None, None),
        (None, Some("myctx_mcp@example.com"), None),
        (None, None, Some("___")),
    ]
    .into_iter()
    .for_each(|(p, e, n)| {
        let candidate = Username::derive_candidate(p, e, n);
        assert!(
            Username::parse(&candidate).is_ok(),
            "invalid derived candidate: {candidate:?}"
        );
    });
}

#[test]
fn display_name_truncation_keeps_control_rules() -> Result<(), DisplayNameError> {
    let full = "É".repeat(DisplayName::MAX_CHARS);
    let long = format!("  {full}x");
    assert_eq!(DisplayName::try_truncated(&long)?.as_str(), full);
    assert!(matches!(
        DisplayName::try_new(long),
        Err(DisplayNameError::TooLong { .. })
    ));
    assert_eq!(
        DisplayName::try_truncated(format!("{full}\nname")),
        Err(DisplayNameError::ControlCharacters)
    );
    Ok(())
}

#[test]
fn provider_registration_mode_roundtrips() -> anyhow::Result<()> {
    assert_enum_roundtrip(ProviderRegistrationMode::VARIANTS)?;
    assert_eq!(
        ProviderRegistrationMode::default(),
        ProviderRegistrationMode::InviteOnly
    );
    assert!("invalid".parse::<ProviderRegistrationMode>().is_err());
    Ok(())
}

#[test]
fn oidc_issuer_covers_all_variants_and_serde() -> Result<(), Box<dyn std::error::Error>> {
    let iss = OidcIssuer::try_new("  https://id.example.com/auth/v1///  ")?;
    assert_eq!(iss.as_str(), "https://id.example.com/auth/v1");
    assert_eq!(iss.to_string(), "https://id.example.com/auth/v1");

    let loopback = OidcIssuer::try_new("http://127.0.0.1:8085/auth/v1/")?;
    assert_eq!(loopback.as_str(), "http://127.0.0.1:8085/auth/v1");
    assert_eq!(
        OidcIssuer::try_new("http://localhost:8080")?.as_str(),
        "http://localhost:8080"
    );
    assert_eq!(
        OidcIssuer::try_new("http://[::1]:8080")?.as_str(),
        "http://[::1]:8080"
    );

    assert_eq!(OidcIssuer::try_new("   "), Err(OidcIssuerError::Empty));
    assert_eq!(
        OidcIssuer::try_new(format!("https://id.example.com/{}", "a".repeat(1024))),
        Err(OidcIssuerError::TooLong {
            max: OidcIssuer::MAX_CHARS,
            actual: "https://id.example.com/".len() + 1024,
        })
    );
    assert_eq!(
        OidcIssuer::try_new("https://id.example.com/\x07bad"),
        Err(OidcIssuerError::ControlCharacters)
    );
    assert_eq!(
        OidcIssuer::try_new("not-a-url"),
        Err(OidcIssuerError::InvalidUrl)
    );
    assert_eq!(
        OidcIssuer::try_new("ftp://id.example.com"),
        Err(OidcIssuerError::InvalidScheme)
    );
    assert_eq!(
        OidcIssuer::try_new("https://user:pass@id.example.com"),
        Err(OidcIssuerError::DisallowedComponents)
    );
    assert_eq!(
        OidcIssuer::try_new("https://id.example.com?foo=bar"),
        Err(OidcIssuerError::DisallowedComponents)
    );
    assert_eq!(
        OidcIssuer::try_new("https://id.example.com#frag"),
        Err(OidcIssuerError::DisallowedComponents)
    );
    assert_eq!(
        OidcIssuer::try_new("http://id.example.com"),
        Err(OidcIssuerError::InsecureScheme)
    );

    let json = serde_json::to_string(&iss)?;
    let back: OidcIssuer = serde_json::from_str(&json)?;
    assert_eq!(back, iss);
    assert!(serde_json::from_str::<OidcIssuer>("\"http://example.com\"").is_err());

    let ve: ValidationError = OidcIssuerError::InsecureScheme.into();
    assert!(ve.to_string().contains("https://"));

    assert_eq!(
        StoredOidcIssuer::try_new("  __legacy__  ")?.as_str(),
        "__legacy__"
    );
    assert_eq!(
        StoredOidcIssuer::try_new(" https://id.example.com/ ")?.as_str(),
        "https://id.example.com/"
    );
    assert_eq!(
        StoredOidcIssuer::try_new("http://pocket-id:1411")?.as_str(),
        "http://pocket-id:1411"
    );
    assert_eq!(
        StoredOidcIssuer::try_new("   "),
        Err(StoredOidcIssuerError::Empty)
    );
    assert_eq!(
        StoredOidcIssuer::try_new("a".repeat(OidcIssuer::MAX_CHARS + 1)),
        Err(StoredOidcIssuerError::TooLong {
            max: OidcIssuer::MAX_CHARS,
            actual: OidcIssuer::MAX_CHARS + 1,
        })
    );
    assert_eq!(
        StoredOidcIssuer::try_new("https://id.example.com/\nfoo"),
        Err(StoredOidcIssuerError::ControlCharacters)
    );
    Ok(())
}

#[test]
fn oidc_subject_covers_all_variants_and_serde() -> Result<(), Box<dyn std::error::Error>> {
    let sub = OidcSubject::try_new("sub-12345")?;
    assert_eq!(sub.as_str(), "sub-12345");
    assert_eq!(sub.to_string(), "sub-12345");
    assert_eq!(OidcSubject::try_new("alice smith")?.as_str(), "alice smith");

    assert_eq!(OidcSubject::try_new(""), Err(OidcSubjectError::Empty));
    ["  ", " alice", "alice ", "  sub-12345  ", "\u{00A0}alice"]
        .into_iter()
        .for_each(|padded| {
            assert_eq!(
                OidcSubject::try_new(padded),
                Err(OidcSubjectError::SurroundingWhitespace)
            );
        });
    assert_eq!(
        OidcSubject::try_new("s".repeat(OidcSubject::MAX_CHARS + 1)),
        Err(OidcSubjectError::TooLong {
            max: OidcSubject::MAX_CHARS,
            actual: OidcSubject::MAX_CHARS + 1
        })
    );
    assert_eq!(
        OidcSubject::try_new("sub\n1"),
        Err(OidcSubjectError::ControlCharacters)
    );
    assert_eq!(
        OidcSubject::try_new("\tsub"),
        Err(OidcSubjectError::ControlCharacters)
    );

    let json = serde_json::to_string(&sub)?;
    let back: OidcSubject = serde_json::from_str(&json)?;
    assert_eq!(back, sub);
    assert!(serde_json::from_str::<OidcSubject>("\"\"").is_err());
    assert!(serde_json::from_str::<OidcSubject>("\"alice \"").is_err());
    assert!(serde_json::from_str::<OidcSubject>("\" alice\"").is_err());
    Ok(())
}

#[test]
fn invite_ttl_hours_covers_bounds_and_serde() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(InviteTtlHours::default().into_inner(), 24);
    let h1 = InviteTtlHours::try_new(1)?;
    assert_eq!(h1.as_secs_i32(), 3600);
    assert_eq!(h1.to_string(), "1");
    let hmax = InviteTtlHours::try_new(InviteTtlHours::MAX)?;
    assert_eq!(hmax.as_secs_i32(), 604_800);

    assert_eq!(
        InviteTtlHours::try_new(0),
        Err(InviteTtlHoursError::OutOfRange {
            min: 1,
            max: 168,
            actual: 0
        })
    );
    assert_eq!(
        InviteTtlHours::try_new(169),
        Err(InviteTtlHoursError::OutOfRange {
            min: 1,
            max: 168,
            actual: 169
        })
    );
    assert_eq!(
        serde_json::from_str::<InviteTtlHours>("24")?,
        InviteTtlHours::default()
    );
    assert!(serde_json::from_str::<InviteTtlHours>("0").is_err());
    Ok(())
}

#[test]
fn oidc_provider_id_email_domain_and_allowed_email_cover_all_variants()
-> Result<(), Box<dyn std::error::Error>> {
    let pid = OidcProviderId::try_new("  Google-Work_1  ")?;
    assert_eq!(pid.as_str(), "google-work_1");
    assert_eq!(pid.env_suffix(), "GOOGLE_WORK_1");
    assert_eq!(OidcProviderId::try_new("0auth")?.as_str(), "0auth");
    assert_eq!(
        OidcProviderId::try_new("   "),
        Err(OidcProviderIdError::Empty)
    );
    assert_eq!(
        OidcProviderId::try_new("-google"),
        Err(OidcProviderIdError::InvalidStart)
    );
    assert_eq!(
        OidcProviderId::try_new("bad.id"),
        Err(OidcProviderIdError::InvalidCharacters)
    );
    assert_eq!(
        OidcProviderId::try_new("a".repeat(OidcProviderId::MAX_CHARS + 1)),
        Err(OidcProviderIdError::TooLong {
            max: OidcProviderId::MAX_CHARS,
            actual: OidcProviderId::MAX_CHARS + 1,
        })
    );

    let dom = EmailDomain::try_new("  Sub.Example-Corp.COM  ")?;
    assert_eq!(dom.as_str(), "sub.example-corp.com");
    assert_eq!(EmailDomain::try_new("   "), Err(EmailDomainError::Empty));
    assert_eq!(
        EmailDomain::try_new("bad\ndomain.com"),
        Err(EmailDomainError::ControlCharacters)
    );
    assert_eq!(
        EmailDomain::try_new("@example.com"),
        Err(EmailDomainError::InvalidDomain)
    );
    assert_eq!(
        EmailDomain::try_new("https://example.com"),
        Err(EmailDomainError::InvalidDomain)
    );
    assert_eq!(
        EmailDomain::try_new("bad domain.com"),
        Err(EmailDomainError::InvalidDomain)
    );
    assert_eq!(
        EmailDomain::try_new("localhost"),
        Err(EmailDomainError::InvalidDomain)
    );
    assert_eq!(
        EmailDomain::try_new("127.0.0.1"),
        Err(EmailDomainError::InvalidDomain)
    );
    assert_eq!(
        EmailDomain::try_new(".example.com"),
        Err(EmailDomainError::InvalidDomain)
    );
    assert_eq!(
        EmailDomain::try_new(format!("{}.com", "a".repeat(250))),
        Err(EmailDomainError::TooLong {
            max: EmailDomain::MAX_CHARS,
            actual: 254,
        })
    );

    let mail = AllowedEmail::try_new("  Alice.Smith+tag@Example.COM ")?;
    assert_eq!(mail.as_str(), "alice.smith+tag@example.com");
    assert_eq!(mail.domain(), "example.com");
    assert_eq!(AllowedEmail::try_new("  "), Err(AllowedEmailError::Empty));
    assert_eq!(
        AllowedEmail::try_new("alice\n@example.com"),
        Err(AllowedEmailError::ControlCharacters)
    );
    assert_eq!(
        AllowedEmail::try_new("no-at-sign"),
        Err(AllowedEmailError::InvalidFormat)
    );
    assert_eq!(
        AllowedEmail::try_new("@example.com"),
        Err(AllowedEmailError::InvalidFormat)
    );
    assert_eq!(
        AllowedEmail::try_new("alice@"),
        Err(AllowedEmailError::InvalidFormat)
    );
    assert_eq!(
        AllowedEmail::try_new("a@b@example.com"),
        Err(AllowedEmailError::InvalidFormat)
    );
    assert_eq!(
        AllowedEmail::try_new("alice @example.com"),
        Err(AllowedEmailError::InvalidFormat)
    );
    assert_eq!(
        AllowedEmail::try_new(format!("{}@example.com", "a".repeat(310))),
        Err(AllowedEmailError::TooLong {
            max: AllowedEmail::MAX_CHARS,
            actual: 322,
        })
    );
    Ok(())
}

#[test]
fn auth_scope_and_effective_scopes_enforce_lattice_and_forbid_console_full()
-> Result<(), InvalidScopeCombination> {
    let ctx_rw = EffectiveScopes::from_external_scope_str(
        "openid profile email groups context:read context:write offline_access",
    )?;
    assert!(ctx_rw.has(AuthScope::ContextRead));
    assert!(ctx_rw.has(AuthScope::ContextWrite));
    assert!(!ctx_rw.has(AuthScope::VaultRead));
    assert!(!ctx_rw.needs_vault_role());
    assert!(!ctx_rw.intersects_vault());
    assert_eq!(ctx_rw.to_guc_value(), "context:read,context:write");
    assert_eq!(ctx_rw.to_strings(), vec!["context:read", "context:write"]);

    let vault_ro = EffectiveScopes::from_external_scope_str("vault:read")?;
    assert!(vault_ro.has(AuthScope::VaultRead));
    assert!(!vault_ro.has(AuthScope::ContextRead));
    assert!(vault_ro.needs_vault_role());
    assert!(vault_ro.intersects_vault());
    assert_eq!(vault_ro.to_guc_value(), "vault:read");

    assert!(ctx_rw.can_request_secrets());
    assert!(vault_ro.can_request_secrets());
    assert!(!EffectiveScopes::from_external_scope_str("sources:read")?.can_request_secrets());

    let full = EffectiveScopes::console_full();
    assert!(full.is_console_full());
    assert!(full.has(AuthScope::ContextRead));
    assert!(full.has(AuthScope::SharingWrite));
    assert!(full.has(AuthScope::VaultWrite));
    assert!(full.has(AuthScope::SourcesWrite));
    assert!(full.needs_vault_role());
    assert_eq!(full.to_guc_value(), "console:full");
    assert!(AuthScope::parse_external("console:full").is_none());
    assert_eq!(
        EffectiveScopes::from_external_scope_str("context:read console:full"),
        Err(InvalidScopeCombination::InternalScopeForbidden)
    );

    [
        ("context:write", "context:write", "context:read"),
        ("sharing:write", "sharing:write", "context:read"),
        ("vault:write", "vault:write", "vault:read"),
        ("sources:write", "sources:write", "sources:read"),
        ("context:read vault:write", "vault:write", "vault:read"),
    ]
    .into_iter()
    .for_each(|(raw, write_scope, read_scope)| {
        assert_eq!(
            EffectiveScopes::from_external_scope_str(raw),
            Err(InvalidScopeCombination::WriteRequiresRead {
                write_scope,
                read_scope
            }),
            "raw={raw}"
        );
    });

    let all_ext = EffectiveScopes::from_scopes([
        AuthScope::ContextRead,
        AuthScope::ContextWrite,
        AuthScope::SharingWrite,
        AuthScope::VaultRead,
        AuthScope::VaultWrite,
        AuthScope::SourcesRead,
        AuthScope::SourcesWrite,
    ])?;
    assert!(all_ext.needs_vault_role());
    assert!(!all_ext.is_console_full());
    assert_eq!(all_ext.to_strings().len(), 7);
    Ok(())
}

#[test]
fn effective_scopes_tracks_validated_agent_id() -> Result<(), Box<dyn std::error::Error>> {
    let base = EffectiveScopes::from_external_scope_str("context:read")?;
    assert!(base.agent_id().is_none());

    let agent = AgentId::try_new("0123456789abcdef".repeat(4))?;
    let bound = base.with_agent(Some(agent.clone()));
    assert_eq!(bound.agent_id(), Some(&agent));
    assert!(bound.with_agent(None).agent_id().is_none());
    assert!(AgentId::try_new("not-hex").is_err());
    Ok(())
}

#[test]
fn only_an_explicit_label_marks_background_work() -> Result<(), InvalidScopeCombination> {
    let scopes = EffectiveScopes::from_external_scope_str("context:read")?;
    assert!(!scopes.is_background());
    assert!(!EffectiveScopes::console_full().is_background());
    assert!(scopes.for_background().is_background());
    Ok(())
}
