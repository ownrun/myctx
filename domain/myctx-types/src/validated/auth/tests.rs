use super::*;
use crate::validated::ValidationError;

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

    // StoredOidcIssuer preserves exact trimmed DB lookup keys (including __legacy__,
    // trailing slashes, and legacy non-loopback http:// issuers) for unlinking.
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
    let sub = OidcSubject::try_new("  sub-12345  ")?;
    assert_eq!(sub.as_str(), "sub-12345");
    assert_eq!(sub.to_string(), "sub-12345");

    assert_eq!(OidcSubject::try_new("  "), Err(OidcSubjectError::Empty));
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

    let json = serde_json::to_string(&sub)?;
    let back: OidcSubject = serde_json::from_str(&json)?;
    assert_eq!(back, sub);
    assert!(serde_json::from_str::<OidcSubject>("\"\"").is_err());
    Ok(())
}

#[test]
fn invite_and_bootstrap_ttls_cover_bounds_and_serde() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(InviteTtlHours::default().into_inner(), 24);
    let h1 = InviteTtlHours::try_new(1)?;
    assert_eq!(h1.as_secs_i32(), 3600);
    assert_eq!(InviteTtlSeconds::from_hours(h1)?.into_inner(), 3600);
    assert_eq!(h1.to_string(), "1");
    let hmax = InviteTtlHours::try_new(InviteTtlHours::MAX)?;
    assert_eq!(hmax.as_secs_i32(), InviteTtlSeconds::MAX);
    assert_eq!(
        InviteTtlSeconds::from_hours(hmax)?.into_inner(),
        InviteTtlSeconds::MAX
    );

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

    assert_eq!(InviteTtlSeconds::default().into_inner(), 86_400);
    assert_eq!(InviteTtlSeconds::from_u32(60)?.into_inner(), 60);
    assert_eq!(InviteTtlSeconds::from_u32(604_800)?.into_inner(), 604_800);
    assert_eq!(
        InviteTtlSeconds::from_u32(59),
        Err(InviteTtlSecondsError::OutOfRange {
            min: 60,
            max: 604_800,
            actual: 59
        })
    );
    assert_eq!(
        InviteTtlSeconds::from_u32(604_801),
        Err(InviteTtlSecondsError::OutOfRange {
            min: 60,
            max: 604_800,
            actual: 604_801
        })
    );
    assert_eq!(
        InviteTtlSeconds::from_u32(u32::MAX),
        Err(InviteTtlSecondsError::Overflow {
            max: 604_800,
            actual: u32::MAX
        })
    );

    assert_eq!(BootstrapTtlMinutes::default().into_inner(), 15);
    assert_eq!(BootstrapTtlMinutes::try_new(1)?.as_secs_i32(), 60);
    assert_eq!(BootstrapTtlMinutes::try_new(1440)?.as_secs_i32(), 86_400);
    assert_eq!(
        BootstrapTtlMinutes::try_new(0),
        Err(BootstrapTtlMinutesError::OutOfRange {
            min: 1,
            max: 1440,
            actual: 0
        })
    );
    assert_eq!(
        BootstrapTtlMinutes::try_new(1441),
        Err(BootstrapTtlMinutesError::OutOfRange {
            min: 1,
            max: 1440,
            actual: 1441
        })
    );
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
    // External parsing accepts canonical scopes and ignores OIDC protocol scopes.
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

    // Vault-only scope is independent from context:* and selects myctx_vault.
    let vault_ro = EffectiveScopes::from_external_scope_str("vault:read")?;
    assert!(vault_ro.has(AuthScope::VaultRead));
    assert!(!vault_ro.has(AuthScope::ContextRead));
    assert!(vault_ro.needs_vault_role());
    assert!(vault_ro.intersects_vault());
    assert_eq!(vault_ro.to_guc_value(), "vault:read");

    assert!(ctx_rw.can_request_secrets());
    assert!(vault_ro.can_request_secrets());
    assert!(!EffectiveScopes::from_external_scope_str("sources:read")?.can_request_secrets());

    // ConsoleFull grants all scopes and vault role, but can NEVER be parsed externally.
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

    // Bare write-only combinations MUST be rejected.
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

    // Valid write+read combinations succeed.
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
