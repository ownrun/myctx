use myctx_console_api::auth::{ProviderRegistrationMode, UserIdentityView};
use uuid::Uuid;

use super::*;

#[test]
fn formats_identity_labels() {
    assert_eq!(
        identity_display_label(Some("dex"), "alice@example.com", "sub-1"),
        "dex (alice@example.com)"
    );
    assert_eq!(identity_display_label(None, "   ", "sub-1"), "oidc (sub-1)");
}

#[test]
fn resolves_provider_display_names_user_agents_and_short_subjects() -> anyhow::Result<()> {
    let providers = vec![
        AuthProviderView {
            id: OidcProviderId::try_new("dex")?,
            display_name: "  Demo IDP  ".to_string(),
            registration: ProviderRegistrationMode::Anyone,
        },
        AuthProviderView {
            id: OidcProviderId::try_new("blank")?,
            display_name: "   ".to_string(),
            registration: ProviderRegistrationMode::Anyone,
        },
    ];

    assert_eq!(
        provider_display_name(Some("dex"), "https://idp.example.com/dex", &providers),
        "Demo IDP"
    );
    assert_eq!(
        provider_display_name(Some("blank"), "https://idp.example.com/blank", &providers),
        "blank"
    );
    assert_eq!(
        provider_display_name(Some("github"), "https://github.com", &providers),
        "github"
    );
    assert_eq!(
        provider_display_name(None, "https://idp.example.com/dex", &providers),
        "idp.example.com"
    );
    assert_eq!(
        provider_display_name(None, "http://auth.example.com:8080/oauth", &providers),
        "auth.example.com:8080"
    );
    assert_eq!(
        provider_display_name(None, "https://", &providers),
        "https://"
    );
    assert_eq!(
        provider_display_name(None, "local-idp", &providers),
        "local-idp"
    );

    assert_eq!(format_user_agent_label(""), "Browser session");
    assert_eq!(format_user_agent_label("   "), "Browser session");
    assert_eq!(format_user_agent_label("Custom Client"), "Custom Client");
    assert_eq!(
        format_user_agent_label(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
        ),
        "Chrome on macOS"
    );
    assert_eq!(
        format_user_agent_label(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0"
        ),
        "Edge on Windows"
    );
    assert_eq!(
        format_user_agent_label("Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Firefox/121.0"),
        "Firefox on Linux"
    );
    assert_eq!(
        format_user_agent_label(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1"
        ),
        "Safari on iOS"
    );
    assert_eq!(
        format_user_agent_label("Mozilla/5.0 (Linux; Android 14) Chrome/120.0"),
        "Chrome on Android"
    );
    assert_eq!(format_user_agent_label("CustomAgent/1.0"), "Browser");

    assert_eq!(short_subject("short-sub"), "short-sub");
    let exact_24 = "a".repeat(24);
    assert_eq!(short_subject(&exact_24), exact_24);
    let long_ascii = "a".repeat(30);
    assert_eq!(short_subject(&long_ascii), format!("{}...", "a".repeat(24)));
    let long_unicode = "\u{00E9}".repeat(28);
    assert_eq!(
        short_subject(&long_unicode),
        format!("{}...", "\u{00E9}".repeat(24))
    );
    Ok(())
}

#[test]
fn filters_linkable_providers_and_audit_entries() -> anyhow::Result<()> {
    let providers = vec![
        AuthProviderView {
            id: OidcProviderId::try_new("dex")?,
            display_name: "Demo".to_string(),
            registration: ProviderRegistrationMode::Anyone,
        },
        AuthProviderView {
            id: OidcProviderId::try_new("github")?,
            display_name: "GitHub".to_string(),
            registration: ProviderRegistrationMode::Anyone,
        },
    ];
    let identities = vec![UserIdentityView {
        id: "id-1".to_string(),
        provider_id: Some(OidcProviderId::try_new("dex")?),
        issuer: myctx_types::StoredOidcIssuer::try_new("https://idp.example.com")?,
        subject: myctx_types::OidcSubject::try_new("sub-1")?,
        email: "alice@example.com".to_string(),
        email_verified: true,
        created_at: "2026-12-20T00:00:00Z".parse()?,
        last_login_at: None,
    }];
    let linkable = linkable_providers(&providers, &identities);
    assert_eq!(linkable.len(), 1);
    assert_eq!(linkable[0].id.as_str(), "github");

    let login_entry = AuthAuditEntryView {
        id: 1,
        occurred_at: "2026-12-20T00:00:00Z".parse()?,
        action: "session_revoked".to_string(),
        actor: "alice".to_string(),
        provider_id: Some("dex".to_string()),
        session_id: Some(SessionUuid::from_non_nil(Uuid::from_u128(1))?),
        details: serde_json::json!({}),
    };
    let link_entry = AuthAuditEntryView {
        id: 2,
        occurred_at: "2026-12-20T00:00:00Z".parse()?,
        action: "identity_linked".to_string(),
        actor: "alice".to_string(),
        provider_id: Some("github".to_string()),
        session_id: None,
        details: serde_json::json!({}),
    };
    assert!(audit_entry_matches_filter(&login_entry, AuditFilter::All));
    assert!(audit_entry_matches_filter(
        &login_entry,
        AuditFilter::Sessions
    ));
    assert!(!audit_entry_matches_filter(
        &login_entry,
        AuditFilter::Identities
    ));
    assert!(audit_entry_matches_filter(
        &link_entry,
        AuditFilter::Identities
    ));
    assert!(!audit_entry_matches_filter(
        &link_entry,
        AuditFilter::Sessions
    ));

    let invite_entry = AuthAuditEntryView {
        id: 3,
        occurred_at: "2026-12-20T00:00:00Z".parse()?,
        action: "invite.redeemed".to_string(),
        actor: "alice".to_string(),
        provider_id: None,
        session_id: None,
        details: serde_json::json!({}),
    };
    let provisioned_entry = AuthAuditEntryView {
        id: 4,
        occurred_at: "2026-12-20T00:00:00Z".parse()?,
        action: "user.provisioned".to_string(),
        actor: "alice".to_string(),
        provider_id: Some("dex".to_string()),
        session_id: None,
        details: serde_json::json!({"ok": false}),
    };
    assert!(audit_entry_matches_filter(
        &invite_entry,
        AuditFilter::Identities
    ));
    assert!(audit_entry_matches_filter(
        &provisioned_entry,
        AuditFilter::Identities
    ));
    assert_eq!(
        format_activity_sentence(&invite_entry),
        "Redeemed account invite"
    );
    assert_eq!(
        format_activity_sentence(&provisioned_entry),
        "Provisioned account via dex"
    );
    assert!(!is_audit_error(&invite_entry));
    assert!(is_audit_error(&provisioned_entry));
    Ok(())
}

#[test]
fn activity_says_what_happened_to_a_record_and_hides_what_is_gone() -> anyhow::Result<()> {
    let sentence = |action: &str, details: serde_json::Value| {
        anyhow::Ok(format_activity_sentence(&AuthAuditEntryView {
            id: 1,
            occurred_at: "2026-12-20T00:00:00Z".parse()?,
            action: action.to_string(),
            actor: "console".to_string(),
            provider_id: None,
            session_id: None,
            details,
        }))
    };
    let named = serde_json::json!({
        "agent_name": "Research Bot", "title": "Alarm code", "level": "edit", "record_id": "1",
    });
    let unnamed = serde_json::json!({"agent_id": "abc", "record_id": "1", "level": "read"});
    [
        ("approval.ask", "Research Bot asked to edit \"Alarm code\""),
        (
            "approval.allow",
            "Allowed Research Bot to edit \"Alarm code\"",
        ),
        (
            "approval.deny",
            "Did not allow Research Bot to edit \"Alarm code\"",
        ),
        (
            "approval.end",
            "Access of Research Bot to \"Alarm code\" ended",
        ),
        (
            "approval.ask_again",
            "Let Research Bot ask again for \"Alarm code\"",
        ),
        ("agent.access", "Changed the access of Research Bot"),
        (
            "request.ask",
            "Research Bot asked to change who can use \"Alarm code\"",
        ),
    ]
    .into_iter()
    .try_for_each(|(action, expected)| {
        assert_eq!(sentence(action, named.clone())?, expected);
        anyhow::Ok(())
    })?;
    [
        (
            "request.ask",
            "remove_circle_member",
            "Research Bot asked to remove someone from the circle family",
        ),
        (
            "request.allow",
            "leave_circle",
            "Allowed Research Bot to leave the circle family",
        ),
        (
            "request.ask_again",
            "restore_circle",
            "Let Research Bot ask again to restore the circle family",
        ),
        (
            "request.allow",
            "join_ownership",
            "Allowed Research Bot to turn on joint ownership of the circle family",
        ),
        (
            "request.ask",
            "set_circle_member_role",
            "Research Bot asked to change a role in the circle family",
        ),
    ]
    .into_iter()
    .try_for_each(|(action, what, expected)| {
        let details =
            serde_json::json!({"agent_name": "Research Bot", "do": what, "circle": "family"});
        assert_eq!(sentence(action, details)?, expected);
        anyhow::Ok(())
    })?;
    let secret =
        serde_json::json!({"agent_name": "Research Bot", "do": "show_password", "key": "totp"});
    assert_eq!(
        sentence("request.ask", secret.clone())?,
        "Research Bot asked to see the one-time code of an item in your password manager"
    );
    assert_eq!(
        sentence("request.use", secret)?,
        "Research Bot was allowed to read the one-time code of an item in your password manager"
    );
    [
        (
            "request.ask",
            serde_json::json!({"do": "delete_connected_file", "account_name": "Receipts"}),
            "An assistant asked to move files in \"Receipts\" to the trash",
        ),
        (
            "request.ask",
            serde_json::json!({"do": "delete_mail", "account_name": "Family mail"}),
            "An assistant asked to move mails in \"Family mail\" to the trash",
        ),
        (
            "request.ask",
            serde_json::json!({"do": "use_account"}),
            "An assistant asked to use a connected account",
        ),
        (
            "account.access",
            serde_json::json!({"access": "deny", "account_name": "Family mail"}),
            "Set \"Family mail\" to Deny for assistants",
        ),
        (
            "agent.account",
            serde_json::json!({"access": "ask", "agent_name": "Research Bot"}),
            "Set a connected account to Ask for Research Bot",
        ),
        (
            "agent.account",
            serde_json::json!({"access": null, "agent_name": "Research Bot"}),
            "Let the setting of a connected account count for Research Bot",
        ),
    ]
    .into_iter()
    .try_for_each(|(action, details, expected)| {
        assert_eq!(sentence(action, details)?, expected);
        anyhow::Ok(())
    })?;
    let deleted = |version: Option<u32>| serde_json::json!({"agent_name": "Research Bot", "do": "delete", "title": "Boiler", "records": 1, "version": version});
    assert_eq!(
        sentence("request.allow", deleted(None))?,
        "Allowed Research Bot to delete \"Boiler\""
    );
    assert_eq!(
        sentence("request.allow", deleted(Some(1)))?,
        "Allowed Research Bot to delete version 1 of \"Boiler\""
    );
    assert_eq!(
        sentence("approval.ask", unnamed.clone())?,
        "An assistant asked to read a record"
    );
    assert_eq!(
        sentence("secret.always", unnamed)?,
        "Allowed an assistant to read a record"
    );
    assert_eq!(
        sentence("agent.default", serde_json::json!({"selected_only": true}))?,
        "New assistants now start without access"
    );
    Ok(())
}
