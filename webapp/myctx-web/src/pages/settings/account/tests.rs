use myctx_wire::auth::UserIdentityView;

use super::*;

#[test]
fn formats_audit_details_and_identity_labels() {
    let details = serde_json::json!({
        "documents": 3,
        "provider": "dex",
        "empty": "   ",
        "ignored": null,
        "ok": true
    });
    assert_eq!(
        format_audit_details(&details),
        "documents=3, ok=true, provider=dex"
    );
    assert_eq!(format_audit_details(&serde_json::json!({})), "");

    assert_eq!(
        identity_display_label(Some("dex"), "alice@example.com", "sub-1"),
        "dex (alice@example.com)"
    );
    assert_eq!(identity_display_label(None, "   ", "sub-1"), "oidc (sub-1)");
}

#[test]
fn filters_linkable_providers_and_audit_entries() -> Result<(), Box<dyn std::error::Error>> {
    let providers = vec![
        AuthProviderView {
            id: OidcProviderId::try_new("dex")?,
            display_name: "Demo".to_string(),
            registration: "open".to_string(),
        },
        AuthProviderView {
            id: OidcProviderId::try_new("github")?,
            display_name: "GitHub".to_string(),
            registration: "open".to_string(),
        },
    ];
    let identities = vec![UserIdentityView {
        id: "id-1".to_string(),
        provider_id: Some("dex".to_string()),
        issuer: "https://idp.example.com".to_string(),
        subject: "sub-1".to_string(),
        email: "alice@example.com".to_string(),
        email_verified: true,
        created_at: "2026-12-20T00:00:00Z".to_string(),
        last_login_at: None,
    }];
    let linkable = linkable_providers(&providers, &identities);
    assert_eq!(linkable.len(), 1);
    assert_eq!(linkable[0].id.as_str(), "github");

    let login_entry = AuthAuditEntryView {
        id: 1,
        occurred_at: "2026-12-20T00:00:00Z".to_string(),
        action: "session_revoked".to_string(),
        actor: "alice".to_string(),
        provider_id: Some("dex".to_string()),
        session_id: Some(Uuid::from_u128(1)),
        details: serde_json::json!({}),
    };
    let link_entry = AuthAuditEntryView {
        id: 2,
        occurred_at: "2026-12-20T00:00:00Z".to_string(),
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
        occurred_at: "2026-12-20T00:00:00Z".to_string(),
        action: "invite.redeemed".to_string(),
        actor: "alice".to_string(),
        provider_id: None,
        session_id: None,
        details: serde_json::json!({}),
    };
    let provisioned_entry = AuthAuditEntryView {
        id: 4,
        occurred_at: "2026-12-20T00:00:00Z".to_string(),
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
