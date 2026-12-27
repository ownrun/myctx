use std::sync::Arc;

use axum::http::StatusCode;
use axum::http::header;
use jiff::Timestamp;
use myctx_config::DbRole;
use myctx_oauth::WebSessionUser;
use myctx_oauth::audit::AuthAuditRow;
use myctx_types::{AuditAction, UserId};
use serde_json::json;
use uuid::Uuid;

use super::*;
use crate::http::*;
use crate::router;
use crate::test_support::*;

#[test]
fn activity_uses_record_keys_for_old_and_current_events() -> anyhow::Result<()> {
    let details = |action: &str, details| {
        anyhow::Ok(
            auth_audit_entry_view(AuthAuditRow {
                id: 1,
                occurred_at: Timestamp::now(),
                user_id: None,
                action: AuditAction::try_new(action)?,
                actor: "console".into(),
                provider_id: None,
                session_id: None,
                details,
            })
            .details,
        )
    };
    let id = Uuid::now_v7();
    let old = json!({"item_id": id, "key": "item_id"});
    let documents = json!({"document_id": id, "key": "item_id"});
    let current = json!({"record_id": id, "key": "item_id"});
    assert_eq!(details("secret.request", old.clone())?, current);
    assert_eq!(details("secret.read", documents)?, current);
    assert_eq!(details("approval.ask", current.clone())?, current);
    ["items", "documents", "records"]
        .into_iter()
        .try_for_each(|key| {
            assert_eq!(
                details("agent.access", json!({key: [id], "circles": []}))?,
                json!({"records": [id], "circles": []})
            );
            anyhow::Ok(())
        })?;
    assert_eq!(
        details("secret.deny", json!({"item_id": "old", "document_id": id}))?,
        json!({"record_id": id})
    );
    assert_eq!(details("session.login", old.clone())?, old);
    Ok(())
}

#[rstest::rstest]
#[case::exact_match("token-abc-123", true)]
#[case::rejects_empty("", false)]
#[case::rejects_last_char_diff("token-abc-124", false)]
#[case::rejects_short("short", false)]
fn verify_csrf_cases(#[case] candidate: &str, #[case] expected: bool) -> anyhow::Result<()> {
    let now = Timestamp::now();
    let session = WebSessionUser {
        session_id: myctx_types::SessionUuid::now_v7(),
        user_id: UserId::from_non_nil(Uuid::now_v7())?,
        db_role: DbRole::parse("alice")?,
        display_name: myctx_types::DisplayName::try_new("Alice")?,
        provider_id: Some(myctx_types::OidcProviderId::try_new("rauthy")?),
        oidc_issuer: myctx_types::StoredOidcIssuer::try_new("https://id.ts.example.com/auth/v1")?,
        subject: myctx_types::OidcSubject::try_new("sub-alice")?,
        csrf_token: "token-abc-123".to_string(),
        authenticated_at: now,
        eligibility_checked_at: now,
        last_seen_at: now,
        idle_expires_at: now + jiff::SignedDuration::from_hours(7 * 24),
        absolute_expires_at: now + jiff::SignedDuration::from_hours(30 * 24),
    };
    assert_eq!(verify_csrf(&session, candidate), expected);
    Ok(())
}

#[tokio::test]
async fn require_fresh_auth_returns_403_reauth_json_when_stale() -> anyhow::Result<()> {
    use axum::body::to_bytes;

    let state = test_state(test_config()?)?;
    let now = Timestamp::now();
    let fresh_session = WebSessionUser {
        session_id: myctx_types::SessionUuid::now_v7(),
        user_id: UserId::from_non_nil(Uuid::now_v7())?,
        db_role: DbRole::parse("alice")?,
        display_name: myctx_types::DisplayName::try_new("Alice")?,
        provider_id: Some(myctx_types::OidcProviderId::try_new("rauthy")?),
        oidc_issuer: myctx_types::StoredOidcIssuer::try_new("https://id.ts.example.com/auth/v1")?,
        subject: myctx_types::OidcSubject::try_new("sub-alice")?,
        csrf_token: "tok".to_string(),
        authenticated_at: now,
        eligibility_checked_at: now,
        last_seen_at: now,
        idle_expires_at: now + jiff::SignedDuration::from_hours(7 * 24),
        absolute_expires_at: now + jiff::SignedDuration::from_hours(30 * 24),
    };
    assert!(require_fresh_auth(&state, &fresh_session).is_ok());

    let mut stale_session = fresh_session;
    stale_session.authenticated_at = now - jiff::SignedDuration::from_hours(2);
    let Err(resp) = require_fresh_auth(&state, &stale_session) else {
        anyhow::bail!("expected 403 fresh_auth_required");
    };
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = to_bytes(resp.into_body(), 4096).await?;
    let json: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(json["error"]["code"], "fresh_auth_required");
    assert_eq!(
        json["error"]["reauth_url"],
        "/login?provider=rauthy&fresh=1"
    );
    assert!(parse_fresh_flag(Some("1")));
    assert!(parse_fresh_flag(Some("true")));
    assert!(!parse_fresh_flag(Some("0")));
    assert!(!parse_fresh_flag(None));
    Ok(())
}

#[tokio::test]
async fn single_shot_upload_route_auth_and_capabilities() -> anyhow::Result<()> {
    use axum::body::{Body, to_bytes};
    use myctx_config::{
        EncryptionMode, LocalEncryptedConfig, RecipientPolicy, StoreConfig, StoreEncryptionConfig,
    };
    use myctx_types::{StoreId, StoreName};
    use tower::ServiceExt as _;

    let state = Arc::new(test_state(test_config()?)?);
    let cfg = state.config.clone();
    // 1. UploadCapabilitiesView reports single_shot_enabled = true on writable local store.
    let caps = build_upload_capabilities(&state);
    assert!(!caps.multipart_enabled);
    assert!(caps.single_shot_enabled);
    let caps_json = serde_json::to_value(&caps)?;
    assert_eq!(caps_json["multipart_enabled"], false);
    assert_eq!(caps_json["single_shot_enabled"], true);
    assert_eq!(caps_json["max_blob_bytes"], cfg.files.max_blob_bytes);

    // Read-only default store disables single_shot_enabled.
    let mut ro_cfg = (*cfg).clone();
    let ro_name = StoreName::try_new("local_ro")?;
    ro_cfg.files.default_store = ro_name.clone();
    ro_cfg.files.stores.insert(
        ro_name,
        StoreConfig::LocalEncrypted(Box::new(LocalEncryptedConfig {
            blob_dir: std::path::PathBuf::from("/tmp/lc-ro-store"),
            encryption: StoreEncryptionConfig {
                mode: EncryptionMode::Encrypted,
                recipient_policy: RecipientPolicy::LegacyReadOnly,
                recipients: vec![],
                store_id: Some(StoreId::now_v7()),
                active_gen: Some(1),
                min_next_gen: Some(2),
                generations: vec![],
            },
        })),
    );
    let ro_state = test_state(ro_cfg)?;
    let ro_caps = build_upload_capabilities(&ro_state);
    assert!(!ro_caps.multipart_enabled);
    assert!(!ro_caps.single_shot_enabled);

    // 2. Unauthenticated POST /api/content/files (with and without ?replace_file_id)
    //    fails fast with 401 + security headers + JSON error envelope.
    let app = router(state.clone());
    let replace_id = Uuid::now_v7();
    for uri in [
        "/api/content/files".to_string(),
        format!("/api/content/files?replace_file_id={replace_id}"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::POST)
                    .uri(&uri)
                    .header(
                        header::CONTENT_TYPE,
                        "multipart/form-data; boundary=----unauth",
                    )
                    .body(Body::from("------unauth--\r\n"))?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_no_store_headers(resp.headers());
        let json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await?)?;
        assert!(json["error"]["message"].as_str().is_some());
    }

    Ok(())
}
