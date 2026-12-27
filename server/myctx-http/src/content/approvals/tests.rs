use axum::http::StatusCode;

use super::*;

#[tokio::test]
async fn raw_approval_decision_rejects_enum_object_and_preserves_unknown_action_error()
-> anyhow::Result<()> {
    // Reject Serde's externally tagged enum object form at JSON extraction.
    assert!(
        serde_json::from_str::<RawApprovalDecisionInput>(r#"{"action":{"always":null}}"#).is_err()
    );
    assert!(
        serde_json::from_str::<RawApprovalDecisionInput>(r#"{"action":"once","extra":1}"#).is_err()
    );

    [
        ("once", ApprovalAction::Once),
        ("always", ApprovalAction::Always),
        ("deny", ApprovalAction::Deny),
        ("revoke", ApprovalAction::Revoke),
        ("revoke_agent", ApprovalAction::RevokeAgent),
        ("revoke_connection", ApprovalAction::RevokeConnection),
        ("revoke_field", ApprovalAction::RevokeField),
    ]
    .into_iter()
    .try_for_each(|(raw_str, expected)| {
        let raw: RawApprovalDecisionInput =
            serde_json::from_str(&format!(r#"{{"action":"{raw_str}"}}"#))?;
        let parsed = parse_approval_decision(raw)
            .map_err(|_invalid| anyhow::anyhow!("expected `{raw_str}` to parse"))?;
        assert_eq!(parsed.action, expected);
        anyhow::Ok(())
    })?;

    let raw: RawApprovalDecisionInput = serde_json::from_str(r#"{"action":"allow"}"#)?;
    let Err(err) = parse_approval_decision(raw) else {
        anyhow::bail!("unknown action must be rejected");
    };
    let resp = axum::response::IntoResponse::into_response(err);
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(resp.into_body(), 4096).await?;
    let json: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(
        json["error"]["message"],
        "This request is unavailable or the decision is not allowed."
    );
    Ok(())
}
