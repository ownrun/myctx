use myctx_types::{ConnectionId, FileUuid};
use uuid::Uuid;

use super::*;

const AGENT_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ACCESS_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const CONN_A: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const FIELD_1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FIELD_2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn sample_approval(
    id: u128,
    decision: ApprovalDecision,
    field_id: &str,
) -> anyhow::Result<SecretApprovalView> {
    Ok(SecretApprovalView {
        id: ApprovalUuid::from_non_nil(Uuid::from_u128(id))?,
        document_id: DocumentUuid::from_non_nil(Uuid::from_u128(100))?,
        title: Some("Home Network".to_string()),
        space: Some(myctx_types::SpaceName::try_new("family")?),
        key: "secret.wifi_password".to_string(),
        file_id: None,
        issuer: myctx_types::StoredOidcIssuer::try_new("https://idp.example.com")?,
        client_id: "dyn$abc".to_string(),
        connection_id: ConnectionId::try_new(CONN_A)?,
        agent_id: AgentId::try_new(AGENT_A)?,
        access_agent_id: Some(AgentId::try_new(ACCESS_A)?),
        default_name: Some("Assistant".to_string()),
        custom_name: None,
        reported_name: Some("Claude Desktop".to_string()),
        field_id: SecretFieldId::try_new(field_id)?,
        can_remember: true,
        decision,
        requested_at: "2026-12-20T00:00:00Z".parse()?,
        granted_at: None,
        expires_at: None,
        available: true,
        nested: Some(false),
        earlier_title: None,
    })
}

#[test]
fn formats_agent_and_field_labels_and_groups_approvals() -> anyhow::Result<()> {
    let mut row = sample_approval(1, ApprovalDecision::Always, FIELD_1)?;
    assert_eq!(agent_label(&row), "Assistant");
    assert_eq!(secret_label(&row), "secret.wifi_password");
    assert_eq!(access_agent_id(&row).as_str(), ACCESS_A);

    row.custom_name = Some("Work Laptop".to_string());
    assert_eq!(agent_label(&row), "Work Laptop");

    let pending = sample_approval(2, ApprovalDecision::Pending, FIELD_2)?;
    let field_groups = group_approvals_by_field(&[row.clone(), pending.clone()]);
    assert_eq!(field_groups.len(), 1);
    assert_eq!(field_groups[0].id.as_str(), FIELD_1);
    assert_eq!(field_groups[0].granted, 1);

    let agent_groups = group_approvals_by_agent(&[row.clone(), pending]);
    assert_eq!(agent_groups.len(), 1);
    assert_eq!(agent_groups[0].granted, 1);
    assert_eq!(agent_groups[0].pending, 1);

    // When a pending row and a granted row share the same field_id, the shared-secrets
    // field directory must pick the granted row's key, never the pending row's key.
    let mut pending_same_field = sample_approval(3, ApprovalDecision::Pending, FIELD_1)?;
    pending_same_field.key = "policy_number".to_string();
    let mut granted_same_field = sample_approval(4, ApprovalDecision::Always, FIELD_1)?;
    granted_same_field.key = "agent_pin".to_string();
    let shared_groups = group_approvals_by_field(&[pending_same_field, granted_same_field]);
    assert_eq!(shared_groups.len(), 1);
    assert_eq!(shared_groups[0].label, "agent_pin");
    assert_eq!(shared_groups[0].first.key, "agent_pin");

    // File secrets get "File: " prefix and unusual keys with spaces/control chars are JSON-escaped.
    let mut file_row = row;
    file_row.file_id = Some(FileUuid::from_non_nil(Uuid::from_u128(99))?);
    file_row.key = "tax return\n2026.pdf".to_string();
    assert_eq!(secret_label(&file_row), "File: \"tax return\\n2026.pdf\"");

    // Reported names normalize known MCP clients; dyn$/external-as fall back cleanly.
    let mut norm = sample_approval(5, ApprovalDecision::Always, FIELD_1)?;
    norm.default_name = None;
    norm.reported_name = Some("codex-mcp-client".to_string());
    assert_eq!(agent_label(&norm), "Codex");
    norm.reported_name = Some("pi".to_string());
    assert_eq!(agent_label(&norm), "Pi");
    norm.reported_name = None;
    assert_eq!(agent_label(&norm), "Registered app");
    norm.client_id = "external-as".to_string();
    assert_eq!(agent_label(&norm), "Unknown app");
    Ok(())
}

#[test]
fn rounds_up_remaining_approval_time_and_schedules_nearest_deadline() {
    assert_eq!(format_time_left_ms(-1.0), None);
    assert_eq!(format_time_left_ms(0.0), None);
    assert_eq!(
        format_time_left_ms(30_000.0).as_deref(),
        Some("less than a minute")
    );
    assert_eq!(format_time_left_ms(90_000.0).as_deref(), Some("2 minutes"));
    assert_eq!(format_time_left_ms(3_600_000.0).as_deref(), Some("1 hour"));
    assert_eq!(
        format_time_left_ms(5_400_000.0).as_deref(),
        Some("1 hour 30 min")
    );
    assert_eq!(
        format_time_left_ms(90_000_000.0).as_deref(),
        Some("1 day 1 hr")
    );

    assert_eq!(
        next_deadline_delay([], 1_000.0, std::time::Duration::from_secs(10)),
        None
    );
    assert_eq!(
        next_deadline_delay(
            [500.0, 1_000.0],
            1_000.0,
            std::time::Duration::from_secs(10)
        ),
        None
    );
    assert_eq!(
        next_deadline_delay(
            [4_000.0, 50_000.0],
            1_000.0,
            std::time::Duration::from_secs(10)
        ),
        Some(std::time::Duration::from_millis(3_050))
    );
    assert_eq!(
        next_deadline_delay([50_000.0], 1_000.0, std::time::Duration::from_secs(10)),
        Some(std::time::Duration::from_secs(10))
    );
}

#[test]
fn builds_explicit_bulk_revoke_scope_and_actions() -> anyhow::Result<()> {
    let row = sample_approval(1, ApprovalDecision::Always, FIELD_1)?;
    let (action, spec) = build_revoke_all_spec(false, false, &row, 3, 2);
    assert_eq!(action, ApprovalAction::RevokeField);
    assert!(spec.body.contains("wifi_password"));
    assert!(spec.body.contains("Home Network"));
    assert!(spec.body.contains("1 hidden by search"));

    let (action, spec) = build_revoke_all_spec(true, true, &row, 2, 2);
    assert_eq!(action, ApprovalAction::RevokeConnection);
    assert!(spec.body.contains("requested with this token"));

    let (action, spec) = build_revoke_all_spec(true, false, &row, 2, 2);
    assert_eq!(action, ApprovalAction::RevokeAgent);
    assert!(spec.body.contains("on all devices using this account"));
    Ok(())
}

#[test]
fn matches_default_name_keeps_token_grants_distinct_and_scopes_reported_name() -> anyhow::Result<()>
{
    let mut renamed = sample_approval(1, ApprovalDecision::Always, FIELD_1)?;
    renamed.default_name = Some("Pi 2".to_string());
    renamed.custom_name = Some("Cloud".to_string());
    assert!(approval_matches_query(&renamed, "pi 2"));

    let mut a = sample_approval(1, ApprovalDecision::Always, FIELD_1)?;
    a.agent_id =
        AgentId::try_new("0000000000000000000000000000000000000000000000000000000000000001")?;
    a.access_agent_id = Some(AgentId::try_new(ACCESS_A)?);
    a.default_name = None;
    a.custom_name = None;
    a.reported_name = Some("Pi".to_string());
    a.client_id = "external-as".to_string();

    let mut b = a.clone();
    b.id = ApprovalUuid::from_non_nil(Uuid::from_u128(0x0195_0000_0000_7000_8000_0000_0000_0099))?;
    b.agent_id =
        AgentId::try_new("0000000000000000000000000000000000000000000000000000000000000002")?;
    b.reported_name = None;

    let by_field = group_approvals_by_field(&[a.clone(), b.clone()]);
    assert_eq!(by_field.len(), 1);
    assert_eq!(by_field[0].related.len(), 2);

    let by_agent = group_approvals_by_agent(&[a, b]);
    assert_eq!(by_agent.len(), 1);
    assert_eq!(by_agent[0].label, "Unknown app");
    Ok(())
}

#[test]
fn evaluates_expiry_time_left_and_deadline_formatting_from_ms() {
    let now = 1_700_000_000_000.0;

    assert!(!is_expired_from_ms(None, now));
    assert!(!is_expired_from_ms(Some(f64::NAN), now));
    assert!(!is_expired_from_ms(Some(f64::INFINITY), now));
    assert!(!is_expired_from_ms(Some(now - 1_000.0), f64::NAN));
    assert!(!is_expired_from_ms(Some(now + 1.0), now));
    assert!(is_expired_from_ms(Some(now), now));
    assert!(is_expired_from_ms(Some(now - 1_000.0), now));

    assert_eq!(time_left_from_ms(f64::NAN, now), None);
    assert_eq!(time_left_from_ms(now + 60_000.0, f64::NAN), None);
    assert_eq!(time_left_from_ms(now, now), None);
    assert_eq!(
        time_left_from_ms(now + 120_000.0, now).as_deref(),
        Some("2 minutes")
    );

    assert_eq!(
        format_deadline_from_ms("not-a-date", f64::NAN, |_| Some(
            "should not run".to_string()
        )),
        "not-a-date"
    );
    assert_eq!(
        format_deadline_from_ms("2026-12-20T00:00:00Z", now, |_| Some(
            "Dec 20, 2026, 12:00:00 AM".to_string()
        )),
        "Dec 20, 2026, 12:00:00 AM"
    );
    assert_eq!(
        format_deadline_from_ms("2026-12-20T00:00:00Z", now, |_| None),
        "2026-12-20T00:00:00Z"
    );
}

#[test]
fn formats_cimd_urls_as_clean_hosts_and_preserves_precedence() -> anyhow::Result<()> {
    assert_eq!(
        format_client_id_display("https://client.example.com/oauth/client-metadata.json"),
        "client.example.com"
    );
    assert_eq!(
        format_client_id_display("HTTPS://WWW.Client.Example.com/meta.json"),
        "client.example.com"
    );
    assert_eq!(
        format_client_id_display("  http://www.example.com:8080/oauth  "),
        "example.com"
    );
    assert_eq!(format_client_id_display("https://www."), "www.");
    assert_eq!(format_client_id_display("dyn$abc"), "dyn$abc");
    assert_eq!(format_client_id_display("external-as"), "external-as");
    assert_eq!(
        format_client_id_display("ftp://client.example.com/meta.json"),
        "ftp://client.example.com/meta.json"
    );
    assert_eq!(
        format_client_id_display("https://not a valid url"),
        "https://not a valid url"
    );

    // Raw CIMD URL default_name == client_id falls back to cleaned host when no reported name.
    let mut cimd = sample_approval(20, ApprovalDecision::Pending, FIELD_1)?;
    cimd.client_id = "https://www.client.example.com/oauth/client-metadata.json".to_string();
    cimd.default_name = Some(cimd.client_id.clone());
    cimd.custom_name = None;
    cimd.reported_name = None;
    assert_eq!(agent_label(&cimd), "client.example.com");

    // Reported name takes precedence over raw CIMD URL default_name fallback.
    cimd.reported_name = Some("Desktop Assistant".to_string());
    assert_eq!(agent_label(&cimd), "Desktop Assistant");
    assert_eq!(
        agent_label_with_reported(&cimd, Some("  Reported App  ")),
        "Reported App"
    );

    // Custom name is always preserved as-is even when default_name == client_id is a raw URL.
    cimd.custom_name = Some("  Home Mac  ".to_string());
    assert_eq!(agent_label(&cimd), "Home Mac");

    // When default_name is absent and reported is absent, client_id URL still formats to host.
    cimd.custom_name = None;
    cimd.default_name = None;
    cimd.reported_name = None;
    assert_eq!(agent_label(&cimd), "client.example.com");

    // Non-URL client_id fallback returns the raw client_id string.
    cimd.client_id = "oauth-client-42".to_string();
    assert_eq!(agent_label(&cimd), "oauth-client-42");

    // Friendly default_name not matching client_id is preserved directly.
    cimd.client_id = "https://client.example.com/oauth/client-metadata.json".to_string();
    cimd.default_name = Some("Research Assistant".to_string());
    cimd.reported_name = Some("Desktop Assistant".to_string());
    assert_eq!(agent_label(&cimd), "Research Assistant");
    Ok(())
}
