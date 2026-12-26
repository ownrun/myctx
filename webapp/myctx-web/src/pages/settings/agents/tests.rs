use myctx_types::{ApprovalUuid, ConnectionId, SecretFieldId, SpaceName, StoredOidcIssuer};
use myctx_wire::agents::AgentDocumentView;
use myctx_wire::circles::AclRole;
use uuid::Uuid;

use super::*;

fn sample_agent(selected: bool) -> anyhow::Result<AgentView> {
    Ok(AgentView {
        id: AgentId::try_new("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")?,
        name: "Assistant".to_string(),
        client: "dyn$123".to_string(),
        issuer: StoredOidcIssuer::try_new("https://idp.example.com")?,
        seen: "2026-12-20T00:00:00Z".parse()?,
        revision: 2,
        selected,
        files: true,
        documents: Vec::new(),
        circles: Vec::new(),
        tokens: Vec::new(),
    })
}

fn sample_doc(role: AclRole, has_secret: bool) -> anyhow::Result<AgentDocumentView> {
    Ok(AgentDocumentView {
        id: DocumentUuid::from_non_nil(Uuid::from_u128(1))?,
        title: "Taxes".to_string(),
        space: SpaceName::try_new("personal")?,
        role,
        archived: false,
        has_secret,
        files: vec!["form.pdf".to_string()],
        circles: Vec::new(),
    })
}

#[test]
fn validates_agent_names_and_toggles_selection_items() -> anyhow::Result<()> {
    assert_eq!(
        AgentName::try_new("  My Assistant  ")?.as_str(),
        "My Assistant"
    );
    assert!(AgentName::try_new("   ").is_err());
    assert!(AgentName::try_new("line1\nline2").is_err());
    assert!(AgentName::try_new("a".repeat(81)).is_err());

    let family = CircleName::try_new("family")?;
    let cabin = CircleName::try_new("cabin")?;
    let mut list = vec![family.clone()];
    toggle_item(&mut list, cabin.clone());
    assert_eq!(list, vec![family.clone(), cabin.clone()]);
    toggle_item(&mut list, family);
    assert_eq!(list, vec![cabin]);
    Ok(())
}

#[test]
fn computes_effective_document_access_summary() -> anyhow::Result<()> {
    let agent = sample_agent(false)?;
    let scopes: HashSet<AuthScope> = [
        AuthScope::ContextRead,
        AuthScope::ContextWrite,
        AuthScope::VaultRead,
        AuthScope::VaultWrite,
        AuthScope::SharingWrite,
    ]
    .into_iter()
    .collect();
    let doc = sample_doc(AclRole::Owner, true)?;

    assert_eq!(
        format_document_access(&agent, &scopes, &doc, true, false, true),
        "Edit / Upload / Share / Ask first"
    );
    assert_eq!(
        format_document_access(&agent, &scopes, &doc, true, true, true),
        "Edit / Upload / Share / Approved secrets"
    );
    assert_eq!(
        format_document_access(&agent, &scopes, &doc, true, true, false),
        "Disconnected"
    );
    let empty_selected = sample_agent(true)?;
    assert_eq!(
        format_document_access(&empty_selected, &scopes, &doc, true, true, true),
        "No access"
    );
    Ok(())
}

#[test]
fn validates_edit_snapshot_optimistic_lock_and_browse_page_consistency() -> anyhow::Result<()> {
    let agent = sample_agent(false)?;
    let snap = AgentEditSnapshot {
        agent_id: agent.id.clone(),
        revision: 2,
        initial_selected_only: false,
        initial_files: true,
        initial_documents: Vec::new(),
        initial_circles: Vec::new(),
    };
    assert!(!is_edit_draft_dirty(&snap, false, true, &[], &[]));
    assert!(is_edit_draft_dirty(&snap, true, true, &[], &[]));
    assert!(is_edit_draft_dirty(&snap, false, false, &[], &[]));
    assert!(is_edit_draft_dirty(
        &snap,
        false,
        true,
        &[DocumentUuid::from_non_nil(Uuid::from_u128(1))?],
        &[]
    ));
    assert!(is_edit_draft_dirty(
        &snap,
        false,
        true,
        &[],
        &[CircleName::try_new("family")?]
    ));
    let matching_page = AgentDocumentsPage {
        revision: 2,
        circles: vec![CircleName::try_new("family")?],
        documents: Vec::new(),
    };
    assert_eq!(
        validate_edit_save(Some(&snap), Some(&agent), Some(&matching_page), false),
        Ok((agent.id.clone(), 2))
    );

    // Newer agent revision rejects stale snapshot.
    let mut newer_agent = agent.clone();
    newer_agent.revision = 3;
    assert!(
        validate_edit_save(Some(&snap), Some(&newer_agent), Some(&matching_page), false).is_err()
    );

    // Missing page or browse error or mismatched page revision fails closed.
    assert!(validate_edit_save(Some(&snap), Some(&agent), None, false).is_err());
    assert!(validate_edit_save(Some(&snap), Some(&agent), Some(&matching_page), true).is_err());
    let stale_page = AgentDocumentsPage {
        revision: 1,
        circles: Vec::new(),
        documents: Vec::new(),
    };
    assert!(validate_edit_save(Some(&snap), Some(&agent), Some(&stale_page), false).is_err());
    Ok(())
}

#[test]
fn formats_independent_direct_and_circle_inclusion_and_merges_approval_only_agents()
-> anyhow::Result<()> {
    let doc_id = DocumentUuid::from_non_nil(Uuid::from_u128(7))?;
    let family = CircleName::try_new("family")?;
    let cabin = CircleName::try_new("cabin")?;
    let doc_circles = vec![family.clone(), cabin];
    assert_eq!(
        format_edit_inclusion(
            doc_id,
            &doc_circles,
            &[doc_id],
            std::slice::from_ref(&family)
        ),
        "family, Direct"
    );
    assert_eq!(
        format_edit_inclusion(doc_id, &doc_circles, &[], std::slice::from_ref(&family)),
        "family"
    );
    assert_eq!(
        format_edit_inclusion(doc_id, &doc_circles, &[doc_id], &[]),
        "Direct"
    );
    assert_eq!(
        format_edit_inclusion(doc_id, &doc_circles, &[], &[]),
        "Excluded"
    );

    let agent = sample_agent(false)?;
    let approval_only = SecretApprovalView {
        id: ApprovalUuid::from_non_nil(Uuid::from_u128(10))?,
        document_id: doc_id,
        title: Some("Doc".to_string()),
        space: Some(SpaceName::try_new("alice")?),
        key: "secret.pin".to_string(),
        file_id: None,
        issuer: StoredOidcIssuer::try_new("https://idp.example.com")?,
        client_id: "dyn$old".to_string(),
        connection_id: ConnectionId::try_new(
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        )?,
        agent_id: AgentId::try_new(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )?,
        access_agent_id: None,
        default_name: Some("Historical Bot".to_string()),
        custom_name: None,
        reported_name: None,
        field_id: SecretFieldId::try_new(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )?,
        can_remember: true,
        decision: myctx_wire::agents::ApprovalDecision::Always,
        requested_at: "2026-12-20T00:00:00Z".parse()?,
        granted_at: None,
        expires_at: None,
        available: true,
        nested: None,
        earlier_title: None,
    };
    let merged = merge_directory_entries(&[agent], &[approval_only]);
    assert_eq!(merged.len(), 2);
    assert!(merged[0].agent.is_some());
    assert!(merged[1].agent.is_none());
    assert_eq!(merged[1].name, "Historical Bot");
    Ok(())
}

#[test]
fn checks_agent_connection_and_active_scopes_from_expiry_timestamps() {
    let now = 1_700_000_000_000.0;
    assert!(!is_agent_connected_from_exp_ms([], now));
    assert!(!is_agent_connected_from_exp_ms([now - 1_000.0, now], now));
    assert!(!is_agent_connected_from_exp_ms(
        [f64::NAN, f64::INFINITY],
        now
    ));
    assert!(!is_agent_connected_from_exp_ms([now + 60_000.0], f64::NAN));
    assert!(is_agent_connected_from_exp_ms(
        [now - 1_000.0, now + 60_000.0],
        now
    ));

    let expired_scopes = vec!["sharing:write".to_string()];
    let active_a = vec!["context:read".to_string(), "vault:read".to_string()];
    let active_b = vec!["context:read".to_string(), "context:write".to_string()];
    let scopes = active_agent_scopes_from_exp_ms(
        [
            (now - 5_000.0, expired_scopes.as_slice()),
            (now, expired_scopes.as_slice()),
            (f64::NAN, expired_scopes.as_slice()),
            (now + 10_000.0, active_a.as_slice()),
            (now + 30_000.0, active_b.as_slice()),
        ],
        now,
    );
    let expected: HashSet<AuthScope> = [
        AuthScope::ContextRead,
        AuthScope::ContextWrite,
        AuthScope::VaultRead,
    ]
    .into_iter()
    .collect();
    assert_eq!(scopes, expected);
    assert!(
        active_agent_scopes_from_exp_ms([(now + 10_000.0, active_a.as_slice())], f64::NAN)
            .is_empty()
    );
}

#[test]
fn formats_cimd_url_agent_name_in_directory_entries() -> anyhow::Result<()> {
    let mut cimd_agent = sample_agent(false)?;
    cimd_agent.client = "https://www.client.example.com/oauth/client-metadata.json".to_string();
    cimd_agent.name = cimd_agent.client.clone();

    let mut custom_agent = sample_agent(false)?;
    custom_agent.id =
        AgentId::try_new("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd")?;
    custom_agent.client = "https://client.example.com/oauth/client-metadata.json".to_string();
    custom_agent.name = "My Named Agent".to_string();

    let merged = merge_directory_entries(&[cimd_agent, custom_agent], &[]);
    assert_eq!(merged.len(), 2);
    assert_eq!(merged[0].name, "client.example.com");
    assert_eq!(merged[1].name, "My Named Agent");
    Ok(())
}
