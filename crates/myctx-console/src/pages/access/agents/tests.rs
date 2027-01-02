use std::collections::HashSet;
use std::time::Duration;

use myctx_console_api::access::{
    AclRole, AgentRecordView, AgentRecordsView, AgentView, RecordKind, RecordLevel,
};
use myctx_types::{
    AgentId, AgentName, AuthScope, CircleName, RecordPrefix, RecordUuid, SpaceName,
    StoredOidcIssuer,
};
use uuid::Uuid;

use crate::pages::access::agents::model::*;

fn sample_agent(selected: bool) -> anyhow::Result<AgentView> {
    Ok(AgentView {
        id: AgentId::try_new("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")?,
        name: "Assistant".to_string(),
        client: "dyn$123".to_string(),
        issuer: StoredOidcIssuer::try_new("https://idp.example.com")?,
        seen: "2026-12-20T00:00:00Z".parse()?,
        revision: 2,
        selected,
        level: RecordLevel::Edit,
        records: Vec::new(),
        circles: Vec::new(),
        tokens: Vec::new(),
    })
}

fn sample_record(
    kind: RecordKind,
    role: AclRole,
    sensitive: bool,
) -> anyhow::Result<AgentRecordView> {
    Ok(AgentRecordView {
        id: RecordUuid::from_non_nil(Uuid::from_u128(1))?,
        kind,
        title: "Taxes".to_string(),
        prefix: RecordPrefix::default(),
        space: SpaceName::try_new("personal")?,
        role,
        archived: false,
        sensitive,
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
fn access_to_a_record_is_the_least_of_level_role_and_scopes() -> anyhow::Result<()> {
    let agent = sample_agent(false)?;
    let mut reader = agent.clone();
    reader.level = RecordLevel::Read;
    let all: HashSet<AuthScope> = [
        AuthScope::ContextRead,
        AuthScope::ContextWrite,
        AuthScope::VaultRead,
        AuthScope::VaultWrite,
    ]
    .into_iter()
    .collect();
    let documents_only: HashSet<AuthScope> = [AuthScope::ContextRead].into_iter().collect();
    let owned = sample_record(RecordKind::Document, AclRole::Owner, false)?;
    let read = sample_record(RecordKind::Document, AclRole::Read, false)?;
    let sensitive = sample_record(RecordKind::Document, AclRole::Owner, true)?;
    let file = sample_record(RecordKind::File, AclRole::Owner, false)?;

    assert_eq!(format_record_access(&agent, &all, &owned, true), "Edit");
    assert_eq!(format_record_access(&agent, &all, &read, true), "Read");
    assert_eq!(format_record_access(&agent, &all, &sensitive, true), "Find");
    assert_eq!(format_record_access(&agent, &all, &file, true), "Edit");
    assert_eq!(format_record_access(&reader, &all, &owned, true), "Read");
    assert_eq!(format_record_access(&reader, &all, &file, true), "Read");
    assert_eq!(
        format_record_access(&agent, &documents_only, &owned, true),
        "Read"
    );
    assert_eq!(
        format_record_access(&agent, &documents_only, &file, true),
        "Find"
    );
    assert_eq!(
        format_record_access(&agent, &HashSet::new(), &owned, true),
        "No access"
    );
    assert_eq!(
        format_record_access(&agent, &all, &owned, false),
        "Disconnected"
    );
    assert_eq!(
        format_record_access(&sample_agent(true)?, &all, &owned, true),
        "No access"
    );
    Ok(())
}

#[test]
fn a_draft_of_the_selection_is_saved_only_over_what_the_person_saw() -> anyhow::Result<()> {
    let agent = sample_agent(false)?;
    let initial = AgentSelection::of(&agent);
    let changed = |change: fn(&mut AgentSelection)| {
        let mut draft = initial.clone();
        change(&mut draft);
        draft.differs(&initial)
    };
    assert!(!changed(|_| {}));
    assert!(changed(|d| d.selected = true));
    assert!(changed(|d| d.records = vec![RecordUuid::now_v7()]));
    let family = CircleName::try_new("family")?;
    let cabin = CircleName::try_new("cabin")?;
    let with_circles = |circles: Vec<CircleName>| AgentSelection {
        circles,
        ..initial.clone()
    };
    let both = with_circles(vec![family.clone(), cabin.clone()]);
    assert!(both.differs(&initial));
    assert!(!both.differs(&with_circles(vec![cabin, family.clone()])));

    let snap = AgentEditSnapshot {
        agent_id: agent.id.clone(),
        revision: 2,
        initial,
    };
    let matching_page = AgentRecordsView {
        revision: 2,
        circles: vec![family],
        records: Vec::new(),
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
    let stale_page = AgentRecordsView {
        revision: 1,
        circles: Vec::new(),
        records: Vec::new(),
    };
    assert!(validate_edit_save(Some(&snap), Some(&agent), Some(&stale_page), false).is_err());
    Ok(())
}

#[test]
fn formats_independent_direct_and_circle_inclusion() -> anyhow::Result<()> {
    let doc_id = RecordUuid::from_non_nil(Uuid::from_u128(7))?;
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

    let expired_scopes = vec![AuthScope::SharingWrite];
    let active_a = vec![AuthScope::ContextRead, AuthScope::VaultRead];
    let active_b = vec![AuthScope::ContextRead, AuthScope::ContextWrite];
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
fn an_agent_without_a_name_of_its_own_is_called_by_its_host() -> anyhow::Result<()> {
    let mut agent = sample_agent(false)?;
    agent.client = "https://www.client.example.com/oauth/client-metadata.json".to_string();
    agent.name = agent.client.clone();
    assert_eq!(display_agent_name(&agent), "client.example.com");
    agent.name = "My Named Agent".to_string();
    assert_eq!(display_agent_name(&agent), "My Named Agent");

    let shown = [
        (
            "HTTPS://WWW.Client.Example.com/meta.json",
            "client.example.com",
        ),
        ("  http://www.example.com:8080/oauth  ", "example.com"),
        ("https://www.", "www."),
        ("dyn$abc", "dyn$abc"),
        (
            "ftp://client.example.com/meta.json",
            "ftp://client.example.com/meta.json",
        ),
        ("https://not a valid url", "https://not a valid url"),
    ];
    shown.into_iter().for_each(|(raw, expected)| {
        assert_eq!(format_client_id_display(raw), expected);
    });
    Ok(())
}

#[test]
fn waits_until_just_after_the_next_deadline() {
    let most = Duration::from_secs(10);
    assert_eq!(next_deadline_delay([], 1_000.0, most), None);
    assert_eq!(next_deadline_delay([500.0, 1_000.0], 1_000.0, most), None);
    assert_eq!(
        next_deadline_delay([4_000.0, 50_000.0], 1_000.0, most),
        Some(Duration::from_millis(3_050))
    );
    assert_eq!(next_deadline_delay([50_000.0], 1_000.0, most), Some(most));
}
