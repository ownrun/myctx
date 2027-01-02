use std::collections::HashMap;

use myctx_console_api::Timestamp;
use myctx_console_api::access::{AclRole, CircleMemberView, CircleView, CirclesListResponse};
use myctx_types::{CircleName, ShortDescription, Username};

use crate::pages::access::circles::model::*;

fn sample_circle_named(
    name: &str,
    members: &[(&str, AclRole)],
    joint_ownership: bool,
) -> anyhow::Result<CircleView> {
    Ok(CircleView {
        name: CircleName::try_new(name)?,
        description: "Shared household docs".to_string(),
        joint_ownership,
        my_role: AclRole::Owner,
        file_count: 0,
        document_count: 3,
        members: members
            .iter()
            .map(|(u, r)| {
                Ok(CircleMemberView {
                    member: Username::try_new(*u)?,
                    role: *r,
                    joined_at: Timestamp::UNIX_EPOCH,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?,
        created_at: Timestamp::UNIX_EPOCH,
        archived_at: None,
    })
}

fn known_users(names: &[&str]) -> anyhow::Result<Vec<Username>> {
    names.iter().map(|u| Ok(Username::try_new(*u)?)).collect()
}

fn sample_circle(members: &[(&str, AclRole)], joint_ownership: bool) -> anyhow::Result<CircleView> {
    sample_circle_named("family", members, joint_ownership)
}

#[test]
fn enforces_iron_ownership_rule_and_last_owner_guards() {
    // Sole owner cannot demote self or remove self via member row.
    assert_eq!(
        member_controls(true, false, 1, true, AclRole::Owner),
        MemberControls {
            can_change_role_to_any: false,
            can_self_step_down: false,
            can_remove: false,
        }
    );
    // Co-owner can self-step-down when another owner exists, but cannot demote or remove other owner.
    assert_eq!(
        member_controls(true, false, 2, true, AclRole::Owner),
        MemberControls {
            can_change_role_to_any: false,
            can_self_step_down: true,
            can_remove: false,
        }
    );
    assert_eq!(
        member_controls(true, false, 2, false, AclRole::Owner),
        MemberControls {
            can_change_role_to_any: false,
            can_self_step_down: false,
            can_remove: false,
        }
    );
    // Owner can change role or remove non-owner members, unless archived.
    assert_eq!(
        member_controls(true, false, 1, false, AclRole::Write),
        MemberControls {
            can_change_role_to_any: true,
            can_self_step_down: false,
            can_remove: true,
        }
    );
    assert_eq!(
        member_controls(true, true, 1, false, AclRole::Write),
        MemberControls {
            can_change_role_to_any: false,
            can_self_step_down: false,
            can_remove: false,
        }
    );
    // Non-owner has no member management controls.
    assert_eq!(
        member_controls(false, false, 2, false, AclRole::Read),
        MemberControls {
            can_change_role_to_any: false,
            can_self_step_down: false,
            can_remove: false,
        }
    );
}

#[test]
fn formats_summary_filters_invitees_and_validates_create_inputs() -> anyhow::Result<()> {
    let c = sample_circle(
        &[
            ("alice", AclRole::Owner),
            ("bob", AclRole::Write),
            ("lee", AclRole::Read),
            ("harvey", AclRole::Read),
        ],
        true,
    )?;
    assert_eq!(
        format_circle_summary(&c),
        "alice, bob, lee +1 \u{00B7} Joint ownership"
    );
    let known = known_users(&["alice", "bob", "mom", "dad"])?;
    assert_eq!(
        available_invitees(&c, &known),
        known_users(&["mom", "dad"])?
    );

    let (name, desc) = validate_create_inputs(" Tax-2026 ", "Household taxes")?;
    assert_eq!(name.as_str(), "tax-2026");
    assert_eq!(desc.as_str(), "Household taxes");
    assert!(validate_create_inputs("1invalid", "").is_err());
    assert!(validate_create_inputs("family", "line1\nline2").is_err());
    Ok(())
}

#[test]
fn builds_partial_circle_update_requests() -> anyhow::Result<()> {
    let shared = ShortDescription::try_new("Shared")?;
    let updated = ShortDescription::try_new("Updated")?;

    // No-op returns None.
    assert!(build_circle_update_request("Shared", false, &shared, false).is_none());

    // Changing description alone omits joint_ownership so concurrent toggles are preserved.
    let desc_only = build_circle_update_request("Shared", false, &updated, false);
    assert_eq!(
        desc_only
            .as_ref()
            .and_then(|r| r.description.as_ref().map(ShortDescription::as_str)),
        Some("Updated")
    );
    assert_eq!(desc_only.as_ref().and_then(|r| r.joint_ownership), None);

    // Changing joint_ownership alone omits description.
    let co_own_only = build_circle_update_request("Shared", false, &shared, true);
    assert_eq!(
        co_own_only.as_ref().and_then(|r| r.description.as_ref()),
        None
    );
    assert_eq!(
        co_own_only.as_ref().and_then(|r| r.joint_ownership),
        Some(true)
    );

    // Changing both sends both.
    let both = build_circle_update_request("Shared", false, &updated, true);
    assert_eq!(
        both.as_ref()
            .and_then(|r| r.description.as_ref().map(ShortDescription::as_str)),
        Some("Updated")
    );
    assert_eq!(both.as_ref().and_then(|r| r.joint_ownership), Some(true));
    Ok(())
}

#[test]
fn reconciles_circle_list_seeds_empty_snapshot_and_reconciles_invitees() -> anyhow::Result<()> {
    let mut slot = None;
    upsert_or_seed_circle_list(
        &mut slot,
        sample_circle(&[("alice", AclRole::Owner)], false)?,
        false,
    );
    assert_eq!(slot.as_ref().map(|r| r.circles.len()), Some(1));

    let mut list = slot.map(|r| r.circles).unwrap_or_default();
    let mut updated = sample_circle(&[("alice", AclRole::Owner), ("bob", AclRole::Write)], true)?;
    upsert_circle_in_list(&mut list, updated.clone(), false);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].members.len(), 2);
    assert!(list[0].joint_ownership);

    // Archiving removes the circle when archived items are hidden, keeps it when shown.
    updated.archived_at = Some(Timestamp::UNIX_EPOCH);
    upsert_circle_in_list(&mut list, updated.clone(), false);
    assert!(list.is_empty());
    upsert_circle_in_list(&mut list, updated, true);
    assert_eq!(list.len(), 1);

    let family = CircleName::try_new("family")?;
    remove_circle_from_list(&mut list, &family);
    assert!(list.is_empty());

    let known = known_users(&["alice", "bob", "lee"])?;
    let available = known_users(&["lee"])?;
    assert_eq!(
        reconcile_invitee_selection("lee", &available, &known),
        "lee"
    );
    assert_eq!(reconcile_invitee_selection("bob", &available, &known), "");
    // Free-text fallback keeps typed input even when known_users is non-empty and all are members.
    assert_eq!(reconcile_invitee_selection("harvey", &[], &[]), "harvey");
    assert_eq!(reconcile_invitee_selection("harvey", &[], &known), "harvey");
    Ok(())
}

#[test]
fn mutation_state_serializes_per_circle_and_rejects_stale_envelopes_and_in_flight_gets()
-> anyhow::Result<()> {
    let family = CircleName::try_new("family")?;
    let cabin = CircleName::try_new("cabin")?;
    let mut state = CircleMutationState::default();

    // Locking circle A prevents any second concurrent mutation (including creation) on A,
    // while circle B can still mutate independently without overwriting A's lock.
    let epoch_a1 = state.try_lock(&family);
    assert_eq!(epoch_a1, Some(1));
    assert!(state.try_lock(&family).is_none());

    let epoch_b1 = state.try_lock(&cabin);
    assert_eq!(epoch_b1, Some(1));
    assert!(state.is_locked(&family));
    assert!(state.is_locked(&cabin));

    // A GET started *while* family is in flight (started epoch == 1) must NOT overwrite
    // family's newly applied state after family succeeds (applied epoch == 2).
    let mid_mutation_get_epochs = state.snapshot_epochs();
    assert!(state.finish_success(&family, 1));
    let local_after_mutation = CirclesListResponse {
        circles: vec![sample_circle(
            &[("alice", AclRole::Owner), ("bob", AclRole::Write)],
            false,
        )?],
        known_users: known_users(&["alice", "bob"])?,
    };
    let stale_fetched = CirclesListResponse {
        circles: vec![sample_circle(
            &[("alice", AclRole::Owner), ("bob", AclRole::Read)],
            false,
        )?],
        known_users: known_users(&["alice", "bob"])?,
    };
    let merged = state.reconcile_fetched_list(
        &mid_mutation_get_epochs,
        stale_fetched,
        Some(&local_after_mutation),
    );
    assert_eq!(merged.circles[0].members[1].role, AclRole::Write);

    // A definitive error on cabin unlocks cabin without preventing a concurrent GET from updating it.
    let pre_error_get_epochs = HashMap::new();
    state.finish_definitive_error(&cabin, 1);
    assert!(!state.is_locked(&cabin));
    let fresh_cabin = CirclesListResponse {
        circles: vec![sample_circle_named(
            "cabin",
            &[("alice", AclRole::Owner)],
            true,
        )?],
        known_users: known_users(&["alice"])?,
    };
    let merged_cabin = state.reconcile_fetched_list(&pre_error_get_epochs, fresh_cabin, None);
    assert!(merged_cabin.circles[0].joint_ownership);

    // A stale completion with an older epoch is ignored without unlocking the active epoch.
    let epoch_a2 = state.try_lock(&family);
    assert_eq!(epoch_a2, Some(3));
    assert!(!state.finish_success(&family, 1));
    assert!(state.is_locked(&family));
    assert!(state.finish_success(&family, 3));
    assert!(!state.is_locked(&family));
    Ok(())
}

#[test]
fn ambiguous_failure_locks_circle_until_post_failure_refresh_reconciles() -> anyhow::Result<()> {
    let family = CircleName::try_new("family")?;
    let mut state = CircleMutationState::default();
    let epoch = state.try_lock(&family);
    assert_eq!(epoch, Some(1));
    // Even a GET started *while* the request was in flight must not unlock after mark_ambiguous.
    let in_flight_epochs = state.snapshot_epochs();

    state.mark_ambiguous(&family, 1, "Outcome uncertain".to_string());
    assert!(state.is_locked(&family));
    assert_eq!(state.reconciling_note(&family), Some("Outcome uncertain"));
    assert!(state.try_lock(&family).is_none());

    let authoritative = CirclesListResponse {
        circles: vec![sample_circle(
            &[("alice", AclRole::Owner), ("bob", AclRole::Owner)],
            false,
        )?],
        known_users: known_users(&["alice", "bob"])?,
    };
    let _ = state.reconcile_fetched_list(&in_flight_epochs, authoritative.clone(), None);
    assert!(state.is_locked(&family));
    assert!(state.reconciling_note(&family).is_some());

    // A GET started AFTER mark_ambiguous reconciles, unlocks, and clears the uncertainty note.
    let post_failure_epochs = state.snapshot_epochs();
    let merged = state.reconcile_fetched_list(&post_failure_epochs, authoritative, None);
    assert!(!state.is_locked(&family));
    assert!(state.reconciling_note(&family).is_none());
    assert_eq!(merged.circles[0].members[1].role, AclRole::Owner);
    Ok(())
}

#[test]
fn hydration_key_changes_when_editability_changes() -> anyhow::Result<()> {
    let mut c = sample_circle(&[("alice", AclRole::Owner), ("bob", AclRole::Owner)], false)?;
    let owner_key = hydration_key_for_circle(&c);

    c.my_role = AclRole::Write;
    let write_key = hydration_key_for_circle(&c);
    assert_ne!(owner_key, write_key);

    c.my_role = AclRole::Owner;
    c.archived_at = Some(Timestamp::UNIX_EPOCH);
    let archived_key = hydration_key_for_circle(&c);
    assert_ne!(owner_key, archived_key);
    Ok(())
}

#[test]
fn formats_member_subtitles_and_role_dropdown_options() -> anyhow::Result<()> {
    let make_member = |member: &str, role: AclRole| -> anyhow::Result<CircleMemberView> {
        Ok(CircleMemberView {
            member: Username::try_new(member)?,
            role,
            joined_at: Timestamp::UNIX_EPOCH,
        })
    };

    let alice = Username::try_new("alice")?;
    assert_eq!(
        member_subtitle(&make_member("alice", AclRole::Owner)?, &alice),
        None
    );
    assert_eq!(
        member_subtitle(&make_member("bob", AclRole::Owner)?, &alice).as_deref(),
        Some("Only bob can step down")
    );
    assert_eq!(
        member_subtitle(&make_member("lee", AclRole::Write)?, &alice),
        None
    );
    assert_eq!(
        member_subtitle(&make_member("harvey", AclRole::Read)?, &alice),
        None
    );

    let write_opts = circle_role_options(AclRole::Write);
    assert_eq!(
        write_opts
            .iter()
            .map(|o| (o.value.as_str(), o.label.as_str(), o.checked))
            .collect::<Vec<_>>(),
        vec![
            ("read", "read", false),
            ("write", "write", true),
            ("owner", "owner", false),
        ]
    );
    assert!(write_opts.iter().all(|o| o.hint.is_some()));
    assert!(circle_role_options(AclRole::Owner)[2].checked);
    assert!(circle_role_options(AclRole::Read)[0].checked);

    let step_down = self_step_down_options();
    assert_eq!(
        step_down
            .iter()
            .map(|o| (o.value.as_str(), o.label.as_str(), o.checked))
            .collect::<Vec<_>>(),
        vec![
            ("owner", "owner", true),
            ("write", "write (step down)", false),
            ("read", "read (step down)", false),
        ]
    );
    assert!(step_down.iter().all(|o| o.hint.is_some()));
    Ok(())
}
