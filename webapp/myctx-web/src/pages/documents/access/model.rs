use std::collections::BTreeMap;

use myctx_types::{CircleName, SpaceName, Username};
use myctx_wire::circles::{AclRole, CircleAccess, CircleView};
use myctx_wire::content::ContentDocumentDetailResponse;

pub(super) fn role_rank(role: &str) -> u8 {
    match role {
        "owner" => 3,
        "write" => 2,
        "read" => 1,
        _ => 0,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EffectivePerson {
    pub(super) username: String,
    pub(super) effective_role: String,
    pub(super) direct_role: Option<String>,
    pub(super) direct_from_version: Option<i32>,
    pub(super) via_circles: Vec<(String, String)>,
}

pub(super) fn merge_effective_people(
    doc: &ContentDocumentDetailResponse,
    all_circles: &[CircleView],
    current_username: &str,
) -> Vec<EffectivePerson> {
    let mut map: BTreeMap<String, EffectivePerson> = BTreeMap::new();
    doc.members.iter().for_each(|m| {
        map.insert(
            m.member.clone(),
            EffectivePerson {
                username: m.member.clone(),
                effective_role: m.role.clone(),
                direct_role: Some(m.role.clone()),
                direct_from_version: Some(m.from_version),
                via_circles: Vec::new(),
            },
        );
    });

    doc.circles.iter().for_each(|linked| {
        let Some(circle_info) = all_circles.iter().find(|c| c.name == linked.circle) else {
            return;
        };
        let circle_cap = if linked.access == "write" {
            "write"
        } else {
            "read"
        };
        circle_info.members.iter().for_each(|cm| {
            let inherited = if cm.role == "read" {
                "read"
            } else {
                circle_cap
            };
            let entry = map
                .entry(cm.member.clone())
                .or_insert_with(|| EffectivePerson {
                    username: cm.member.clone(),
                    effective_role: inherited.to_string(),
                    direct_role: None,
                    direct_from_version: None,
                    via_circles: Vec::new(),
                });
            if role_rank(inherited) > role_rank(&entry.effective_role) {
                entry.effective_role = inherited.to_string();
            }
            entry
                .via_circles
                .push((linked.circle.clone(), inherited.to_string()));
        });
    });

    let mut out: Vec<EffectivePerson> = map.into_values().collect();
    out.sort_by(|a, b| {
        role_rank(&b.effective_role)
            .cmp(&role_rank(&a.effective_role))
            .then_with(|| {
                let a_self = a.username.eq_ignore_ascii_case(current_username);
                let b_self = b.username.eq_ignore_ascii_case(current_username);
                b_self.cmp(&a_self)
            })
            .then_with(|| a.username.cmp(&b.username))
    });
    out
}

#[derive(Debug, Clone)]
pub(super) enum PendingAccessAction {
    ConfirmMoveSpace {
        space: SpaceName,
    },
    ConfirmAddMember {
        member: Username,
        role: AclRole,
        has_secret: bool,
    },
    ConfirmLinkCircle {
        circle: CircleName,
        access: CircleAccess,
    },
    PromoteOrDemoteMember {
        member: String,
        new_role: AclRole,
        is_self_step_down: bool,
    },
    RemoveMember {
        member: String,
        is_self: bool,
    },
    UnlinkCircle {
        circle: String,
    },
}
