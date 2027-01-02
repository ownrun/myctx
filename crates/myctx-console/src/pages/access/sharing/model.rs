use std::collections::BTreeMap;

use myctx_console_api::access::{AclRole, CircleAccess, CircleView, ConfirmView};
use myctx_console_api::records::ContentDocumentDetailResponse;
use myctx_types::{CircleName, SpaceName, Username};

use super::change::{Call, ShareTarget};

pub(super) const fn role_of(access: CircleAccess) -> AclRole {
    match access {
        CircleAccess::Read => AclRole::Read,
        CircleAccess::Write => AclRole::Write,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EffectivePerson {
    pub(super) username: Username,
    pub(super) effective_role: AclRole,
    pub(super) direct_role: Option<AclRole>,
    pub(super) via_circles: Vec<(CircleName, AclRole)>,
}

pub(super) fn merge_effective_people(
    doc: &ContentDocumentDetailResponse,
    all_circles: &[CircleView],
    current_username: &Username,
) -> Vec<EffectivePerson> {
    let mut map: BTreeMap<Username, EffectivePerson> = BTreeMap::new();
    doc.members.iter().for_each(|m| {
        map.insert(
            m.member.clone(),
            EffectivePerson {
                username: m.member.clone(),
                effective_role: m.role,
                direct_role: Some(m.role),
                via_circles: Vec::new(),
            },
        );
    });

    doc.circles.iter().for_each(|linked| {
        let Some(circle_info) = all_circles.iter().find(|c| c.name == linked.circle) else {
            return;
        };
        let circle_cap = match linked.access {
            CircleAccess::Write => AclRole::Write,
            CircleAccess::Read => AclRole::Read,
        };
        circle_info.members.iter().for_each(|cm| {
            let inherited = if cm.role == AclRole::Read {
                AclRole::Read
            } else {
                circle_cap
            };
            let entry = map
                .entry(cm.member.clone())
                .or_insert_with(|| EffectivePerson {
                    username: cm.member.clone(),
                    effective_role: inherited,
                    direct_role: None,
                    via_circles: Vec::new(),
                });
            if inherited > entry.effective_role {
                entry.effective_role = inherited;
            }
            entry.via_circles.push((linked.circle.clone(), inherited));
        });
    });

    let mut out: Vec<EffectivePerson> = map.into_values().collect();
    out.sort_by(|a, b| {
        b.effective_role
            .cmp(&a.effective_role)
            .then_with(|| {
                let a_self = a.username == *current_username;
                let b_self = b.username == *current_username;
                b_self.cmp(&a_self)
            })
            .then_with(|| a.username.cmp(&b.username))
    });
    out
}

/// What the person has to answer before the change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Pending {
    /// The document has files, so ask which of them move too.
    MoveWithFiles {
        space: SpaceName,
        /// As the question shows it.
        revision: i32,
    },
    Stop(ShareTarget),
    /// The server asks.
    Confirm(Call, Box<ConfirmView>),
}
