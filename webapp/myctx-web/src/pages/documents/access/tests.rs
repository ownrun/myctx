use myctx_types::DocumentUuid;
use myctx_wire::Timestamp;
use myctx_wire::circles::{AclRole, CircleAccess, CircleMemberView, CircleView};
use myctx_wire::content::ContentDocumentDetailResponse;
use myctx_wire::{DocumentCircleView, DocumentMemberView};
use uuid::Uuid;

use super::model::merge_effective_people;

fn sample_doc(
    members: Vec<DocumentMemberView>,
    circles: Vec<DocumentCircleView>,
) -> anyhow::Result<ContentDocumentDetailResponse> {
    Ok(ContentDocumentDetailResponse {
        id: DocumentUuid::from_non_nil(Uuid::from_u128(1))?,
        space: "alice".to_string(),
        title: "Home Insurance".to_string(),
        body: String::new(),
        body_total_chars: 0,
        body_offset: 0,
        body_truncated: false,
        next_body_offset: None,
        tags: Vec::new(),
        external_key: None,
        starts_on: None,
        ends_on: None,
        days_left: None,
        version: 2,
        created_at: Timestamp::UNIX_EPOCH,
        updated_at: Timestamp::UNIX_EPOCH,
        archived_at: None,
        has_secret: false,
        secret_version: None,
        can_reveal_secret: true,
        can_manage_secret: true,
        my_access: AclRole::Owner,
        members,
        circles,
        files: Vec::new(),
    })
}

fn sample_circle(name: &str, members: Vec<(&str, AclRole)>) -> CircleView {
    CircleView {
        name: name.to_string(),
        description: String::new(),
        auto_co_own: false,
        my_role: AclRole::Owner,
        document_count: 1,
        archived_at: None,
        created_at: Timestamp::UNIX_EPOCH,
        members: members
            .into_iter()
            .map(|(m, role)| CircleMemberView {
                member: m.to_string(),
                role,
                joined_at: Timestamp::UNIX_EPOCH,
            })
            .collect(),
    }
}

#[test]
fn acl_role_orders_owner_write_read() {
    assert!(AclRole::Owner > AclRole::Write);
    assert!(AclRole::Write > AclRole::Read);
}

#[test]
fn merge_effective_people_combines_direct_and_circle_caps_and_sorts_self_first()
-> anyhow::Result<()> {
    let doc = sample_doc(
        vec![
            DocumentMemberView {
                member: "bob".to_string(),
                role: AclRole::Owner,
                from_version: 1,
            },
            DocumentMemberView {
                member: "alice".to_string(),
                role: AclRole::Owner,
                from_version: 1,
            },
            DocumentMemberView {
                member: "lee".to_string(),
                role: AclRole::Read,
                from_version: 2,
            },
        ],
        vec![
            DocumentCircleView {
                circle: "household".to_string(),
                access: CircleAccess::Write,
                from_version: 2,
            },
            DocumentCircleView {
                circle: "tax".to_string(),
                access: CircleAccess::Read,
                from_version: 2,
            },
        ],
    )?;
    let circles = vec![
        sample_circle(
            "household",
            vec![
                ("lee", AclRole::Write),
                ("harvey", AclRole::Read),
                ("mom", AclRole::Owner),
            ],
        ),
        sample_circle(
            "tax",
            vec![("lee", AclRole::Owner), ("dad", AclRole::Write)],
        ),
    ];

    let merged = merge_effective_people(&doc, &circles, "alice");
    let names: Vec<(&str, AclRole)> = merged
        .iter()
        .map(|p| (p.username.as_str(), p.effective_role))
        .collect();
    assert_eq!(
        names,
        vec![
            ("alice", AclRole::Owner),
            ("bob", AclRole::Owner),
            ("lee", AclRole::Write),
            ("mom", AclRole::Write),
            ("dad", AclRole::Read),
            ("harvey", AclRole::Read),
        ]
    );

    let lee = &merged[2];
    assert_eq!(lee.direct_role, Some(AclRole::Read));
    assert_eq!(lee.direct_from_version, Some(2));
    assert_eq!(
        lee.via_circles,
        vec![
            ("household".to_string(), AclRole::Write),
            ("tax".to_string(), AclRole::Read),
        ]
    );

    let harvey = &merged[5];
    assert_eq!(harvey.direct_role, None);
    assert_eq!(harvey.effective_role, AclRole::Read);
    assert_eq!(
        harvey.via_circles,
        vec![("household".to_string(), AclRole::Read)]
    );
    Ok(())
}
