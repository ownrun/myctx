use myctx_wire::circles::{CircleMemberView, CircleView};
use myctx_wire::content::ContentDocumentDetailResponse;
use myctx_wire::{DocumentCircleView, DocumentMemberView};
use uuid::Uuid;

use super::model::{merge_effective_people, role_rank};

fn sample_doc(
    members: Vec<DocumentMemberView>,
    circles: Vec<DocumentCircleView>,
) -> ContentDocumentDetailResponse {
    ContentDocumentDetailResponse {
        id: Uuid::from_u128(1),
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
        created_at: "2026-01-01T00:00:00Z".to_string(),
        updated_at: "2026-01-02T00:00:00Z".to_string(),
        archived_at: None,
        has_secret: false,
        secret_version: None,
        can_reveal_secret: true,
        can_manage_secret: true,
        my_access: "owner".to_string(),
        members,
        circles,
        files: Vec::new(),
    }
}

fn sample_circle(name: &str, members: Vec<(&str, &str)>) -> CircleView {
    CircleView {
        name: name.to_string(),
        description: String::new(),
        auto_co_own: false,
        my_role: "owner".to_string(),
        document_count: 1,
        archived_at: None,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        members: members
            .into_iter()
            .map(|(m, role)| CircleMemberView {
                member: m.to_string(),
                role: role.to_string(),
                joined_at: "2026-01-01T00:00:00Z".to_string(),
            })
            .collect(),
    }
}

#[test]
fn role_rank_orders_owner_write_read_unknown() {
    assert!(role_rank("owner") > role_rank("write"));
    assert!(role_rank("write") > role_rank("read"));
    assert!(role_rank("read") > role_rank("other"));
    assert_eq!(role_rank(""), 0);
}

#[test]
fn merge_effective_people_combines_direct_and_circle_caps_and_sorts_self_first() {
    let doc = sample_doc(
        vec![
            DocumentMemberView {
                member: "bob".to_string(),
                role: "owner".to_string(),
                from_version: 1,
            },
            DocumentMemberView {
                member: "alice".to_string(),
                role: "owner".to_string(),
                from_version: 1,
            },
            DocumentMemberView {
                member: "lee".to_string(),
                role: "read".to_string(),
                from_version: 2,
            },
        ],
        vec![
            DocumentCircleView {
                circle: "household".to_string(),
                access: "write".to_string(),
                from_version: 2,
            },
            DocumentCircleView {
                circle: "tax".to_string(),
                access: "read".to_string(),
                from_version: 2,
            },
        ],
    );
    let circles = vec![
        sample_circle(
            "household",
            vec![("lee", "write"), ("harvey", "read"), ("mom", "owner")],
        ),
        sample_circle("tax", vec![("lee", "owner"), ("dad", "write")]),
    ];

    let merged = merge_effective_people(&doc, &circles, "alice");
    let names: Vec<(&str, &str)> = merged
        .iter()
        .map(|p| (p.username.as_str(), p.effective_role.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("alice", "owner"),
            ("bob", "owner"),
            ("lee", "write"),
            ("mom", "write"),
            ("dad", "read"),
            ("harvey", "read"),
        ]
    );

    let lee = &merged[2];
    assert_eq!(lee.direct_role.as_deref(), Some("read"));
    assert_eq!(lee.direct_from_version, Some(2));
    assert_eq!(
        lee.via_circles,
        vec![
            ("household".to_string(), "write".to_string()),
            ("tax".to_string(), "read".to_string()),
        ]
    );

    let harvey = &merged[5];
    assert_eq!(harvey.direct_role, None);
    assert_eq!(harvey.effective_role, "read");
    assert_eq!(
        harvey.via_circles,
        vec![("household".to_string(), "read".to_string())]
    );
}
