use myctx_console_api::Timestamp;
use myctx_console_api::access::{
    AclRole, CircleAccess, CircleMemberView, CircleView, DocumentCircleView, DocumentMemberView,
};
use myctx_console_api::records::ContentDocumentDetailResponse;
use myctx_types::{CircleName, RecordKind, RecordPrefix, RecordUuid, SpaceName, Username};
use uuid::Uuid;

use super::model::merge_effective_people;

fn sample_doc(
    members: Vec<DocumentMemberView>,
    circles: Vec<DocumentCircleView>,
) -> anyhow::Result<ContentDocumentDetailResponse> {
    Ok(ContentDocumentDetailResponse {
        id: RecordUuid::from_non_nil(Uuid::from_u128(1))?,
        kind: RecordKind::Document,
        space: SpaceName::try_new("alice")?,
        prefix: RecordPrefix::default(),
        title: "Home Insurance".to_string(),
        text: String::new(),
        text_of: None,
        text_truncated: false,
        next_text_offset: None,
        tags: Vec::new(),
        search_aliases: Some(Vec::new()),
        external_key: None,
        starts_on: None,
        ends_on: None,
        days_left: None,
        version: 2,
        change: None,
        revision: 2,
        created_at: Timestamp::UNIX_EPOCH,
        updated_at: Timestamp::UNIX_EPOCH,
        archived_at: None,
        sensitive: false,
        my_access: AclRole::Owner,
        members,
        circles,
        files: Vec::new(),
        contents: None,
        attached_to: Vec::new(),
        mail: None,
    })
}

fn sample_circle(name: &str, members: Vec<(&str, AclRole)>) -> anyhow::Result<CircleView> {
    Ok(CircleView {
        name: CircleName::try_new(name)?,
        description: String::new(),
        joint_ownership: false,
        my_role: AclRole::Owner,
        file_count: 0,
        document_count: 1,
        archived_at: None,
        created_at: Timestamp::UNIX_EPOCH,
        members: members
            .into_iter()
            .map(|(m, role)| {
                Ok(CircleMemberView {
                    member: Username::try_new(m)?,
                    role,
                    joined_at: Timestamp::UNIX_EPOCH,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?,
    })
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
                member: Username::try_new("bob")?,
                role: AclRole::Owner,
                added_at: Timestamp::UNIX_EPOCH,
            },
            DocumentMemberView {
                member: Username::try_new("alice")?,
                role: AclRole::Owner,
                added_at: Timestamp::UNIX_EPOCH,
            },
            DocumentMemberView {
                member: Username::try_new("lee")?,
                role: AclRole::Read,
                added_at: Timestamp::UNIX_EPOCH,
            },
        ],
        vec![
            DocumentCircleView {
                circle: CircleName::try_new("household")?,
                access: CircleAccess::Write,
                added_at: Timestamp::UNIX_EPOCH,
            },
            DocumentCircleView {
                circle: CircleName::try_new("tax")?,
                access: CircleAccess::Read,
                added_at: Timestamp::UNIX_EPOCH,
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
        )?,
        sample_circle(
            "tax",
            vec![("lee", AclRole::Owner), ("dad", AclRole::Write)],
        )?,
    ];

    let alice = Username::try_new("alice")?;
    let merged = merge_effective_people(&doc, &circles, &alice);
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
    assert_eq!(
        lee.via_circles,
        vec![
            (CircleName::try_new("household")?, AclRole::Write),
            (CircleName::try_new("tax")?, AclRole::Read),
        ]
    );

    let harvey = &merged[5];
    assert_eq!(harvey.direct_role, None);
    assert_eq!(harvey.effective_role, AclRole::Read);
    assert_eq!(
        harvey.via_circles,
        vec![(CircleName::try_new("household")?, AclRole::Read)]
    );
    Ok(())
}
