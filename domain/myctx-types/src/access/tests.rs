use super::*;
use crate::auth::{OidcSubject, StoredOidcIssuer, Username};
use crate::error::ValidationError;
use crate::macros::assert_enum_roundtrip;

#[test]
fn acl_role_levels_ordering_and_roundtrip() -> anyhow::Result<()> {
    assert_enum_roundtrip(AclRole::VARIANTS)?;
    assert!(AclRole::Read < AclRole::Write);
    assert!(AclRole::Write < AclRole::Owner);

    assert_eq!(AclRole::from_level(1), Some(AclRole::Read));
    assert_eq!(AclRole::from_level(2), Some(AclRole::Write));
    assert_eq!(AclRole::from_level(3), Some(AclRole::Owner));
    assert_eq!(AclRole::from_level(0), None);
    assert_eq!(AclRole::from_level(4), None);
    assert_eq!(AclRole::from_level(-1), None);

    assert!(!AclRole::Read.can_write());
    assert!(AclRole::Write.can_write());
    assert!(AclRole::Owner.can_write());
    assert!(!AclRole::Read.is_owner());
    assert!(!AclRole::Write.is_owner());
    assert!(AclRole::Owner.is_owner());

    assert_eq!(
        AclRole::parse_case_insensitive(" OWNER "),
        Some(AclRole::Owner)
    );
    assert_eq!(
        AclRole::parse_case_insensitive("Write"),
        Some(AclRole::Write)
    );
    assert_eq!(AclRole::parse_case_insensitive("unknown"), None);
    assert!("invalid".parse::<AclRole>().is_err());
    Ok(())
}

#[test]
fn circle_access_and_approval_enums_roundtrip() -> anyhow::Result<()> {
    assert_enum_roundtrip(CircleAccess::VARIANTS)?;
    assert!(CircleAccess::Read < CircleAccess::Write);
    assert_eq!(
        CircleAccess::parse_case_insensitive(" READ "),
        Some(CircleAccess::Read)
    );
    assert_eq!(
        CircleAccess::parse_case_insensitive("Write"),
        Some(CircleAccess::Write)
    );
    assert_eq!(CircleAccess::parse_case_insensitive("owner"), None);
    assert!("owner".parse::<CircleAccess>().is_err());

    assert_enum_roundtrip(ApprovalDecision::VARIANTS)?;
    assert!(ApprovalDecision::Pending.is_pending());
    assert!(!ApprovalDecision::Once.is_pending());
    assert!(!ApprovalDecision::Always.is_pending());
    assert!(" pending ".parse::<ApprovalDecision>().is_err());
    assert!("denied".parse::<ApprovalDecision>().is_err());

    assert_enum_roundtrip(ApprovalAction::VARIANTS)?;
    assert_eq!(
        ApprovalAction::parse_exact("once"),
        Some(ApprovalAction::Once)
    );
    assert_eq!(
        ApprovalAction::parse_exact("revoke_connection"),
        Some(ApprovalAction::RevokeConnection)
    );
    assert_eq!(ApprovalAction::parse_exact(" once "), None);
    assert_eq!(ApprovalAction::parse_exact("ONCE"), None);
    assert_eq!(ApprovalAction::parse_exact("allow"), None);
    Ok(())
}

#[test]
fn circle_name_and_space_name_cover_all_variants() -> Result<(), Box<dyn std::error::Error>> {
    let c = CircleName::try_new("  Family-2026_a  ")?;
    assert_eq!(c.as_str(), "family-2026_a");
    assert_eq!(c.to_string(), "family-2026_a");
    assert_eq!(CircleName::try_new("   "), Err(CircleNameError::Empty));
    assert_eq!(
        CircleName::try_new("a".repeat(SpaceName::MAX_CHARS + 1)),
        Err(CircleNameError::TooLong {
            max: SpaceName::MAX_CHARS,
            actual: SpaceName::MAX_CHARS + 1
        })
    );
    assert_eq!(
        CircleName::try_new("1circle"),
        Err(CircleNameError::InvalidStart)
    );
    assert_eq!(
        CircleName::try_new("-circle"),
        Err(CircleNameError::InvalidStart)
    );
    assert_eq!(
        CircleName::try_new("bad circle"),
        Err(CircleNameError::InvalidCharacters)
    );

    [
        "postgres",
        "context",
        "myctx_app",
        "myctx_mcp",
        "myctx_user",
        "myctx_vault",
        "public",
        "space_x",
        "space_family",
        "pg_foo",
        "pg_monitor",
    ]
    .into_iter()
    .for_each(|reserved| {
        assert_eq!(
            CircleName::try_new(reserved),
            Err(CircleNameError::Reserved(reserved.to_string()))
        );
        assert_eq!(
            CircleName::try_new(format!("  {}  ", reserved.to_ascii_uppercase())),
            Err(CircleNameError::Reserved(reserved.to_string()))
        );
    });
    assert!(serde_json::from_str::<CircleName>("\"postgres\"").is_err());
    assert!(serde_json::from_str::<CircleName>("\"pg_foo\"").is_err());

    let space_from_circle_ref = SpaceName::from(&c);
    assert_eq!(space_from_circle_ref, "family-2026_a");
    let space_from_circle = SpaceName::from(c);
    assert_eq!(space_from_circle, space_from_circle_ref);

    let user = Username::try_new("alice_1")?;
    let space_from_user_ref = SpaceName::from(&user);
    assert_eq!(space_from_user_ref, "alice_1");
    let space_from_user = SpaceName::from(user);
    assert_eq!(space_from_user, space_from_user_ref);

    let s = SpaceName::try_new("  Home_1-Notes ")?;
    assert_eq!(s.as_str(), "home_1-notes");
    assert_eq!(SpaceName::try_new(""), Err(SpaceNameError::Empty));
    assert_eq!(
        SpaceName::try_new("a".repeat(SpaceName::MAX_CHARS + 1)),
        Err(SpaceNameError::TooLong {
            max: SpaceName::MAX_CHARS,
            actual: SpaceName::MAX_CHARS + 1
        })
    );
    assert_eq!(
        SpaceName::try_new("9space"),
        Err(SpaceNameError::InvalidStart)
    );
    assert_eq!(
        SpaceName::try_new("bad.space"),
        Err(SpaceNameError::InvalidCharacters)
    );

    let json = serde_json::to_string(&s)?;
    assert_eq!(serde_json::from_str::<SpaceName>(&json)?, s);

    assert_eq!(SpaceName::try_optional(None)?, None);
    assert_eq!(SpaceName::try_optional(Some("  "))?, None);
    assert_eq!(
        SpaceName::try_optional(Some("  Home "))?,
        Some(SpaceName::try_new("home")?)
    );
    assert!(SpaceName::try_optional(Some("bad space")).is_err());
    Ok(())
}

#[test]
fn agent_name_digest_ids_and_secret_keys_enforce_rules() -> Result<(), ValidationError> {
    let name = AgentName::try_new("  Research Assistant  ")?;
    assert_eq!(name.as_str(), "Research Assistant");
    assert_eq!(AgentName::try_new("  \t "), Err(AgentNameError::Empty));
    assert_eq!(
        AgentName::try_new("a".repeat(AgentName::MAX_CHARS + 1)),
        Err(AgentNameError::TooLong {
            max: AgentName::MAX_CHARS,
            actual: AgentName::MAX_CHARS + 1,
        })
    );
    assert_eq!(
        AgentName::try_new("line1\nline2"),
        Err(AgentNameError::ControlCharacters)
    );

    let digest = "0123456789abcdef".repeat(4);
    assert_eq!(AgentId::try_new(&digest)?.as_str(), digest);
    assert_eq!(SecretFieldId::try_new(&digest)?.as_str(), digest);
    assert_eq!(ConnectionId::try_new(&digest)?.as_str(), digest);
    assert!(AgentId::try_new("not-a-digest").is_err());
    assert!(SecretFieldId::try_new("A".repeat(64)).is_err());
    assert!(ConnectionId::try_new("0".repeat(63)).is_err());

    let key = "名".repeat(SecretFieldKey::MAX_CHARS);
    assert_eq!(SecretFieldKey::try_new(&key)?.as_str(), key);
    assert_ne!(
        SecretFieldKey::try_new(" pin ")?,
        SecretFieldKey::try_new("pin")?
    );
    assert_eq!(
        SecretFieldKey::try_new("  "),
        Err(SecretFieldKeyError::Empty)
    );
    assert_eq!(
        SecretFieldKey::try_new(format!("{key} ")),
        Err(SecretFieldKeyError::TooLong)
    );
    assert_eq!(
        SecretFieldKey::try_new("pin\n"),
        Err(SecretFieldKeyError::ControlCharacters)
    );
    Ok(())
}

#[test]
fn agent_client_identity_roundtrips_without_binding() -> anyhow::Result<()> {
    let identity = AgentClientIdentity {
        issuer: StoredOidcIssuer::try_new("https://idp.example.com")?,
        subject: OidcSubject::try_new("sub-alice")?,
        client_id: "claude-mcp".to_string(),
    };
    let id_json = serde_json::to_value(&identity)?;
    assert_eq!(
        id_json,
        serde_json::json!({
            "issuer": "https://idp.example.com",
            "subject": "sub-alice",
            "client_id": "claude-mcp",
        })
    );
    assert!(id_json.get("binding").is_none());
    assert_eq!(
        serde_json::from_value::<AgentClientIdentity>(id_json)?,
        identity
    );
    Ok(())
}
