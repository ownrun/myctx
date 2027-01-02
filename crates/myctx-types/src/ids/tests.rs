use super::*;
use crate::error::ValidationError;

macro_rules! assert_entity_uuid_roundtrip {
    ($ty:ident, $err:ident) => {{
        let generated = $ty::now_v7();
        assert!(!generated.as_uuid().is_nil());
        assert_eq!($ty::from_non_nil(generated.into_uuid()), Ok(generated));
        assert_eq!(Uuid::from(generated), generated.as_uuid());
        assert_eq!(generated.as_ref(), &generated.as_uuid());

        let padded = format!("  {}  ", generated);
        assert_eq!($ty::try_new(&padded), Ok(generated));
        assert_eq!(padded.parse::<$ty>(), Ok(generated));
        assert_eq!($ty::try_from(padded.as_str()), Ok(generated));
        assert_eq!($ty::try_from(padded.clone()), Ok(generated));
        assert_eq!($ty::try_from(generated.as_uuid()), Ok(generated));

        assert_eq!($ty::parse(""), Err($err::Empty));
        assert_eq!($ty::parse("   "), Err($err::Empty));
        assert_eq!($ty::parse("not-a-uuid"), Err($err::InvalidUuid));
        assert_eq!(
            $ty::parse("00000000-0000-0000-0000-000000000000"),
            Err($err::NilUuid)
        );
        assert_eq!($ty::from_non_nil(Uuid::nil()), Err($err::NilUuid));

        let json = serde_json::to_string(&generated)?;
        assert_eq!(json, format!("\"{generated}\""));
        let back: $ty = serde_json::from_str(&json)?;
        assert_eq!(back, generated);
        assert!(serde_json::from_str::<$ty>("\"00000000-0000-0000-0000-000000000000\"").is_err());
        assert!(serde_json::from_str::<$ty>("\"bad\"").is_err());
    }};
}

#[test]
fn entity_uuid_types_validate_and_roundtrip_strictly() -> anyhow::Result<()> {
    assert_entity_uuid_roundtrip!(UserId, UserIdError);
    assert_entity_uuid_roundtrip!(RecordUuid, RecordUuidError);
    assert_entity_uuid_roundtrip!(VersionUuid, VersionUuidError);
    assert_entity_uuid_roundtrip!(UploadUuid, UploadUuidError);
    assert_entity_uuid_roundtrip!(ConnectedAccountUuid, ConnectedAccountUuidError);
    assert_entity_uuid_roundtrip!(FileChangeUuid, FileChangeUuidError);
    assert_entity_uuid_roundtrip!(MailSetupUuid, MailSetupUuidError);
    assert_entity_uuid_roundtrip!(MailChangeUuid, MailChangeUuidError);
    assert_entity_uuid_roundtrip!(SessionUuid, SessionUuidError);
    assert_entity_uuid_roundtrip!(RecordOrVersionUuid, RecordOrVersionUuidError);
    assert_entity_uuid_roundtrip!(QuestionUuid, QuestionUuidError);
    assert_entity_uuid_roundtrip!(CallUuid, CallUuidError);
    assert_entity_uuid_roundtrip!(AuthTxUuid, AuthTxUuidError);

    let ve: ValidationError = UserIdError::NilUuid.into();
    assert_eq!(ve.to_string(), "user_id must not be the nil UUID");
    Ok(())
}

#[test]
fn entity_uuid_types_are_distinct_types() {
    assert_ne!(
        std::any::TypeId::of::<UserId>(),
        std::any::TypeId::of::<RecordUuid>()
    );
    assert_ne!(
        std::any::TypeId::of::<RecordUuid>(),
        std::any::TypeId::of::<VersionUuid>()
    );
    assert_ne!(
        std::any::TypeId::of::<RecordUuid>(),
        std::any::TypeId::of::<RecordOrVersionUuid>()
    );
    assert_ne!(
        std::any::TypeId::of::<UploadUuid>(),
        std::any::TypeId::of::<VersionUuid>()
    );
    assert_ne!(
        std::any::TypeId::of::<ConnectedAccountUuid>(),
        std::any::TypeId::of::<SessionUuid>()
    );
    assert_ne!(
        std::any::TypeId::of::<SessionUuid>(),
        std::any::TypeId::of::<AuthTxUuid>()
    );
}
