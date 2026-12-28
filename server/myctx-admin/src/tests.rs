use anyhow::Result;
use rstest::rstest;

use super::database::plan_revert;
use super::users::{validate_display_name, validate_username};

#[test]
fn validate_display_name_rejects_control_chars() -> Result<()> {
    assert_eq!(validate_display_name("  Alice Smith  ")?, "Alice Smith");
    assert!(validate_display_name("Alice\nBob").is_err());
    assert!(validate_display_name("Alice\0").is_err());
    assert!(validate_display_name("Alice\x1b[31m").is_err());
    Ok(())
}

#[rstest]
#[case::valid("alice", true)]
#[case::valid_digits("kid_1", true)]
#[case::like_a_database_role("postgres", true)]
#[case::rejects_uppercase("Alice", false)]
fn validate_username_cases(#[case] raw: &str, #[case] valid: bool) {
    assert_eq!(validate_username(raw).is_ok(), valid);
}

#[test]
fn plan_revert_calculates_target_and_validates_inputs() -> Result<()> {
    let applied = vec![101, 102, 103];

    assert_eq!(plan_revert(&applied, None, None)?, (102, vec![103]));
    assert_eq!(plan_revert(&applied, Some(2), None)?, (101, vec![103, 102]));
    assert_eq!(
        plan_revert(&applied, Some(3), None)?,
        (0, vec![103, 102, 101])
    );
    assert_eq!(
        plan_revert(&applied, Some(99), None)?,
        (0, vec![103, 102, 101])
    );
    assert_eq!(
        plan_revert(&applied, None, Some(101))?,
        (101, vec![103, 102])
    );
    assert_eq!(plan_revert(&applied, None, Some(103))?, (103, Vec::new()));
    assert_eq!(
        plan_revert(&applied, None, Some(0))?,
        (0, vec![103, 102, 101])
    );
    assert_eq!(plan_revert(&[], None, None)?, (0, Vec::new()));

    assert!(plan_revert(&applied, Some(0), None).is_err());
    assert!(plan_revert(&applied, None, Some(-1)).is_err());
    assert!(plan_revert(&applied, None, Some(999)).is_err());
    assert!(plan_revert(&applied, Some(1), Some(101)).is_err());
    Ok(())
}
