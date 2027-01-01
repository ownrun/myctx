use anyhow::Result;

use crate::database::plan_revert;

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
    assert_eq!(plan_revert(&[], None, Some(0))?, (0, Vec::new()));

    assert!(plan_revert(&applied, Some(0), None).is_err());
    assert!(plan_revert(&applied, None, Some(-1)).is_err());
    assert!(plan_revert(&applied, None, Some(999)).is_err());
    assert!(plan_revert(&[], None, Some(999)).is_err());
    assert!(plan_revert(&applied, Some(1), Some(101)).is_err());
    Ok(())
}
