use anyhow::Result;
use rstest::rstest;

use super::users::validate_display_name;
use super::*;

#[rstest]
#[case::no_query(
    "postgresql://user:pass@db.example:5432/context",
    "postgresql://user:pass@db.example:5432/context"
)]
#[case::only_sslrootcert_system(
    "postgresql://user:pass@db.example:5432/context?sslrootcert=system",
    "postgresql://user:pass@db.example:5432/context"
)]
#[case::strips_trailing_sslrootcert_system(
    "postgresql://user:pass@db.example:5432/context?sslmode=verify-full&sslrootcert=system",
    "postgresql://user:pass@db.example:5432/context?sslmode=verify-full"
)]
#[case::strips_leading_sslrootcert_system(
    "postgresql://user:pass@db.example:5432/context?sslrootcert=system&connect_timeout=10",
    "postgresql://user:pass@db.example:5432/context?connect_timeout=10"
)]
#[case::preserves_custom_sslrootcert_path(
    "postgresql://user:pass@db.example:5432/context?sslmode=verify-full&sslrootcert=/etc/ssl/ca.pem",
    "postgresql://user:pass@db.example:5432/context?sslmode=verify-full&sslrootcert=/etc/ssl/ca.pem"
)]
#[case::drops_empty_query_segments(
    "postgresql://user:pass@db.example:5432/context?&&sslrootcert=system&&sslmode=require&",
    "postgresql://user:pass@db.example:5432/context?sslmode=require"
)]
#[case::unix_socket_peer_dsn(
    "postgresql://context@/context?host=/run/postgresql",
    "postgresql:///context?user=context&host=/run/postgresql"
)]
#[case::unix_socket_peer_dsn_strips_sslrootcert(
    "postgres://lifecontext_mcp@/context?host=/run/postgresql&sslrootcert=system",
    "postgres:///context?user=lifecontext_mcp&host=/run/postgresql"
)]
#[case::unix_socket_peer_dsn_encoded_host(
    "postgresql://alice@/context?host=%2Frun%2Fpostgresql",
    "postgresql:///context?user=alice&host=%2Frun%2Fpostgresql"
)]
#[case::non_socket_empty_host_untouched(
    "postgresql://context@/context",
    "postgresql://context@/context"
)]
fn normalize_database_url_cases(#[case] raw: &str, #[case] expected: &str) {
    assert_eq!(normalize_database_url(raw), expected);
}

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
#[case::rejects_postgres("postgres", false)]
#[case::rejects_context("context", false)]
#[case::rejects_mcp("lifecontext_mcp", false)]
#[case::rejects_user("lifecontext_user", false)]
#[case::rejects_vault("lifecontext_vault", false)]
#[case::rejects_app("lifecontext_app", false)]
#[case::rejects_public("public", false)]
#[case::rejects_space("space_family", false)]
#[case::rejects_pg("pg_stat", false)]
#[case::rejects_uppercase("Alice", false)]
fn validate_username_cases(#[case] raw: &str, #[case] valid: bool) {
    assert_eq!(validate_username(raw).is_ok(), valid);
}

#[test]
fn roles_sql_is_embedded_and_non_empty() {
    assert!(!ROLES_SQL.trim().is_empty());
    assert!(ROLES_SQL.contains("lifecontext_mcp"));
    assert!(ROLES_SQL.contains("lifecontext_user"));
    assert!(ROLES_SQL.contains("lifecontext_vault"));
}

#[test]
fn migrator_has_exact_one_to_one_up_and_down_pairs() {
    let up: Vec<(i64, &str)> = up_migrations()
        .map(|m| (m.version, m.description.as_ref()))
        .collect();
    let down: Vec<(i64, &str)> = MIGRATOR
        .iter()
        .filter(|m| m.migration_type.is_down_migration())
        .map(|m| (m.version, m.description.as_ref()))
        .collect();
    assert!(!up.is_empty(), "expected at least one forward migration");
    assert_eq!(
        up.len(),
        down.len(),
        "every forward migration must have a paired down migration"
    );
    for pair in up.windows(2) {
        assert!(
            pair[0].0 < pair[1].0,
            "migration versions must be strictly increasing and unique: {} vs {}",
            pair[0].0,
            pair[1].0
        );
    }
    assert_eq!(
        up, down,
        "every .up.sql migration must have a matching .down.sql with identical version and description"
    );
    assert_eq!(
        MIGRATOR.iter().count(),
        up.len() + down.len(),
        "no unpaired simple .sql migrations allowed"
    );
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
