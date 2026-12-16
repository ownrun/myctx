use lifecontext::{MergePersonalItemsPolicy, OwnershipCommand, UsersCommand};

use super::*;

#[test]
fn unified_cli_parses_all_server_users_and_ownership_subcommands() -> anyhow::Result<()> {
    for argv in [
        vec!["lifecontext", "serve"],
        vec!["lifecontext", "doctor"],
        vec!["lifecontext", "healthcheck"],
        vec![
            "lifecontext",
            "migrate",
            "--database-url",
            "postgres://context@localhost/context",
        ],
        vec![
            "lifecontext",
            "status",
            "--database-url",
            "postgres://context@localhost/context",
        ],
        vec![
            "lifecontext",
            "check",
            "--database-url",
            "postgres://context@localhost/context",
        ],
        vec![
            "lifecontext",
            "gc-blobs",
            "--database-url",
            "postgres://context@localhost/context",
        ],
        vec!["lifecontext", "users", "list", "--json"],
        vec!["lifecontext", "users", "add", "bob"],
        vec![
            "lifecontext",
            "users",
            "update",
            "bob",
            "--display-name",
            "Bob",
        ],
        vec!["lifecontext", "users", "disable", "bob"],
        vec!["lifecontext", "users", "enable", "bob"],
        vec!["lifecontext", "users", "revoke-sessions", "bob"],
        vec!["lifecontext", "users", "revoke-sessions", "--all"],
        vec![
            "lifecontext",
            "users",
            "invite",
            "bob",
            "--provider",
            "https://auth.example.com/auth/v1",
            "--email",
            "bob@example.com",
            "--circle",
            "family",
        ],
        vec!["lifecontext", "users", "identities", "bob", "--json"],
        vec![
            "lifecontext",
            "users",
            "link",
            "bob",
            "--issuer",
            "https://auth.example.com/auth/v1",
            "--sub",
            "sub-bob",
            "--email",
            "bob@example.com",
            "--email-verified",
        ],
        vec![
            "lifecontext",
            "users",
            "unlink",
            "bob",
            "--issuer",
            "https://auth.example.com/auth/v1",
            "--sub",
            "sub-bob",
        ],
        vec![
            "lifecontext",
            "users",
            "merge",
            "--from",
            "bob_old",
            "--into",
            "bob",
            "--personal-items",
            "archive",
            "--dry-run",
        ],
        vec!["lifecontext", "ownership", "orphans", "--json"],
        vec!["lifecontext", "ownership", "inspect", "bob", "--json"],
        vec![
            "lifecontext",
            "ownership",
            "transfer-circle",
            "family",
            "--to",
            "bob",
            "--dry-run",
        ],
        vec![
            "lifecontext",
            "ownership",
            "transfer-item",
            "01950000-0000-7000-8000-000000000001",
            "--to",
            "bob",
            "--dry-run",
        ],
    ] {
        assert!(
            Cli::try_parse_from(&argv).is_ok(),
            "expected CLI to parse {argv:?}"
        );
    }

    // Removed legacy commands & flags MUST be rejected.
    for bad_argv in [
        vec!["lifecontext", "bootstrap", "--username", "alice"],
        vec!["lifecontext", "revoke", "--all"],
        vec!["lifecontext", "users", "add", "bob", "--vault"],
        vec!["lifecontext", "users", "add", "bob", "--admin"],
        vec!["lifecontext", "users", "update", "bob", "--vault", "true"],
        vec!["lifecontext", "users", "update", "bob", "--admin", "true"],
        vec![
            "lifecontext",
            "users",
            "add",
            "bob",
            "--oidc-issuer",
            "https://id.example.com",
        ],
    ] {
        assert!(
            Cli::try_parse_from(&bad_argv).is_err(),
            "expected removed/invalid CLI args to fail: {bad_argv:?}"
        );
    }

    let parsed_inv = Cli::try_parse_from([
        "lifecontext",
        "users",
        "invite",
        "bob",
        "--provider",
        "https://auth.example.com/auth/v1",
        "--email",
        "bob@example.com",
        "--circle",
        "family",
        "--circle",
        "home",
        "--ttl-hours",
        "48",
    ])?;
    match parsed_inv.command {
        Command::Users(UsersArgs {
            command: UsersCommand::Invite(inv),
            ..
        }) => {
            assert_eq!(inv.user, "bob");
            assert_eq!(
                inv.provider.as_deref(),
                Some("https://auth.example.com/auth/v1")
            );
            assert_eq!(inv.email.as_deref(), Some("bob@example.com"));
            assert_eq!(inv.circles, vec!["family", "home"]);
            assert_eq!(inv.ttl_hours, 48);
        }
        _ => bail!("expected users invite"),
    }

    let parsed_merge = Cli::try_parse_from([
        "lifecontext",
        "users",
        "merge",
        "--from",
        "bob_old",
        "--into",
        "bob",
        "--personal-items",
        "archive",
        "--dry-run",
    ])?;
    match parsed_merge.command {
        Command::Users(UsersArgs {
            command: UsersCommand::Merge(m),
            ..
        }) => {
            assert_eq!(m.from, "bob_old");
            assert_eq!(m.into, "bob");
            assert_eq!(m.personal_items, MergePersonalItemsPolicy::Archive);
            assert!(m.dry_run);
        }
        _ => bail!("expected users merge"),
    }

    let parsed_own = Cli::try_parse_from([
        "lifecontext",
        "ownership",
        "transfer-circle",
        "family",
        "--to",
        "alice",
    ])?;
    match parsed_own.command {
        Command::Ownership(OwnershipArgs {
            command: OwnershipCommand::TransferCircle(tc),
            ..
        }) => {
            assert_eq!(tc.circle, "family");
            assert_eq!(tc.to, "alice");
            assert!(!tc.dry_run);
        }
        _ => bail!("expected ownership transfer-circle"),
    }
    Ok(())
}

#[test]
fn sync_sources_user_and_source_flags_conflict() {
    assert!(Cli::try_parse_from(["lifecontext", "sync-sources", "--user", "alice"]).is_ok());
    assert!(
        Cli::try_parse_from([
            "lifecontext",
            "sync-sources",
            "--source",
            "01950000-0000-7000-8000-000000000001"
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "lifecontext",
            "sync-sources",
            "--user",
            "alice",
            "--source",
            "01950000-0000-7000-8000-000000000001"
        ])
        .is_err()
    );
}

#[test]
fn upsert_source_cli_requires_password_stdin_and_defaults_to_manual() -> anyhow::Result<()> {
    let parsed = Cli::try_parse_from([
        "lifecontext",
        "upsert-source",
        "--user",
        "alice",
        "--name",
        "Personal Gmail",
        "--host",
        "imap.gmail.com",
        "--username",
        "alice@example.com",
        "--password-stdin",
        "--folder",
        "INBOX",
        "--folder",
        "Receipts",
        "--tag",
        "email",
        "--tag",
        "gmail",
    ])?;

    match parsed.command {
        Command::UpsertSource(args) => {
            assert_eq!(args.user, "alice");
            assert_eq!(args.port, 993);
            assert_eq!(args.tls_mode, "implicit");
            assert_eq!(args.sync_mode, "manual");
            assert!(args.password_stdin);
            assert!(args.save_attachments);
            assert!(!args.no_test);
            assert_eq!(args.folders, vec!["INBOX", "Receipts"]);
            assert_eq!(args.tags, vec!["email", "gmail"]);
        }
        _ => panic!("expected UpsertSource command"),
    }

    assert!(
        Cli::try_parse_from([
            "lifecontext",
            "upsert-source",
            "--user",
            "alice",
            "--name",
            "Gmail",
            "--host",
            "imap.gmail.com",
            "--username",
            "alice@example.com",
        ])
        .is_err()
    );

    assert!(
        Cli::try_parse_from([
            "lifecontext",
            "upsert-source",
            "--user",
            "alice",
            "--name",
            "Gmail",
            "--host",
            "imap.gmail.com",
            "--username",
            "alice@example.com",
            "--password",
            "secret",
        ])
        .is_err()
    );
    Ok(())
}

#[test]
fn roles_sql_and_revert_cli_parsing() -> Result<()> {
    let roles_cmd = Cli::try_parse_from(["lifecontext", "roles-sql"])?;
    assert!(matches!(roles_cmd.command, Command::RolesSql));

    let rev_default = Cli::try_parse_from(["lifecontext", "revert", "--dry-run"])?;
    match rev_default.command {
        Command::Revert(args) => {
            assert_eq!(args.steps, None);
            assert_eq!(args.to, None);
            assert!(args.dry_run);
            assert!(!args.yes);
        }
        _ => panic!("expected Revert command"),
    }

    let rev_to = Cli::try_parse_from(["lifecontext", "revert", "--to", "20261214000003", "--yes"])?;
    match rev_to.command {
        Command::Revert(args) => {
            assert_eq!(args.to, Some(20261214000003));
            assert!(args.yes);
        }
        _ => panic!("expected Revert command"),
    }

    assert!(
        Cli::try_parse_from([
            "lifecontext",
            "revert",
            "--steps",
            "1",
            "--to",
            "20261214000003",
        ])
        .is_err()
    );
    Ok(())
}

#[test]
fn phase1_s3_blob_cli_subcommands_parse_and_validate_flags() -> anyhow::Result<()> {
    for argv in [
        vec!["lifecontext", "keys", "--store", "myb2", "init"],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "myb2",
            "init",
            "--identity",
            "/tmp/id.key",
        ],
        vec!["lifecontext", "keys", "--store", "myb2", "rewrap", "--all"],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "myb2",
            "rewrap",
            "--gen",
            "1",
            "--identity",
            "/tmp/recovery.key",
        ],
        vec!["lifecontext", "verify-blobs", "--store", "myb2", "--all"],
        vec![
            "lifecontext",
            "verify-blobs",
            "--store",
            "myb2",
            "--sample",
            "25",
            "--headers-only",
            "--forbid-gen",
            "1",
        ],
        vec![
            "lifecontext",
            "recover-blob",
            "--key-file",
            "/tmp/gen-1.age",
            "--identity",
            "/tmp/recovery.key",
            "--store-id",
            "01950a1b-0000-7000-8000-000000000001",
            "--blob-id",
            "01950a1b-0000-7000-8000-000000000002",
            "--input",
            "/tmp/blob.lcb2",
            "--output",
            "/tmp/out.bin",
        ],
        vec![
            "lifecontext",
            "recover-blob",
            "--gen-file",
            "/tmp/gen-1.age",
            "--identity",
            "/tmp/recovery.key",
            "--store-id",
            "01950a1b-0000-7000-8000-000000000001",
            "--blob-id",
            "01950a1b-0000-7000-8000-000000000002",
            "--input",
            "/tmp/blob.lcb2",
            "--output",
            "/tmp/out.bin",
        ],
    ] {
        assert!(
            Cli::try_parse_from(&argv).is_ok(),
            "expected CLI to parse {argv:?}"
        );
    }

    // `keys rewrap` requires exactly one of `--gen` or `--all`
    assert!(Cli::try_parse_from(["lifecontext", "keys", "--store", "myb2", "rewrap"]).is_err());
    assert!(
        Cli::try_parse_from([
            "lifecontext",
            "keys",
            "--store",
            "myb2",
            "rewrap",
            "--gen",
            "1",
            "--all"
        ])
        .is_err()
    );
    // `verify-blobs` rejects conflicting `--sample` + `--all`
    assert!(
        Cli::try_parse_from([
            "lifecontext",
            "verify-blobs",
            "--store",
            "myb2",
            "--sample",
            "10",
            "--all"
        ])
        .is_err()
    );
    Ok(())
}

#[test]
fn phase3_s3_ops_cli_subcommands_parse_and_enforce_mutual_exclusion() -> anyhow::Result<()> {
    for argv in [
        // keys rotate-gen
        vec![
            "lifecontext",
            "keys",
            "--store",
            "myb2",
            "rotate-gen",
            "--init-only",
        ],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "myb2",
            "rotate-gen",
            "--init-only",
            "--identity",
            "/tmp/id.key",
        ],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "myb2",
            "rotate-gen",
            "--from",
            "1",
            "--to",
            "2",
            "--concurrency",
            "8",
            "--dry-run",
            "--database-url",
            "postgres://context@localhost/context",
        ],
        // keys drain-uploads
        vec![
            "lifecontext",
            "keys",
            "--store",
            "myb2",
            "drain-uploads",
            "--gen",
            "1",
        ],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "myb2",
            "drain-uploads",
            "--all-gens",
            "--database-url",
            "postgres://context@localhost/context",
        ],
        // gc-blobs
        vec!["lifecontext", "gc-blobs"],
        vec![
            "lifecontext",
            "gc-blobs",
            "--store",
            "myb2",
            "--grace-hours",
            "0",
            "--allow-short-grace",
            "--dry-run",
        ],
        vec![
            "lifecontext",
            "gc-blobs",
            "--all-stores",
            "--grace-hours",
            "48",
        ],
        // migrate-blobs
        vec![
            "lifecontext",
            "migrate-blobs",
            "--from",
            "local",
            "--to",
            "myb2",
            "--dry-run",
            "--verify",
            "--concurrency",
            "4",
        ],
        // s3-qualify
        vec!["lifecontext", "s3-qualify", "--store", "myb2"],
        vec![
            "lifecontext",
            "s3-qualify",
            "--store",
            "myb2",
            "--prefix",
            "custom-probe",
        ],
        // verify-blobs --all-stores
        vec![
            "lifecontext",
            "verify-blobs",
            "--all-stores",
            "--headers-only",
            "--forbid-gen",
            "1",
        ],
        // recover-blob --store (direct S3 streaming)
        vec![
            "lifecontext",
            "recover-blob",
            "--store",
            "myb2",
            "--blob-id",
            "01950a1b-0000-7000-8000-000000000002",
            "--output",
            "/tmp/out.bin",
        ],
        vec![
            "lifecontext",
            "recover-blob",
            "--store",
            "myb2",
            "--blob-id",
            "01950a1b-0000-7000-8000-000000000002",
            "--identity",
            "/tmp/recovery.key",
            "--output",
            "/tmp/out.bin",
        ],
    ] {
        assert!(
            Cli::try_parse_from(&argv).is_ok(),
            "expected CLI to parse {argv:?}"
        );
    }

    // Invalid / conflicting combinations MUST fail
    for bad in [
        // rotate-gen requires either --init-only or --from+--to
        vec!["lifecontext", "keys", "--store", "myb2", "rotate-gen"],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "myb2",
            "rotate-gen",
            "--from",
            "1",
        ],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "myb2",
            "rotate-gen",
            "--to",
            "2",
        ],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "myb2",
            "rotate-gen",
            "--init-only",
            "--from",
            "1",
            "--to",
            "2",
        ],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "myb2",
            "rotate-gen",
            "--init-only",
            "--database-url",
            "postgres://context@localhost/context",
        ],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "myb2",
            "rotate-gen",
            "--from",
            "1",
            "--to",
            "2",
            "--identity",
            "/tmp/id.key",
        ],
        // drain-uploads requires exactly one of --gen or --all-gens
        vec!["lifecontext", "keys", "--store", "myb2", "drain-uploads"],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "myb2",
            "drain-uploads",
            "--gen",
            "1",
            "--all-gens",
        ],
        // gc-blobs rejects --store + --all-stores together
        vec!["lifecontext", "gc-blobs", "--store", "myb2", "--all-stores"],
        // verify-blobs requires exactly one of --store or --all-stores
        vec!["lifecontext", "verify-blobs"],
        vec![
            "lifecontext",
            "verify-blobs",
            "--store",
            "myb2",
            "--all-stores",
        ],
        // recover-blob rejects missing source or mixed --store + offline flags
        vec![
            "lifecontext",
            "recover-blob",
            "--blob-id",
            "01950a1b-0000-7000-8000-000000000002",
            "--output",
            "/tmp/out.bin",
        ],
        vec![
            "lifecontext",
            "recover-blob",
            "--store",
            "myb2",
            "--key-file",
            "/tmp/gen-1.age",
            "--blob-id",
            "01950a1b-0000-7000-8000-000000000002",
            "--output",
            "/tmp/out.bin",
        ],
        vec![
            "lifecontext",
            "recover-blob",
            "--store",
            "myb2",
            "--input",
            "/tmp/blob.lcb2",
            "--blob-id",
            "01950a1b-0000-7000-8000-000000000002",
            "--output",
            "/tmp/out.bin",
        ],
        vec![
            "lifecontext",
            "recover-blob",
            "--key-file",
            "/tmp/gen-1.age",
            "--blob-id",
            "01950a1b-0000-7000-8000-000000000002",
            "--output",
            "/tmp/out.bin",
        ],
    ] {
        assert!(
            Cli::try_parse_from(&bad).is_err(),
            "expected CLI to reject invalid flags {bad:?}"
        );
    }
    Ok(())
}

#[test]
fn rfc0008_local_encrypted_cli_subcommands_parse_and_enforce_conflicts() -> anyhow::Result<()> {
    for argv in [
        vec![
            "lifecontext",
            "keys",
            "--store",
            "local_enc",
            "init",
            "--recover-existing",
            "--identity",
            "/tmp/id.key",
        ],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "local_enc",
            "inspect",
            "--gen",
            "1",
            "--identity",
            "/tmp/id.key",
        ],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "local_enc",
            "inspect",
            "--identity",
            "/tmp/id.key",
        ],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "local_enc",
            "rewrap",
            "--all",
            "--identity",
            "/tmp/old.key",
            "--verify-identity",
            "/tmp/new.key",
        ],
        vec![
            "lifecontext",
            "migrate-blobs",
            "--from",
            "local",
            "--to",
            "local_enc",
            "--no-verify",
        ],
        vec!["lifecontext", "local-qualify", "--store", "local_enc"],
        vec!["lifecontext", "backup-manifest"],
        vec![
            "lifecontext",
            "backup-manifest",
            "--config",
            "/etc/lifecontext/config.toml",
        ],
        vec![
            "lifecontext",
            "backup-manifest",
            "--config",
            "/etc/lifecontext/config.toml",
            "--null",
        ],
        vec![
            "lifecontext",
            "backup-manifest",
            "--config",
            "/etc/lifecontext/config.toml",
            "--restic-excludes-null",
        ],
    ] {
        assert!(
            Cli::try_parse_from(&argv).is_ok(),
            "expected CLI to parse {argv:?}"
        );
    }

    for bad in [
        vec![
            "lifecontext",
            "backup-manifest",
            "--null",
            "--restic-excludes-null",
        ],
        // --recover-existing requires --identity and conflicts with --force
        vec![
            "lifecontext",
            "keys",
            "--store",
            "local_enc",
            "init",
            "--recover-existing",
        ],
        vec![
            "lifecontext",
            "keys",
            "--store",
            "local_enc",
            "init",
            "--recover-existing",
            "--identity",
            "/tmp/id.key",
            "--force",
        ],
        // inspect requires --identity
        vec![
            "lifecontext",
            "keys",
            "--store",
            "local_enc",
            "inspect",
            "--gen",
            "1",
        ],
        // rewrap --verify-identity conflicts with --skip-roundtrip-check
        vec![
            "lifecontext",
            "keys",
            "--store",
            "local_enc",
            "rewrap",
            "--all",
            "--verify-identity",
            "/tmp/new.key",
            "--skip-roundtrip-check",
        ],
        // migrate-blobs --verify conflicts with --no-verify
        vec![
            "lifecontext",
            "migrate-blobs",
            "--from",
            "local",
            "--to",
            "local_enc",
            "--verify",
            "--no-verify",
        ],
    ] {
        assert!(
            Cli::try_parse_from(&bad).is_err(),
            "expected CLI to reject invalid flags {bad:?}"
        );
    }
    Ok(())
}

#[test]
fn gc_blobs_report_has_failures_detects_tmp_orphan_failures() -> anyhow::Result<()> {
    use lifecontext::files::{GcStats, StoreGcReport};
    use lifecontext_blobs::TmpSweepStats;

    let clean = GcBlobsReport {
        dry_run: false,
        grace_period_secs: 86400,
        stores: vec![StoreGcReport {
            store: StoreName::parse_strict("local_enc")?,
            store_type: "local_encrypted".to_string(),
            dry_run: false,
            scanned: 2,
            referenced: 2,
            skipped_grace: 0,
            eligible: 0,
            would_delete: 0,
            would_free_bytes: 0,
            deleted: 0,
            freed_bytes: 0,
            failed: 0,
            tmp_orphans: Some(TmpSweepStats {
                scanned: 1,
                skipped_grace: 0,
                eligible: 1,
                would_delete: 0,
                would_free_bytes: 0,
                deleted: 1,
                freed_bytes: 16,
                failed: 0,
            }),
        }],
        totals: GcStats::default(),
    };
    assert!(!gc_blobs_report_has_failures(&clean));

    let mut tmp_failed_only = clean.clone();
    tmp_failed_only.stores[0].tmp_orphans = Some(TmpSweepStats {
        scanned: 1,
        skipped_grace: 0,
        eligible: 1,
        would_delete: 0,
        would_free_bytes: 0,
        deleted: 0,
        freed_bytes: 0,
        failed: 1,
    });
    assert!(gc_blobs_report_has_failures(&tmp_failed_only));

    let mut blob_failed = clean;
    blob_failed.totals.failed = 1;
    assert!(gc_blobs_report_has_failures(&blob_failed));
    Ok(())
}
