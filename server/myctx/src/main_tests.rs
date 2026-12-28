use myctx_admin::users::{MergePersonalDocumentsPolicy, OwnershipCommand, UsersCommand};

use super::*;

/// A signal in the middle of a pass must not cut it off.
#[tokio::test]
async fn gc_finishes_its_pass_before_it_stops() -> anyhow::Result<()> {
    let started = Arc::new(Notify::new());
    let finished = std::sync::atomic::AtomicU8::new(0);
    let pass = async || {
        started.notify_one();
        tokio::time::sleep(Duration::from_millis(100)).await;
        finished.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    };
    repeat_daily(pass, started.clone().notified_owned()).await?;
    assert_eq!(finished.into_inner(), 1);
    Ok(())
}

#[tokio::test]
async fn a_job_that_stops_ends_the_server() -> anyhow::Result<()> {
    let mut jobs = JoinSet::new();
    let quiet = until_stopped(std::future::pending(), &mut jobs);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), quiet)
            .await
            .is_err(),
        "a server without jobs must keep running"
    );
    until_stopped(std::future::ready(()), &mut jobs).await?;
    jobs.spawn(async {});
    let stopped = until_stopped(std::future::pending(), &mut jobs).await;
    assert!(stopped.is_err());
    Ok(())
}

#[test]
fn unified_cli_parses_all_server_users_and_ownership_subcommands() -> anyhow::Result<()> {
    [
        vec!["myctx", "serve"],
        vec!["myctx", "serve", "--with-worker"],
        vec!["myctx", "worker"],
        vec!["myctx", "doctor"],
        vec!["myctx", "healthcheck"],
        vec![
            "myctx",
            "migrate",
            "--database-url",
            "postgres://context@localhost/context",
            "--secrets-key-file",
            "/run/secrets/secrets_key",
        ],
        vec![
            "myctx",
            "db",
            "bootstrap",
            "--host",
            "db",
            "--secrets-key-file",
            "/run/secrets/secrets_key",
        ],
        vec![
            "myctx",
            "status",
            "--database-url",
            "postgres://context@localhost/context",
        ],
        vec![
            "myctx",
            "check",
            "--database-url",
            "postgres://context@localhost/context",
        ],
        vec![
            "myctx",
            "gc-blobs",
            "--database-url",
            "postgres://context@localhost/context",
        ],
        vec!["myctx", "users", "list", "--json"],
        vec!["myctx", "users", "add", "bob"],
        vec!["myctx", "users", "update", "bob", "--display-name", "Bob"],
        vec!["myctx", "users", "disable", "bob"],
        vec!["myctx", "users", "enable", "bob"],
        vec!["myctx", "users", "revoke-sessions", "bob"],
        vec!["myctx", "users", "revoke-sessions", "--all"],
        vec![
            "myctx",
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
        vec!["myctx", "users", "identities", "bob", "--json"],
        vec![
            "myctx",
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
            "myctx",
            "users",
            "unlink",
            "bob",
            "--issuer",
            "https://auth.example.com/auth/v1",
            "--sub",
            "sub-bob",
        ],
        vec![
            "myctx",
            "users",
            "merge",
            "--from",
            "bob_old",
            "--into",
            "bob",
            "--personal-documents",
            "archive",
            "--dry-run",
        ],
        vec!["myctx", "ownership", "orphans", "--json"],
        vec!["myctx", "ownership", "inspect", "bob", "--json"],
        vec![
            "myctx",
            "ownership",
            "transfer-circle",
            "family",
            "--to",
            "bob",
            "--dry-run",
        ],
        vec![
            "myctx",
            "ownership",
            "transfer-document",
            "01950000-0000-7000-8000-000000000001",
            "--to",
            "bob",
            "--dry-run",
        ],
    ]
    .into_iter()
    .for_each(|argv| {
        assert!(
            Cli::try_parse_from(&argv).is_ok(),
            "expected CLI to parse {argv:?}"
        );
    });

    // Removed legacy commands & flags MUST be rejected.
    [
        vec!["myctx", "bootstrap", "--username", "alice"],
        vec!["myctx", "revoke", "--all"],
        vec!["myctx", "users", "add", "bob", "--vault"],
        vec!["myctx", "users", "add", "bob", "--admin"],
        vec!["myctx", "users", "update", "bob", "--vault", "true"],
        vec!["myctx", "users", "update", "bob", "--admin", "true"],
        vec![
            "myctx",
            "users",
            "add",
            "bob",
            "--oidc-issuer",
            "https://id.example.com",
        ],
    ]
    .into_iter()
    .for_each(|bad_argv| {
        assert!(
            Cli::try_parse_from(&bad_argv).is_err(),
            "expected removed/invalid CLI args to fail: {bad_argv:?}"
        );
    });

    let parsed_inv = Cli::try_parse_from([
        "myctx",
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
        _ => anyhow::bail!("expected users invite"),
    }

    let parsed_merge = Cli::try_parse_from([
        "myctx",
        "users",
        "merge",
        "--from",
        "bob_old",
        "--into",
        "bob",
        "--personal-documents",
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
            assert_eq!(m.personal_documents, MergePersonalDocumentsPolicy::Archive);
            assert!(m.dry_run);
        }
        _ => anyhow::bail!("expected users merge"),
    }

    let parsed_own = Cli::try_parse_from([
        "myctx",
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
        _ => anyhow::bail!("expected ownership transfer-circle"),
    }
    Ok(())
}

#[test]
fn sync_sources_user_and_source_flags_conflict() {
    assert!(Cli::try_parse_from(["myctx", "sync-sources", "--user", "alice"]).is_ok());
    assert!(
        Cli::try_parse_from([
            "myctx",
            "sync-sources",
            "--source",
            "01950000-0000-7000-8000-000000000001"
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "myctx",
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
        "myctx",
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
        _ => anyhow::bail!("expected UpsertSource command"),
    }

    assert!(
        Cli::try_parse_from([
            "myctx",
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
            "myctx",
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
fn database_commands_are_grouped_and_legacy_forms_still_parse() -> Result<()> {
    use clap::CommandFactory;

    let mut root = Cli::command();
    root.clone().debug_assert();
    let help = root.render_help().to_string();
    let group = root.find_subcommand_mut("db").context("missing db group")?;
    let db_help = group.render_help().to_string();
    let listed = |text: &str, name: &str| {
        text.lines()
            .any(|line| line.split_whitespace().next() == Some(name))
    };
    assert!(listed(&help, "db"));
    [
        "bootstrap",
        "migrate",
        "revert",
        "setup-sql",
        "status",
        "check",
    ]
    .into_iter()
    .try_for_each(|name| {
        assert!(!listed(&help, name), "{name} leaked into root help");
        assert!(listed(&db_help, name), "{name} missing from db help");
        let mut args = vec![name];
        if name == "bootstrap" {
            args.extend(["--host", "postgres.example"]);
        } else if name == "revert" {
            args.push("--dry-run");
        }
        let grouped = Cli::try_parse_from(["myctx", "db"].into_iter().chain(args.iter().copied()))?;
        let legacy = Cli::try_parse_from(std::iter::once("myctx").chain(args))?;
        let (Command::Db(new), Command::LegacyDb(old)) = (grouped.command, legacy.command) else {
            anyhow::bail!("unexpected command for {name}");
        };
        assert_eq!(std::mem::discriminant(&new), std::mem::discriminant(&old));
        anyhow::Ok(())
    })?;
    assert!(Cli::try_parse_from(["myctx", "db"]).is_err());
    assert!(Cli::try_parse_from(["myctx", "db", "serve"]).is_err());
    Ok(())
}

#[test]
fn setup_sql_and_revert_cli_parsing() -> Result<()> {
    // Guides of older versions use the old name.
    ["setup-sql", "roles-sql"].iter().try_for_each(|name| {
        let setup = Cli::try_parse_from(["myctx", "db", name])?;
        assert!(matches!(setup.command, Command::Db(DbCommand::SetupSql)));
        anyhow::Ok(())
    })?;

    let rev_default = Cli::try_parse_from(["myctx", "db", "revert", "--dry-run"])?;
    match rev_default.command {
        Command::Db(DbCommand::Revert(args)) => {
            assert_eq!(args.steps, None);
            assert_eq!(args.to, None);
            assert!(args.dry_run);
            assert!(!args.yes);
        }
        _ => anyhow::bail!("expected Revert command"),
    }

    let rev_to = Cli::try_parse_from(["myctx", "db", "revert", "--to", "20261214000003", "--yes"])?;
    match rev_to.command {
        Command::Db(DbCommand::Revert(args)) => {
            assert_eq!(args.to, Some(20261214000003));
            assert!(args.yes);
        }
        _ => anyhow::bail!("expected Revert command"),
    }

    assert!(
        Cli::try_parse_from([
            "myctx",
            "db",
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
    [
        vec!["myctx", "keys", "--store", "myb2", "init"],
        vec![
            "myctx",
            "keys",
            "--store",
            "myb2",
            "init",
            "--identity",
            "/tmp/id.key",
        ],
        vec!["myctx", "keys", "--store", "myb2", "rewrap", "--all"],
        vec![
            "myctx",
            "keys",
            "--store",
            "myb2",
            "rewrap",
            "--gen",
            "1",
            "--identity",
            "/tmp/recovery.key",
        ],
        vec!["myctx", "verify-blobs", "--store", "myb2", "--all"],
        vec![
            "myctx",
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
            "myctx",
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
            "myctx",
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
    ]
    .into_iter()
    .for_each(|argv| {
        assert!(
            Cli::try_parse_from(&argv).is_ok(),
            "expected CLI to parse {argv:?}"
        );
    });

    // `keys rewrap` requires exactly one of `--gen` or `--all`
    assert!(Cli::try_parse_from(["myctx", "keys", "--store", "myb2", "rewrap"]).is_err());
    assert!(
        Cli::try_parse_from([
            "myctx", "keys", "--store", "myb2", "rewrap", "--gen", "1", "--all"
        ])
        .is_err()
    );
    // `verify-blobs` rejects conflicting `--sample` + `--all`
    assert!(
        Cli::try_parse_from([
            "myctx",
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
    [
        // keys rotate-gen
        vec![
            "myctx",
            "keys",
            "--store",
            "myb2",
            "rotate-gen",
            "--init-only",
        ],
        vec![
            "myctx",
            "keys",
            "--store",
            "myb2",
            "rotate-gen",
            "--init-only",
            "--identity",
            "/tmp/id.key",
        ],
        vec![
            "myctx",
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
            "myctx",
            "keys",
            "--store",
            "myb2",
            "drain-uploads",
            "--gen",
            "1",
        ],
        vec![
            "myctx",
            "keys",
            "--store",
            "myb2",
            "drain-uploads",
            "--all-gens",
            "--database-url",
            "postgres://context@localhost/context",
        ],
        // gc
        vec!["myctx", "gc"],
        vec!["myctx", "gc", "--daily"],
        vec!["myctx", "gc", "--daily", "--only", "trash"],
        vec!["myctx", "gc", "--only", "contents", "--store", "myb2"],
        vec!["myctx", "gc", "--dry-run", "--grace-hours", "48"],
        // gc-blobs
        vec!["myctx", "gc-blobs"],
        vec![
            "myctx",
            "gc-blobs",
            "--store",
            "myb2",
            "--grace-hours",
            "0",
            "--allow-short-grace",
            "--dry-run",
        ],
        vec!["myctx", "gc-blobs", "--all-stores", "--grace-hours", "48"],
        // migrate-blobs
        vec![
            "myctx",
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
        vec!["myctx", "s3-qualify", "--store", "myb2"],
        vec![
            "myctx",
            "s3-qualify",
            "--store",
            "myb2",
            "--prefix",
            "custom-probe",
        ],
        // verify-blobs --all-stores
        vec![
            "myctx",
            "verify-blobs",
            "--all-stores",
            "--headers-only",
            "--forbid-gen",
            "1",
        ],
        // recover-blob --store (direct S3 streaming)
        vec![
            "myctx",
            "recover-blob",
            "--store",
            "myb2",
            "--blob-id",
            "01950a1b-0000-7000-8000-000000000002",
            "--output",
            "/tmp/out.bin",
        ],
        vec![
            "myctx",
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
    ]
    .into_iter()
    .for_each(|argv| {
        assert!(
            Cli::try_parse_from(&argv).is_ok(),
            "expected CLI to parse {argv:?}"
        );
    });

    // Invalid / conflicting combinations MUST fail
    [
        // rotate-gen requires either --init-only or --from+--to
        vec!["myctx", "keys", "--store", "myb2", "rotate-gen"],
        vec![
            "myctx",
            "keys",
            "--store",
            "myb2",
            "rotate-gen",
            "--from",
            "1",
        ],
        vec![
            "myctx",
            "keys",
            "--store",
            "myb2",
            "rotate-gen",
            "--to",
            "2",
        ],
        vec![
            "myctx",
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
            "myctx",
            "keys",
            "--store",
            "myb2",
            "rotate-gen",
            "--init-only",
            "--database-url",
            "postgres://context@localhost/context",
        ],
        vec![
            "myctx",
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
        vec!["myctx", "keys", "--store", "myb2", "drain-uploads"],
        vec![
            "myctx",
            "keys",
            "--store",
            "myb2",
            "drain-uploads",
            "--gen",
            "1",
            "--all-gens",
        ],
        vec!["myctx", "gc", "--daily", "--dry-run"],
        vec![
            "myctx",
            "gc",
            "--daily",
            "--grace-hours",
            "0",
            "--allow-short-grace",
        ],
        // gc-blobs rejects --store + --all-stores together
        vec!["myctx", "gc-blobs", "--store", "myb2", "--all-stores"],
        // verify-blobs requires exactly one of --store or --all-stores
        vec!["myctx", "verify-blobs"],
        vec!["myctx", "verify-blobs", "--store", "myb2", "--all-stores"],
        // recover-blob rejects missing source or mixed --store + offline flags
        vec![
            "myctx",
            "recover-blob",
            "--blob-id",
            "01950a1b-0000-7000-8000-000000000002",
            "--output",
            "/tmp/out.bin",
        ],
        vec![
            "myctx",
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
            "myctx",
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
            "myctx",
            "recover-blob",
            "--key-file",
            "/tmp/gen-1.age",
            "--blob-id",
            "01950a1b-0000-7000-8000-000000000002",
            "--output",
            "/tmp/out.bin",
        ],
    ]
    .into_iter()
    .for_each(|bad| {
        assert!(
            Cli::try_parse_from(&bad).is_err(),
            "expected CLI to reject invalid flags {bad:?}"
        );
    });
    Ok(())
}

#[test]
fn rfc0008_local_encrypted_cli_subcommands_parse_and_enforce_conflicts() -> anyhow::Result<()> {
    [
        vec![
            "myctx",
            "keys",
            "--store",
            "local_enc",
            "init",
            "--recover-existing",
            "--identity",
            "/tmp/id.key",
        ],
        vec![
            "myctx",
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
            "myctx",
            "keys",
            "--store",
            "local_enc",
            "inspect",
            "--identity",
            "/tmp/id.key",
        ],
        vec![
            "myctx",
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
            "myctx",
            "migrate-blobs",
            "--from",
            "local",
            "--to",
            "local_enc",
            "--no-verify",
        ],
        vec!["myctx", "local-qualify", "--store", "local_enc"],
        vec!["myctx", "backup-manifest"],
        vec![
            "myctx",
            "backup-manifest",
            "--config",
            "/etc/myctx/config.toml",
        ],
        vec![
            "myctx",
            "backup-manifest",
            "--config",
            "/etc/myctx/config.toml",
            "--null",
        ],
        vec![
            "myctx",
            "backup-manifest",
            "--config",
            "/etc/myctx/config.toml",
            "--restic-excludes-null",
        ],
    ]
    .into_iter()
    .for_each(|argv| {
        assert!(
            Cli::try_parse_from(&argv).is_ok(),
            "expected CLI to parse {argv:?}"
        );
    });

    [
        vec![
            "myctx",
            "backup-manifest",
            "--null",
            "--restic-excludes-null",
        ],
        // --recover-existing requires --identity and conflicts with --force
        vec![
            "myctx",
            "keys",
            "--store",
            "local_enc",
            "init",
            "--recover-existing",
        ],
        vec![
            "myctx",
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
            "myctx",
            "keys",
            "--store",
            "local_enc",
            "inspect",
            "--gen",
            "1",
        ],
        // rewrap --verify-identity conflicts with --skip-roundtrip-check
        vec![
            "myctx",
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
            "myctx",
            "migrate-blobs",
            "--from",
            "local",
            "--to",
            "local_enc",
            "--verify",
            "--no-verify",
        ],
    ]
    .into_iter()
    .for_each(|bad| {
        assert!(
            Cli::try_parse_from(&bad).is_err(),
            "expected CLI to reject invalid flags {bad:?}"
        );
    });
    Ok(())
}

#[test]
fn gc_blobs_report_has_failures_detects_tmp_orphan_failures() -> anyhow::Result<()> {
    use myctx_admin::blobs::{GcStats, StoreGcReport};
    use myctx_blobs::TmpSweepStats;

    let clean = GcBlobsReport {
        dry_run: false,
        grace_period_secs: 86400,
        stores: vec![StoreGcReport {
            store: StoreName::parse_strict("local_enc")?,
            store_type: myctx_types::StoreKind::LocalEncrypted,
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

#[tokio::test]
async fn database_wait_is_explicit_and_bounded() -> Result<()> {
    use std::cell::Cell;

    let attempts = Cell::new(0);
    let connect = || {
        let attempt = attempts.get() + 1;
        attempts.set(attempt);
        std::future::ready(if attempt == 1 {
            Err(anyhow::anyhow!("not ready"))
        } else {
            Ok(())
        })
    };
    let Command::Serve(defaults) = Cli::try_parse_from(["myctx", "serve"])?.command else {
        anyhow::bail!("unexpected command")
    };
    assert!(defaults.startup.wait_for_database(connect).await.is_err());
    assert_eq!(attempts.get(), 1);
    attempts.set(0);
    let Command::Worker(startup) =
        Cli::try_parse_from(["myctx", "worker", "--wait-for-db-secs", "30"])?.command
    else {
        anyhow::bail!("unexpected command")
    };
    startup.wait_for_database(connect).await?;
    assert_eq!(attempts.get(), 2);
    assert!(Cli::try_parse_from(["myctx", "serve", "--wait-for-db-secs", "3601"]).is_err());
    Ok(())
}
