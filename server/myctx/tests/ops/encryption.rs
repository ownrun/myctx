use anyhow::{Context as _, Result};
use myctx::store::secrets::{SecretCipher, check_encryption, encrypt_existing};
use myctx::validated::DocumentUuid;
use myctx_test_support::fixtures::TestServer;
use serde_json::{Value, json};
use sqlx::{Executor as _, PgPool};
use uuid::Uuid;

// Everything that converting the values must leave alone.
const UNCHANGED: &str = "SELECT jsonb_build_object(
    'secrets', (SELECT jsonb_agg(to_jsonb(s) - 'data' ORDER BY document_id) FROM vault.secrets s),
    'versions', (SELECT jsonb_agg(to_jsonb(v) - 'data' ORDER BY id) FROM vault.secret_versions v),
    'approvals', (SELECT jsonb_agg(to_jsonb(a)) FROM vault.secret_approvals a),
    'audit', (SELECT count(*) FROM context.audit_log))";

async fn stored(pool: &PgPool, document: Uuid) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar(
        "SELECT data FROM vault.secrets WHERE document_id = $1
         UNION ALL (SELECT data FROM vault.secret_versions WHERE document_id = $1 ORDER BY version)",
    )
    .bind(document)
    .fetch_all(pool)
    .await?)
}

/// Values from before encryption are converted without a new version or a lost approval.
pub async fn existing_secrets(env: &TestServer) -> Result<()> {
    let owner = myctx::connect(&env.context_url).await?;
    let cipher = SecretCipher::from_config(&env.config)?;
    check_encryption(&owner, Some(&cipher)).await?;

    let mut config = (*env.config).clone();
    config.secrets.secrets_key = None;
    config.server.allow_secrets = true;
    let missing = myctx::check_secret_key(&config, &owner).await;
    assert!(missing.is_err_and(|e| e.to_string().contains("MYCTX_SECRETS_KEY_FILE")));
    config.server.allow_secrets = false;
    myctx::check_secret_key(&config, &owner).await?;

    let mut tx = env.ephemeral_admin_pool.begin().await?;
    // Bring back the state after the migration of a database with readable values.
    tx.execute(
        "CREATE TEMP TABLE rules ON COMMIT DROP AS
           SELECT conrelid::regclass::text AS tab, conname, pg_get_constraintdef(oid) AS def
           FROM pg_constraint WHERE conname IN ('secrets_encrypted','secret_versions_encrypted');
         ALTER TABLE vault.secrets DROP CONSTRAINT secrets_encrypted;
         ALTER TABLE vault.secret_versions DROP CONSTRAINT secret_versions_encrypted",
    )
    .await?;
    sqlx::query("SELECT set_config('myctx.user_id', $1, true), set_config('myctx.scopes', 'console:full', true)")
        .bind(env.alice_id.to_string())
        .execute(&mut *tx)
        .await?;
    let document: Uuid = sqlx::query_scalar(
        "INSERT INTO context.documents(space, title) VALUES ($1, 'Door') RETURNING id",
    )
    .bind(&env.alice_space)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(r#"INSERT INTO vault.secrets(document_id, data) VALUES ($1, '{"pin":"old-pin","n":1.50,"list":["a",null]}')"#)
        .bind(document)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        r#"UPDATE vault.secrets SET data = data || '{"pin":"new-pin"}' WHERE document_id = $1"#,
    )
    .bind(document)
    .execute(&mut *tx)
    .await?;
    tx.execute(
        "DO $$ DECLARE r record; BEGIN
           FOR r IN SELECT * FROM rules LOOP
             EXECUTE format('ALTER TABLE %s ADD CONSTRAINT %I %s NOT VALID', r.tab, r.conname, r.def);
           END LOOP;
         END $$",
    )
    .await?;
    tx.commit().await?;
    let jwt = env.alice_jwt()?;
    let ask = json!({ "id": document, "key": "n", "reason": "test" });
    let pending = env.tool_ok(&jwt, "get_secret", ask).await?;
    assert_eq!(pending["status"], "pending");

    let refused = check_encryption(&env.ephemeral_admin_pool, Some(&cipher)).await;
    assert!(refused.is_err_and(|error| error.to_string().contains("encrypt-secrets")));
    assert!(check_encryption(&owner, None).await.is_err());

    let before: Value = sqlx::query_scalar(UNCHANGED).fetch_one(&owner).await?;
    let plain = stored(&owner, document).await?;
    let file = "SELECT pg_relation_filenode('vault.secrets')::bigint + pg_relation_filenode('vault.secret_versions')::bigint";
    let old_files: i64 = sqlx::query_scalar(file).fetch_one(&owner).await?;
    owner
        .execute("ANALYZE vault.secrets, vault.secret_versions")
        .await?;
    let samples = "SELECT bool_or(position('old-pin'::bytea IN pg_read_binary_file(pg_relation_filepath(c))) > 0)
        FROM unnest(ARRAY['pg_statistic', 'vault.secrets', 'vault.secret_versions']::regclass[]) c";
    env.ephemeral_admin_pool.execute("CHECKPOINT").await?;
    let sampled: bool = sqlx::query_scalar(samples)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert!(sampled, "the test needs samples of readable values");
    // PostgreSQL keeps the old rows while another transaction is open, so the command has to wait.
    let mut open = env.ephemeral_admin_pool.begin().await?;
    open.execute("SELECT pg_current_xact_id()").await?;
    let (converted, closed) = tokio::join!(encrypt_existing(&owner, &cipher), async {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        open.commit().await
    });
    closed?;
    assert_eq!(converted?, 9);
    env.ephemeral_admin_pool.execute("CHECKPOINT").await?;
    let sampled: bool = sqlx::query_scalar(samples)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert!(!sampled, "PostgreSQL still has samples of readable values");
    let new_files: i64 = sqlx::query_scalar(file).fetch_one(&owner).await?;
    assert_ne!(
        old_files, new_files,
        "the old rows must leave the table files"
    );
    let after: Value = sqlx::query_scalar(UNCHANGED).fetch_one(&owner).await?;
    assert_eq!(before, after);

    let id = DocumentUuid::from_non_nil(document)?;
    let sealed = stored(&owner, document).await?;
    assert_eq!((plain.len(), sealed.len()), (3, 3));
    plain.iter().zip(&sealed).try_for_each(|(plain, sealed)| {
        let plain = plain.as_object().context("plain")?;
        assert_eq!(plain.len(), 3);
        plain.iter().try_for_each(|(field, value)| {
            assert_eq!(&cipher.open(id, field, &sealed[field])?, value);
            anyhow::Ok(())
        })
    })?;

    // Running it again changes nothing. Another key is refused.
    assert_eq!(encrypt_existing(&owner, &cipher).await?, 0);
    assert_eq!(stored(&owner, document).await?, sealed);
    check_encryption(&owner, Some(&cipher)).await?;
    let other = SecretCipher::new(&[9; 32]);
    assert!(check_encryption(&owner, Some(&other)).await.is_err());
    assert!(encrypt_existing(&owner, &other).await.is_err());
    // The triggers work again.
    let enabled: bool = sqlx::query_scalar(
        "SELECT bool_and(tgenabled = 'O') FROM pg_trigger WHERE tgrelid = 'vault.secrets'::regclass",
    )
    .fetch_one(&owner)
    .await?;
    assert!(enabled);

    // An older version could not read the values.
    let revert = myctx::RevertArgs {
        database_url: None,
        steps: None,
        to: Some(20261225000005),
        dry_run: false,
        yes: true,
    };
    let refused = myctx::cmd_revert(&owner, &revert).await;
    assert!(
        refused.is_err_and(|error| format!("{error:#}").contains("secret values are encrypted"))
    );
    owner.close().await;
    Ok(())
}
