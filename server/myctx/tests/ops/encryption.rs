use anyhow::{Context as _, Result};
use myctx::admin_cli::database;
use myctx_store::secrets::{SecretCipher, check_encryption};
use myctx_test_support::fixtures::TestServer;

/// The server refuses a key that cannot open the secret fields in the database.
pub async fn another_key_is_refused(env: &TestServer) -> Result<()> {
    let owner = database::connect(&env.context_url).await?;
    let cipher = SecretCipher::from_config(&env.config)?.context("key")?;
    let other = SecretCipher::new(&[9; 32]);

    let mut tx = env.ephemeral_admin_pool.begin().await?;
    sqlx::query("SELECT set_config('myctx.user_id', $1, true), set_config('myctx.scopes', 'console:full', true)")
        .bind(env.alice_id.to_string())
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO context.documents (space, title) VALUES ($1, 'Door')")
        .bind(&env.alice_space)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT vault.save_field(id, 'pin', $1) FROM context.documents WHERE title = 'Door'",
    )
    .bind(format!("v1:{}:AAAA", cipher.key_id()))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    check_encryption(&owner, Some(&cipher)).await?;
    let refused = check_encryption(&owner, Some(&other)).await;
    assert!(refused.is_err_and(|error| error.to_string().contains("Use the key from before")));
    // Without a key the server starts, but nobody can use the fields.
    let mut config = (*env.config).clone();
    config.secrets.secrets_key = None;
    database::check_secret_key(&config, &owner).await?;
    owner.close().await;
    Ok(())
}
