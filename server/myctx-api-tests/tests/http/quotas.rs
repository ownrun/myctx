use anyhow::Result;
use http::{StatusCode, header};
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_test_support::fixtures::{TestServer, build_multipart_body, count_disk_blobs, json_str};
use myctx_types::EffectiveScopes;
use serde_json::json;

pub const CONFIG: &str = r#"
[quotas]
period = "hour"
[quotas.server]
documents = 2
embedding_bytes = 5
[quotas.per_user]
documents = 1
content_bytes = 8
file_bytes = 4
"#;

pub async fn run(env: &TestServer) -> Result<()> {
    let alice = env.alice_jwt()?;
    let note = |title: &str| json!({"space":env.alice_space,"title":title,"body":"abc","reason":"quota test"});
    let (first, other) = tokio::join!(
        env.call_tool(&alice, "save_document", note("First")),
        env.call_tool(&alice, "save_document", note("Other"))
    );
    let (failed, first, _) = first?;
    let (other_failed, other, _) = other?;
    assert_ne!(failed, other_failed);
    let (created, rejected) = if failed {
        (other, first)
    } else {
        (first, other)
    };
    assert_eq!(rejected["error"]["code"], "QUOTA_EXCEEDED");
    let id = json_str(&created, "id")?;
    let file = |body: &str| json!({"document_id":id,"filename":"test.txt","content_text":body,"reason":"quota test"});
    let before = count_disk_blobs(&env.blob_dir);
    env.tool_err(&alice, "upload_file", file("large"), "QUOTA_EXCEEDED")
        .await?;
    assert_eq!(count_disk_blobs(&env.blob_dir), before);
    env.tool_ok(&alice, "upload_file", file("fits")).await?;
    env.tool_err(&alice, "upload_file", file("x"), "QUOTA_EXCEEDED")
        .await?;

    let ctx = |user| {
        TxContext::read_only(
            user,
            EffectiveScopes::console_full(),
            "test".into(),
            std::time::Duration::from_secs(5),
        )
    };
    let a = ctx(env.alice_id);
    let b = ctx(env.bob_id);
    let second = DbPools::connect(&env.config).await?;
    // Both pools must reset write policy before ordinary reads.
    fn read<'a>(
        tx: &'a mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> myctx_core::types::BoxFuture<'a, Result<bool, AppError>> {
        Box::pin(async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT current_setting('myctx.quotas') = ''
                    AND current_setting('transaction_read_only') = 'on'",
            )
            .fetch_one(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)
        })
    }
    assert!(env.pools.with_user_tx(&a, read).await?);
    assert!(env.pools.with_file_user_tx(&a, read).await?);

    // Keep a document transaction open during the race. A shared lock across
    // resources would time out here. Rollback must free both storage counters.
    let mut held = env.begin_vault_tx(env.bob_id).await?;
    sqlx::query("SELECT set_config('myctx.quotas', $1, true)")
        .bind(serde_json::to_string(&env.config.quotas)?)
        .execute(&mut *held)
        .await?;
    sqlx::query("INSERT INTO context.documents(space,title) VALUES(context.acting_user(),'held')")
        .execute(&mut *held)
        .await?;
    let (left, right) = tokio::join!(
        env.pools.reserve_embedding_bytes(&a, None, 3),
        second.reserve_embedding_bytes(&b, None, 3)
    );
    held.rollback().await?;
    assert_ne!(left?, right?);
    // A reservation remains spent even when the caller discards the result
    // (e.g. a provider timeout) and another process opens a fresh pool.
    let third = DbPools::connect(&env.config).await?;
    assert!(third.reserve_embedding_bytes(&a, None, 2).await?);
    assert!(!second.reserve_embedding_bytes(&b, None, 1).await?);
    // The normalized filename is the title. Reject before staging, even
    // when there is still a positive text allowance and the file itself fits.
    let (bob, _) = env.web_session(env.bob_id, "rauthy-sub-bob").await?;
    let upload = |name: &str, data: &[u8]| {
        env.http
            .post(env.url("/api/content/files"))
            .header(header::COOKIE, &bob.cookie)
            .header(header::ORIGIN, &env.base_url)
            .header("x-csrf-token", &bob.csrf)
            .header(header::CONTENT_TYPE, "multipart/form-data; boundary=quota")
            .body(build_multipart_body(
                "quota",
                &[],
                Some(("file", name, "text/plain", data)),
            ))
    };
    let before = count_disk_blobs(&env.blob_dir);
    for (name, data) in [("receipt.txt", "data"), ("note.txt", "large")] {
        let res = upload(name, data.as_bytes()).send().await?;
        assert_eq!(
            res.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "{}",
            res.text().await?
        );
        assert_eq!(count_disk_blobs(&env.blob_dir), before);
    }
    let res = upload("note.txt", b"data").send().await?;
    assert_eq!(res.status(), StatusCode::CREATED, "{}", res.text().await?);
    assert_eq!(count_disk_blobs(&env.blob_dir), before + 1);
    Ok(())
}
