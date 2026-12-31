use anyhow::Result;
use http::{StatusCode, header};
use myctx_caller::{Caller, ServiceError};
use myctx_records::quotas::reserve_embedding_bytes;
use myctx_server::options::pool_options;
use myctx_test_server::fixtures::{TestServer, build_multipart_body, count_disk_blobs, json_str};
use myctx_transactions::db::DbPools;
use myctx_transactions::from_sqlx;
use myctx_transactions::tx::UserTx;
use myctx_types::EffectiveScopes;
use serde_json::{Value, json};

pub const CONFIG: &str = r#"
[quotas]
period = "hour"
[quotas.server]
documents = 3
embedding_bytes = 5
[quotas.per_user]
documents = 2
content_bytes = 16
file_bytes = 4
"#;

pub async fn run(env: &TestServer) -> Result<()> {
    let alice = env.alice_jwt()?;
    let note = json!({"space":env.alice_space,"title":"First","text":"abc","reason":"quota test"});
    let created = env.tool_ok(&alice, "save_record", note).await?;
    let id = json_str(&created, "id")?;
    let file = |name: &str, body: &str| json!({"document_id":id,"filename":name,"content_text":body,"reason":"quota test"});
    // Refused before anything is stored: too many bytes, or no room for the name.
    let before = count_disk_blobs(&env.blob_dir);
    for (name, body) in [("test.txt", "large"), ("long-name.txt", "ab")] {
        env.tool_err(&alice, "upload_file", file(name, body), "QUOTA_EXCEEDED")
            .await?;
    }
    assert_eq!(count_disk_blobs(&env.blob_dir), before);
    // A file counts as a record, and there is room for one more. Two uploads at once do not both get it.
    let (first, other) = tokio::join!(
        env.call_tool(&alice, "upload_file", file("test.txt", "ab")),
        env.call_tool(&alice, "upload_file", file("last.txt", "cd"))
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
    env.tool_err(&alice, "upload_file", file("a", "x"), "QUOTA_EXCEEDED")
        .await?;
    // A new version is no new record, and only its contents count.
    let replace = |revision: i32, body: &str| json!({"replace_file_id":created["id"],"expected_revision":revision,"filename":"test.txt","content_text":body,"reason":"quota test"});
    env.tool_ok(&alice, "upload_file", replace(1, "xy")).await?;
    env.tool_err(&alice, "upload_file", replace(2, "z"), "QUOTA_EXCEEDED")
        .await?;
    // Other changes and the way back need no more room for contents.
    let change = |revision: i32, field: &str, value: Value| {
        let mut args =
            json!({"id":created["id"],"expected_revision":revision,"reason":"quota test"});
        args[field] = value;
        args
    };
    let tag = change(2, "tags", json!(["home"]));
    env.tool_ok(&alice, "save_record", tag).await?;
    let rename = change(3, "title", json!("a.txt"));
    env.tool_ok(&alice, "save_record", rename).await?;
    let mut back = change(4, "version", json!(1));
    back["action"] = json!("restore_version");
    env.tool_ok(&alice, "manage_record", back).await?;

    #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
    let caller = |user| Caller::new(user, EffectiveScopes::console_full(), "test");
    let a = caller(env.alice_id);
    let b = caller(env.bob_id);
    let second = DbPools::connect(&pool_options(&env.config)?).await?;
    // Reads of both pools know the limits too, and still change nothing.
    fn read<'a>(tx: &'a mut UserTx) -> myctx_types::BoxFuture<'a, Result<bool, ServiceError>> {
        Box::pin(async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT current_setting('myctx.quotas')::jsonb->'server'->'documents' = '3'
                    AND current_setting('transaction_read_only') = 'on'",
            )
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx)
        })
    }
    assert!(env.pools.with_read_tx(&a, read).await?);
    assert!(read(&mut env.pools.begin_old_contents_read_tx(&a).await?).await?);

    // Keep a document transaction open during the race. A shared lock across
    // resources would time out here. Rollback must free both storage counters.
    let mut held = env.begin_user_tx(env.bob_id).await?;
    sqlx::query("SELECT set_config('myctx.quotas', $1, true)")
        .bind(serde_json::to_string(&env.config.quotas)?)
        .execute(&mut *held)
        .await?;
    sqlx::query("SELECT context.add_record('document', context.acting_user(), 'held')")
        .execute(&mut *held)
        .await?;
    let (left, right) = tokio::join!(
        reserve_embedding_bytes(&env.pools, &a, None, 3),
        reserve_embedding_bytes(&second, &b, None, 3)
    );
    held.rollback().await?;
    assert_ne!(left?, right?);
    // A reservation remains spent even when the caller discards the result
    // (e.g. a provider timeout) and another process opens a fresh pool.
    let third = DbPools::connect(&pool_options(&env.config)?).await?;
    assert!(reserve_embedding_bytes(&third, &a, None, 2).await?);
    assert!(!reserve_embedding_bytes(&second, &b, None, 1).await?);
    // Reject before staging.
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
    for (name, data, status, stored) in [
        ("note.txt", "large", StatusCode::TOO_MANY_REQUESTS, 0),
        ("long-name.txt", "abcd", StatusCode::CREATED, 1),
        ("note.txt", "x", StatusCode::TOO_MANY_REQUESTS, 1),
    ] {
        let res = upload(name, data.as_bytes()).send().await?;
        assert_eq!(res.status(), status, "{}", res.text().await?);
        assert_eq!(count_disk_blobs(&env.blob_dir), before + stored);
    }
    Ok(())
}
