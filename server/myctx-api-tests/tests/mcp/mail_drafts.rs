//! An assistant saves a draft in the mailbox, and the person sees it.

use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context as _, Result};
use http::StatusCode;
use myctx_test_server::fixtures::{TestServer, json_str};
use myctx_test_server::mocks::{
    DRAFT_WAITS, NO_ANSWER_TO_DRAFT, SAVED_DRAFTS, WAITING_DRAFT, WAITING_MAIL_SERVER,
};
use myctx_types::ApprovalTime;
use serde_json::{Value, json};

use crate::imports::{
    delete, item, lease, mail, mail_connected_account, mail_payload, paperless_payload, record,
};
use crate::mail_changes::entries;
use crate::saving::{set_level, set_limits};

const TOOL: &str = "save_mail_draft";

fn new_mail(account: &str, subject: &str, text: &str) -> Value {
    json!({
        "account_id": account, "to": ["bob@example.com"], "subject": subject, "text": text,
        "reason": "Asked for it",
    })
}

fn answer_to(item: &str) -> Value {
    json!({ "reply_to_item": item, "text": "Thank you.", "reason": "Asked for it" })
}

/// Other tests of this program save drafts too.
async fn drafts_with(text: &str) -> Vec<String> {
    let drafts = SAVED_DRAFTS.lock().await;
    let found = drafts.iter().filter(|one| one.contains(text));
    found.cloned().collect()
}

async fn saved_rows(env: &TestServer) -> Result<i64> {
    let count = sqlx::query_scalar("SELECT count(*) FROM ingest.mail_changes");
    Ok(count.fetch_one(&env.ephemeral_admin_pool).await?)
}

pub async fn a_draft_is_saved_and_shown(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mailbox = mail_connected_account(&alice, "manual").await?;
    let mut draft = new_mail(&mailbox, "Dinner on Sunday", "Shall we meet at 7?");
    draft["cc"] = json!(["dad@example.com"]);
    // Nobody is asked.
    let answer = env.tool_ok(&jwt, TOOL, draft).await?;
    let expected = json!({
        "account_name": "Mail manual", "folder": "Drafts", "from": "alice@gmail.com",
        "to": ["bob@example.com"], "cc": ["dad@example.com"], "subject": "Dinner on Sunday", "result": "done",
    });
    assert_eq!(answer, expected);
    let sent = drafts_with("Dinner on Sunday").await;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].contains("Shall we meet at 7?"), "{sent:?}");

    let unclear = new_mail(&mailbox, "Lunch on Monday", NO_ANSWER_TO_DRAFT);
    let answer = env.tool_ok(&jwt, TOOL, unclear).await?;
    assert_eq!(answer["result"], "unknown");
    let why = json_str(&answer, "error")?;
    assert!(why.contains("look into the drafts"), "{why}");
    // It is not tried again.
    assert_eq!(drafts_with("Lunch on Monday").await.len(), 1);

    let shown = entries(&alice).await?;
    let entry = shown.get(1).context("an entry")?;
    assert_eq!(
        (
            &entry["action"],
            &entry["to"],
            &entry["reason"],
            &entry["allowed"]
        ),
        (
            &json!("draft_mail"),
            &json!("Mail manual"),
            &json!("Asked for it"),
            &json!(false)
        )
    );
    let mail = |subject: &str, cc: &[&str], state: &str| {
        json!([{
            "subject": subject, "sender": null, "to": ["bob@example.com"], "cc": cc, "state": state,
            "can_move_back": false,
        }])
    };
    assert_eq!(
        entry["mails"],
        mail("Dinner on Sunday", &["dad@example.com"], "done")
    );
    assert_eq!(shown[0]["mails"], mail("Lunch on Monday", &[], "unknown"));
    let button = format!("/api/actions/{}/move-back", json_str(entry, "id")?);
    alice
        .post_json(&button, json!({}), StatusCode::NOT_FOUND)
        .await?;
    let plain: bool = sqlx::query_scalar(
        "SELECT bool_or(position('Dinner'::bytea IN sealed::bytea) > 0 OR position('bob@'::bytea IN sealed::bytea) > 0)
         FROM ingest.mail_changes",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(!plain, "the subject and the addresses are not encrypted");
    Ok(())
}

pub async fn an_answer_is_a_draft_too(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mailbox = mail_connected_account(&alice, "manual").await?;
    let import = json!({ "items": [mail(&mailbox, 206)], "reason": "test" });
    let saved = env.tool_ok(&jwt, "import_connected_items", import).await?;
    let id = json_str(&saved, "id")?;
    let draft = answer_to(&mail(&mailbox, 206));

    let answer = env.tool_ok(&jwt, TOOL, draft.clone()).await?;
    assert_eq!(
        (&answer["to"], &answer["subject"], &answer["result"]),
        (
            &json!(["lee@law.example"]),
            &json!("Re: I-485 Receipt Notice"),
            &json!("done")
        )
    );
    let in_reply_to = "In-Reply-To: <reply-206@law.example>";
    assert_eq!(drafts_with(in_reply_to).await.len(), 1);

    // Its text is not in the answer, but the assistant could learn who wrote it and about what.
    alice.set_sensitive(id, true).await?;
    env.tool_err(&jwt, TOOL, draft.clone(), "APPROVAL_REQUIRED")
        .await?;
    assert_eq!(saved_rows(env).await?, 1);
    // With the address of the mail itself it is one too many.
    let mut crowd = draft.clone();
    crowd["cc"] = json!(vec!["bob@example.com"; 50]);
    env.tool_err(&jwt, TOOL, crowd.clone(), "APPROVAL_REQUIRED")
        .await?;
    let ask = json!({ "read_ids": [id], "reason": "answer the mail" });
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    env.tool_err(&jwt, TOOL, crowd, "INVALID_INPUT").await?;
    env.tool_ok(&jwt, TOOL, draft.clone()).await?;

    alice.set_sensitive(id, false).await?;
    // The mail is no longer at this place, and the name says which one it was.
    let hash = json_str(&saved, "external_key")?.rsplit(':').next();
    let moved = json!({ "folder": "INBOX", "uid": 206, "uidvalidity": 9999, "hash": hash });
    let moved = answer_to(&item(&mailbox, &moved));
    env.tool_err(&jwt, TOOL, moved.clone(), "EXTERNAL_KEY_CONFLICT")
        .await?;
    delete(&alice, &record(&alice, &json!(id)).await?).await?;
    let deleted = env.tool_err(&jwt, TOOL, draft, "NOT_FOUND").await?;
    let missing = answer_to(&mail(&mailbox, 299));
    let missing = env.tool_err(&jwt, TOOL, missing, "NOT_FOUND").await?;
    assert_eq!(deleted, missing);
    assert_eq!(env.tool_err(&jwt, TOOL, moved, "NOT_FOUND").await?, missing);
    assert_eq!(saved_rows(env).await?, 2);
    assert_eq!(drafts_with(in_reply_to).await.len(), 2);
    Ok(())
}

/// This mail names no address for answers. Only somebody who may read it learns that.
pub async fn a_refused_answer_says_nothing_about_the_mail(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mailbox = mail_connected_account(&alice, "manual").await?;
    let import = json!({ "items": [mail(&mailbox, 209)], "reason": "test" });
    let saved = env.tool_ok(&jwt, "import_connected_items", import).await?;
    let id = json_str(&saved, "id")?;
    let draft = answer_to(&mail(&mailbox, 209));
    let refused = async |code: &str| env.tool_err(&jwt, TOOL, draft.clone(), code).await;

    let error = refused("INVALID_INPUT").await?;
    assert!(error.to_string().contains("names no address"), "{error}");
    alice.set_sensitive(id, true).await?;
    refused("APPROVAL_REQUIRED").await?;
    alice.set_sensitive(id, false).await?;
    delete(&alice, &record(&alice, &json!(id)).await?).await?;
    let missing = answer_to(&mail(&mailbox, 299));
    let missing = env.tool_err(&jwt, TOOL, missing, "NOT_FOUND").await?;
    assert_eq!(refused("NOT_FOUND").await?, missing);
    assert_eq!(saved_rows(env).await?, 0);
    Ok(())
}

/// The mail server is still working when the assistant goes away. `rmcp` runs each call in a task of its own.
pub async fn a_draft_ends_without_its_caller(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mut payload = mail_payload("Waits", "super-secret-app-pw", "manual");
    payload["system"]["imap"]["settings"]["host"] = json!(WAITING_MAIL_SERVER);
    let created = alice
        .post_json("/api/connected-accounts", payload, StatusCode::CREATED)
        .await?;
    let mailbox = json_str(&created["connected_account"], "id")?;
    let state =
        async || -> Result<Value> { Ok(entries(&alice).await?[0]["mails"][0]["state"].clone()) };

    DRAFT_WAITS.store(true, Ordering::Relaxed);
    tokio::select! {
        answer = env.tool_ok(&jwt, TOOL, new_mail(mailbox, "Late", "Hello")) => {
            anyhow::bail!("it did not wait: {answer:?}")
        }
        () = WAITING_DRAFT.0.notified() => {}
    }
    // The server needs a moment to see that nobody listens any more.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(state().await?, "unknown");
    WAITING_DRAFT.1.notify_one();
    let saved = async {
        while state().await? != "done" {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(10), saved).await?
}

/// Each reason alone is enough to refuse it, and then nothing is saved.
pub async fn who_may_save_a_draft(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mailbox = mail_connected_account(&alice, "manual").await?;
    let one = new_mail(&mailbox, "Never saved", "Hello");
    let refused = async |jwt: &str, input: &Value, code: &str| {
        env.tool_err(jwt, TOOL, input.clone(), code).await
    };

    let explained = "UPDATE ingest.connected_accounts SET changes_explained_at = ";
    sqlx::query(sqlx::AssertSqlSafe(format!("{explained} NULL")))
        .execute(&env.ephemeral_admin_pool)
        .await?;
    refused(&jwt, &one, "ACCOUNT_NOT_ALLOWED").await?;
    // The mailbox would say that this mail is not there, but nobody asks it.
    let missing = answer_to(&mail(&mailbox, 299));
    refused(&jwt, &missing, "ACCOUNT_NOT_ALLOWED").await?;
    sqlx::query(sqlx::AssertSqlSafe(format!("{explained} now()")))
        .execute(&env.ephemeral_admin_pool)
        .await?;

    for level in ["find", "read"] {
        set_level(&alice, level).await?;
        refused(&jwt, &one, "WRITE_ACCESS_DENIED").await?;
    }
    set_level(&alice, "edit").await?;
    let import = json!({ "items": [mail(&mailbox, 202)], "reason": "test" });
    let saved = env.tool_ok(&jwt, "import_connected_items", import).await?;
    set_limits(&alice, "edit", &[json_str(&saved, "id")?]).await?;
    refused(&jwt, &one, "WRITE_ACCESS_DENIED").await?;
    set_level(&alice, "edit").await?;
    let reads = env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read")?;
    refused(&reads, &one, "INSUFFICIENT_SCOPE").await?;
    refused(&env.bob_jwt()?, &one, "NOT_FOUND").await?;
    let access = format!("/api/connected-accounts/{mailbox}/access");
    let answer = answer_to(&mail(&mailbox, 203));
    for setting in ["ask", "deny", "allow"] {
        alice
            .put_json(&access, json!({ "access": setting }), StatusCode::OK)
            .await?;
        if setting != "allow" {
            refused(&jwt, &one, "ACCOUNT_NOT_ALLOWED").await?;
            refused(&jwt, &answer, "ACCOUNT_NOT_ALLOWED").await?;
        }
    }

    let scans = paperless_payload(env, "Scans");
    let scans = alice
        .post_json("/api/connected-accounts", scans, StatusCode::CREATED)
        .await?;
    let scans = json_str(&scans["connected_account"], "id")?;
    let with = |field: &str, value: Value| {
        let mut input = one.clone();
        input[field] = value;
        input
    };
    let many: Vec<_> = (0..50).map(|n| format!("bob{n}@example.com")).collect();
    for wrong in [
        new_mail(scans, "Never saved", "Hello"),
        answer_to(&lease(scans)),
        with("reply_to_item", json!(mail(&mailbox, 203))),
        with("account_id", Value::Null),
        with("to", json!([])),
        with("to", json!(["bob@example.com\r\nBcc: eve@example.com"])),
        with("to", json!(["Bob <bob@example.com>"])),
        with("cc", json!(["bob@example.com, eve@example.com"])),
        with("cc", json!(many)),
        with("subject", json!("Never saved\r\nBcc: eve@example.com")),
        with("text", json!("Hello\u{202e}")),
        with("reason", json!(" ")),
    ] {
        refused(&jwt, &wrong, "INVALID_INPUT").await?;
    }
    assert_eq!(
        (saved_rows(env).await?, entries(&alice).await?.len()),
        (0, 0)
    );
    assert_eq!(drafts_with("Never saved").await.len(), 0);

    env.tool_ok(&jwt, TOOL, with("subject", json!("At last")))
        .await?;
    Ok(())
}
