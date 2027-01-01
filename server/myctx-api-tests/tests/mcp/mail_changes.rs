//! An assistant moves mails in the mailbox itself, and the person sees it and takes it back.

use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context as _, Result};
use http::StatusCode;
use myctx_test_server::fixtures::{TestServer, WebClient, json_arr, json_str};
use myctx_test_server::mocks::{
    ARCHIVED_UID, DELETED_FOLDER, MOVE_WAITS, NO_ANSWER_TO_MOVE, STAYS, WAITING_MAIL_SERVER,
    WAITING_MOVE,
};
use myctx_types::ApprovalTime;
use serde_json::{Value, json};

use crate::imports::{
    delete, item, lease, mail, mail_connected_account, mail_payload, mails, paperless_payload,
    record,
};
use crate::saving::{set_level, set_limits};

const TOOL: &str = "manage_mail";

fn archive(items: impl serde::Serialize) -> Value {
    json!({ "action": "archive", "items": items, "reason": "Old news" })
}

fn unarchive(items: impl serde::Serialize) -> Value {
    json!({ "action": "unarchive", "items": items, "reason": "Needed again" })
}

/// The result of each mail, in the order of the call.
fn results(answer: &Value) -> Result<Vec<&str>> {
    let results = json_arr(answer, "results")?.iter();
    results.map(|one| json_str(one, "result")).collect()
}

/// What the person sees that assistants did in mailboxes, the latest first.
pub(crate) async fn entries(alice: &WebClient<'_>) -> Result<Vec<Value>> {
    let list = alice.get_json("/api/actions").await?;
    let is_mail = |one: &&Value| {
        one["action"]
            .as_str()
            .is_some_and(|name| name.ends_with("_mail"))
    };
    let entries = json_arr(&list, "actions")?.iter().filter(is_mail);
    Ok(entries.cloned().collect())
}

pub async fn mails_go_to_the_archive_and_back(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mailbox = mail_connected_account(&alice, "manual").await?;
    let import = json!({ "items": [mail(&mailbox, 203)], "reason": "test" });
    let saved = env.tool_ok(&jwt, "import_connected_items", import).await?;

    // Nobody is asked, and each mail has a result of its own.
    let mut items = mails(&mailbox, &[203, STAYS, NO_ANSWER_TO_MOVE, 299, 206]);
    // Another name for the first one.
    let same =
        json!({ "folder": "INBOX", "uid": 203, "uidvalidity": 9001, "hash": "a".repeat(24) });
    items.insert(4, item(&mailbox, &same));
    let answer = env.tool_ok(&jwt, TOOL, archive(&items)).await?;
    let expected = ["done", "failed", "unknown", "failed", "failed", "done"];
    assert_eq!(results(&answer)?, expected, "{answer}");
    let one = json_arr(&answer, "results")?;
    let same: Vec<_> = one.iter().map(|one| &one["item"]).collect();
    assert_eq!(same, items.iter().collect::<Vec<_>>());
    let errors: Vec<_> = one
        .iter()
        .map(|one| one["error"].as_str().unwrap_or(""))
        .collect();
    assert!(errors[1].contains("refused"), "{answer}");
    assert!(
        errors[2].contains("Look for it before you try again"),
        "{answer}"
    );
    assert!(errors[4].contains("twice"), "{answer}");
    let there = &one[0]["new_item"];
    assert!(
        there.is_string() && one[1].get("new_item").is_none(),
        "{answer}"
    );

    // The import key does not depend on the folder.
    let found = env
        .tool_ok(&jwt, "get_connected_item", json!({ "item": there }))
        .await?;
    assert_eq!(
        (
            &found["folder"],
            &found["import_status"],
            &found["existing_document_id"]
        ),
        (&json!("Archive"), &json!("imported"), &saved["id"])
    );

    let entry = entries(&alice).await?.pop().context("an entry")?;
    assert_eq!(
        (
            &entry["action"],
            &entry["to"],
            &entry["reason"],
            &entry["allowed"]
        ),
        (
            &json!("archive_mail"),
            &json!("Mail manual"),
            &json!("Old news"),
            &json!(false)
        )
    );
    let shown: Vec<_> = json_arr(&entry, "mails")?
        .iter()
        .map(|mail| (mail["state"].clone(), mail["can_move_back"].clone()))
        .collect();
    let row = |state: &str, back: bool| (json!(state), json!(back));
    let expected = [
        row("done", true),
        row("failed", false),
        row("unknown", true),
        row("done", true),
    ];
    assert_eq!(shown, expected);
    assert_eq!(entry["mails"][0]["subject"], "Re: I-485 Receipt Notice");
    let plain: bool = sqlx::query_scalar(
        "SELECT bool_or(position('Receipt'::bytea IN sealed::bytea) > 0) FROM ingest.mail_changes",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(!plain, "the subject is not encrypted");

    // The assistant moves one of them back, and the person the others.
    let back = env.tool_ok(&jwt, TOOL, unarchive([there])).await?;
    assert_eq!(results(&back)?, ["done"], "{back}");
    let known = env
        .tool_ok(
            &jwt,
            "get_connected_item",
            json!({ "item": back["results"][0]["new_item"] }),
        )
        .await?;
    assert_eq!(known["folder"], "INBOX");
    let again = env
        .tool_ok(&jwt, TOOL, unarchive([mail(&mailbox, 203)]))
        .await?;
    assert_eq!(results(&again)?, ["failed"], "{again}");

    let button = format!("/api/actions/{}/move-back", json_str(&entry, "id")?);
    let bob = env.bob_web().await?;
    bob.post_json(&button, json!({}), StatusCode::NOT_FOUND)
        .await?;
    let done = alice.post_json(&button, json!({}), StatusCode::OK).await?;
    assert_eq!(done, json!({ "moved": 2, "errors": [] }));
    alice
        .post_json(&button, json!({}), StatusCode::NOT_FOUND)
        .await?;
    // Neither a call that moved nothing nor what the person does is an entry, and the buttons are gone.
    let after = entries(&alice).await?;
    let actions: Vec<_> = after.iter().map(|one| &one["action"]).collect();
    assert_eq!(actions, ["unarchive_mail", "archive_mail"]);
    let can_move = |one: &Value| one["mails"].to_string().contains("\"can_move_back\":true");
    assert!(!after.iter().any(can_move), "{after:?}");
    Ok(())
}

/// Both have the same ID and so the same import key.
pub async fn copies_of_a_mail_go_back_to_their_own_folders(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mailbox = mail_connected_account(&alice, "manual").await?;
    let in_school = json!({ "folder": "School", "uid": 206, "uidvalidity": 9001 });
    let copies = archive([mail(&mailbox, 206), item(&mailbox, &in_school)]);
    let folder = async |answer: &Value| -> Result<Value> {
        assert_eq!(results(answer)?, ["done"], "{answer}");
        let item = json!({ "item": answer["results"][0]["new_item"] });
        let found = env.tool_ok(&jwt, "get_connected_item", item).await?;
        Ok(found["folder"].clone())
    };
    let can_move = async || -> Result<Vec<Value>> {
        let latest = entries(&alice).await?;
        let archived = latest.iter().find(|one| one["action"] == "archive_mail");
        let mails = json_arr(archived.context("an entry")?, "mails")?.iter();
        Ok(mails.map(|mail| mail["can_move_back"].clone()).collect())
    };

    let archived = env.tool_ok(&jwt, TOOL, copies.clone()).await?;
    assert_eq!(results(&archived)?, ["done", "done"], "{archived}");
    let place = |at: usize| unarchive([&archived["results"][at]["new_item"]]);
    assert_eq!(
        folder(&env.tool_ok(&jwt, TOOL, place(0)).await?).await?,
        "INBOX"
    );
    assert_eq!(can_move().await?, [false, true]);
    assert_eq!(
        folder(&env.tool_ok(&jwt, TOOL, place(1)).await?).await?,
        "School"
    );
    assert_eq!(can_move().await?, [false, false]);

    // The name of a mail without an ID has no key, also in a list of the archive.
    env.tool_ok(&jwt, TOOL, copies.clone()).await?;
    let listed = json!({ "folder": "Archive", "uid": 206 + 2 * ARCHIVED_UID, "uidvalidity": 9001 });
    let listed = unarchive([item(&mailbox, &listed)]);
    assert_eq!(
        folder(&env.tool_ok(&jwt, TOOL, listed.clone()).await?).await?,
        "School"
    );
    assert_eq!(can_move().await?, [true, false]);

    env.tool_ok(&jwt, TOOL, copies).await?;
    let entry = entries(&alice).await?.swap_remove(0);
    let button = format!("/api/actions/{}/move-back", json_str(&entry, "id")?);
    let done = alice.post_json(&button, json!({}), StatusCode::OK).await?;
    assert_eq!(done, json!({ "moved": 2, "errors": [] }));
    assert_eq!(can_move().await?, [false, false]);

    // Its folder is gone, so it goes to the inbox.
    let old = json!({ "folder": DELETED_FOLDER, "uid": 206, "uidvalidity": 9001 });
    env.tool_ok(&jwt, TOOL, archive([item(&mailbox, &old)]))
        .await?;
    let back = env.tool_ok(&jwt, TOOL, listed).await?;
    assert_eq!(folder(&back).await?, "INBOX");
    assert_eq!(can_move().await?, [false]);
    Ok(())
}

/// The mail server is still working when the assistant or the person goes away.
pub async fn a_move_ends_without_its_caller(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mut payload = mail_payload("Waits", "super-secret-app-pw", "manual");
    payload["system"]["imap"]["settings"]["host"] = json!(WAITING_MAIL_SERVER);
    let created = alice
        .post_json("/api/connected-accounts", payload, StatusCode::CREATED)
        .await?;
    let mailbox = json_str(&created["connected_account"], "id")?;
    let done = async |expected: i64| -> Result<()> {
        let saved = async {
            loop {
                let done: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM ingest.mail_changes WHERE state = 'done'",
                )
                .fetch_one(&env.ephemeral_admin_pool)
                .await?;
                if done == expected {
                    return anyhow::Ok(());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), saved).await?
    };

    MOVE_WAITS.store(true, Ordering::Relaxed);
    tokio::select! {
        answer = env.tool_ok(&jwt, TOOL, archive([mail(mailbox, 203)])) => {
            anyhow::bail!("it did not wait: {answer:?}")
        }
        () = WAITING_MOVE.0.notified() => {}
    }
    // The first one can still move it, so a second one could make a copy.
    env.tool_err(&jwt, TOOL, archive([mail(mailbox, 203)]), "LOCK_TIMEOUT")
        .await?;
    // The server needs a moment to see that nobody listens any more.
    tokio::time::sleep(Duration::from_millis(300)).await;
    WAITING_MOVE.1.notify_one();
    done(1).await?;

    let entry = entries(&alice).await?.pop().context("an entry")?;
    let button = format!("/api/actions/{}/move-back", json_str(&entry, "id")?);
    MOVE_WAITS.store(true, Ordering::Relaxed);
    tokio::select! {
        answer = alice.post_json(&button, json!({}), StatusCode::OK) => {
            anyhow::bail!("it did not wait: {answer:?}")
        }
        () = WAITING_MOVE.0.notified() => {}
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    WAITING_MOVE.1.notify_one();
    done(2).await
}

/// Each reason alone is enough to refuse it, and then nothing is saved.
pub async fn who_may_change_a_mailbox(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mailbox = mail_connected_account(&alice, "manual").await?;
    let one = archive([mail(&mailbox, 203)]);
    let refused = async |jwt: &str, input: &Value, code: &str| {
        env.tool_err(jwt, TOOL, input.clone(), code).await
    };

    // An account from before the upgrade, until the person has opened its page.
    sqlx::query("UPDATE ingest.connected_accounts SET changes_explained_at = NULL")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let told = refused(&jwt, &one, "ACCOUNT_NOT_ALLOWED")
        .await?
        .to_string();
    assert!(told.contains("open the page of this account"), "{told}");
    let explained = async || -> Result<Value> {
        let list = alice.get_json("/api/connected-accounts").await?;
        Ok(list["connected_accounts"][0]["changes_explained"].clone())
    };
    assert_eq!(explained().await?, false);
    let page = format!("/api/connected-accounts/{mailbox}/explained");
    env.bob_web()
        .await?
        .post_json(&page, json!({}), StatusCode::NOT_FOUND)
        .await?;
    assert_eq!(explained().await?, false);
    alice.post_json(&page, json!({}), StatusCode::OK).await?;
    assert_eq!(explained().await?, true);

    for level in ["find", "read"] {
        set_level(&alice, level).await?;
        refused(&jwt, &one, "WRITE_ACCESS_DENIED").await?;
    }
    let import = json!({ "items": [mail(&mailbox, 202)], "reason": "test" });
    set_level(&alice, "edit").await?;
    let saved = env.tool_ok(&jwt, "import_connected_items", import).await?;
    set_limits(&alice, "edit", &[json_str(&saved, "id")?]).await?;
    refused(&jwt, &one, "WRITE_ACCESS_DENIED").await?;
    set_level(&alice, "edit").await?;
    let reads = env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read")?;
    refused(&reads, &one, "INSUFFICIENT_SCOPE").await?;
    refused(&env.bob_jwt()?, &one, "NOT_FOUND").await?;
    let access = format!("/api/connected-accounts/{mailbox}/access");
    for setting in ["ask", "deny"] {
        alice
            .put_json(&access, json!({ "access": setting }), StatusCode::OK)
            .await?;
        refused(&jwt, &one, "ACCOUNT_NOT_ALLOWED").await?;
    }
    alice
        .put_json(&access, json!({ "access": "allow" }), StatusCode::OK)
        .await?;

    let scans = paperless_payload(env, "Scans");
    let scans = alice
        .post_json("/api/connected-accounts", scans, StatusCode::CREATED)
        .await?;
    let scan = lease(json_str(&scans["connected_account"], "id")?);
    let many = mails(&mailbox, &(1..=101).collect::<Vec<_>>());
    for wrong in [
        archive([&scan]),
        archive([&scan, &mail(&mailbox, 203)]),
        archive([""; 0]),
        archive([mail(&mailbox, 203), mail(&mailbox, 203)]),
        archive(many),
        unarchive([mail(&mailbox, 203), "no item".to_owned()]),
        json!({ "action": "archive", "items": [mail(&mailbox, 203)], "reason": " " }),
    ] {
        refused(&jwt, &wrong, "INVALID_INPUT").await?;
    }
    let saved: i64 = sqlx::query_scalar("SELECT count(*) FROM ingest.mail_changes")
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!((saved, entries(&alice).await?.len()), (0, 0));

    let answer = env.tool_ok(&jwt, TOOL, one).await?;
    assert_eq!(results(&answer)?, ["done"]);
    Ok(())
}

/// A mail that is saved as something sensitive, or whose record is in the trash.
pub async fn records_count_for_a_moved_mail(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mailbox = mail_connected_account(&alice, "manual").await?;
    let import = json!({ "items": [mail(&mailbox, 206)], "reason": "test" });
    let saved = env.tool_ok(&jwt, "import_connected_items", import).await?;
    let id = json_str(&saved, "id")?;
    let both = archive(mails(&mailbox, &[203, 206]));

    let answer = env
        .tool_ok(&jwt, TOOL, archive([mail(&mailbox, 206)]))
        .await?;
    let back = unarchive([&answer["results"][0]["new_item"]]);
    alice.set_sensitive(id, true).await?;
    env.tool_err(&jwt, TOOL, back.clone(), "APPROVAL_REQUIRED")
        .await?;
    let refused = env
        .tool_err(&jwt, TOOL, both.clone(), "APPROVAL_REQUIRED")
        .await?;
    assert!(refused.to_string().contains(id), "{refused}");
    assert_eq!(entries(&alice).await?.len(), 1);
    let ask = json!({ "read_ids": [id], "reason": "archive the mail" });
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    let answer = env.tool_ok(&jwt, TOOL, both.clone()).await?;
    assert_eq!(results(&answer)?, ["done", "done"], "{answer}");

    alice.set_sensitive(id, false).await?;
    let answer = env.tool_ok(&jwt, TOOL, back).await?;
    let in_inbox = unarchive([&answer["results"][0]["new_item"]]);
    let why = |answer: &Value| answer["results"][0]["error"].clone();
    let not_archived = why(&env.tool_ok(&jwt, TOOL, in_inbox.clone()).await?);
    delete(&alice, &record(&alice, &json!(id)).await?).await?;
    let answer = env
        .tool_ok(&jwt, TOOL, archive(mails(&mailbox, &[206, 203, 299])))
        .await?;
    assert_eq!(results(&answer)?, ["failed", "done", "failed"], "{answer}");
    let one = json_arr(&answer, "results")?;
    assert_eq!(one[0]["error"], one[2]["error"]);
    // Also if there is another reason, which would say that the mail exists.
    assert_ne!(not_archived, one[2]["error"]);
    let hidden = env.tool_ok(&jwt, TOOL, in_inbox).await?;
    assert_eq!(why(&hidden), one[2]["error"]);

    // One that is sensitive too does not stop the others, as an approval that nobody can give would.
    let import = json!({ "items": [mail(&mailbox, 203)], "reason": "test" });
    let saved = env.tool_ok(&jwt, "import_connected_items", import).await?;
    let id = json_str(&saved, "id")?;
    alice.set_sensitive(id, true).await?;
    delete(&alice, &record(&alice, &json!(id)).await?).await?;
    let answer = env
        .tool_ok(&jwt, TOOL, archive(mails(&mailbox, &[203, 202])))
        .await?;
    assert_eq!(results(&answer)?, ["failed", "done"], "{answer}");
    assert_eq!(why(&answer), one[2]["error"]);
    Ok(())
}
