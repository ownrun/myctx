//! How often a request opens a connection to another system and asks the database.
use std::fmt::Debug;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};

use anyhow::{Context as _, Result};
use http::StatusCode;
use myctx_test_server::fixtures::{TestServer, json_str};
use serde_json::{Value, json};
use tracing::dispatcher::DefaultGuard;
use tracing::field::Field;
use tracing::level_filters::LevelFilter;
use tracing::subscriber::set_default;
use tracing::{Dispatch, Level};
use tracing_subscriber::Registry;
use tracing_subscriber::layer::{Context, Layer, SubscriberExt as _};

use crate::imports::{lease, mail, mail_payload, mails, paperless_payload};

/// With a single subscriber, `tracing` only asks the thread that reaches a log statement first. If that is another test,
/// nobody hears the statement again. So this one exists before the first counter and stays.
static SILENT: LazyLock<Dispatch> =
    LazyLock::new(|| Dispatch::new(tracing_subscriber::registry().with(LevelFilter::OFF)));

/// The layer gets everything that this thread logs, until the caller drops the guard.
pub fn listen(layer: impl Layer<Registry> + Send + Sync) -> DefaultGuard {
    LazyLock::force(&SILENT);
    set_default(tracing_subscriber::registry().with(layer))
}

#[derive(Clone, Default)]
struct Work {
    connections: Arc<AtomicUsize>,
    queries: Arc<AtomicUsize>,
}

impl<S: tracing::Subscriber> Layer<S> for Work {
    fn enabled(&self, metadata: &tracing::Metadata<'_>, _: Context<'_, S>) -> bool {
        metadata.level() <= &Level::DEBUG
    }

    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        let counter = match event.metadata().target() {
            "mock::connection" => &self.connections,
            "sqlx::query" if !is_cleanup(event) => &self.queries,
            _ => return,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// The pool cleans a connection some time after the request that used it.
fn is_cleanup(event: &tracing::Event<'_>) -> bool {
    let mut cleanup = false;
    event.record(&mut |field: &Field, value: &dyn Debug| {
        cleanup |= field.name() == "summary" && format!("{value:?}").contains("RESET ROLE");
    });
    cleanup
}

impl Work {
    /// Counts until the caller drops the guard.
    fn of_this_thread() -> (Self, DefaultGuard) {
        let work = Self::default();
        (work.clone(), listen(work))
    }

    /// The work since the last call.
    fn take(&self) -> (usize, usize) {
        let take = |counter: &AtomicUsize| counter.swap(0, Ordering::Relaxed);
        (take(&self.connections), take(&self.queries))
    }
}

pub async fn work_for_connected_accounts(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let connected_account = async |fields: Value| -> Result<String> {
        let created = alice
            .post_json("/api/connected-accounts", fields, StatusCode::CREATED)
            .await?;
        Ok(json_str(&created["connected_account"], "id")?.to_owned())
    };
    let mailbox = connected_account(mail_payload("Mail", "super-secret-app-pw", "auto")).await?;
    let scans = connected_account(paperless_payload(env, "Scans")).await?;

    let search = "/api/connected-accounts/items/search";
    let listed = alice.post_json(search, json!({}), StatusCode::OK).await?;
    let listed = listed["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|hit| hit["connected_account_id"] == json!(mailbox))
        .map(|hit| json!({ "items": [hit["item"]] }))
        .context("a listed mail")?;

    let (work, _counting) = Work::of_this_thread();
    let item = |uid: u32| json!({ "item": mail(&mailbox, uid) });
    let items = |uids: &[u32]| json!({ "items": mails(&mailbox, uids) });
    let scan = lease(&scans);
    // The most connections and queries of each request. Raise a number only for work that people need. For Paperless,
    // each request to it counts: the document, its correspondent, its type, its tags, and the PDF.
    let requests = [
        ("search", json!({ "refresh": true }), (5, 11)),
        ("search", json!({}), (0, 11)),
        (
            "search",
            json!({ "connected_account_id": mailbox, "query": "receipt" }),
            (1, 11),
        ),
        ("preview", item(207), (1, 14)),
        // A list knows the import key. Without it, the mail server has to send the mail.
        ("dismiss", listed.clone(), (0, 15)),
        ("undismiss", listed, (0, 15)),
        ("dismiss", items(&[207]), (1, 27)),
        ("undismiss", items(&[207]), (1, 27)),
        ("dismiss", items(&[207, 207, 207]), (1, 27)),
        // One of the queries remembers which mails it has. New replies need three more: two compare
        // them with the saved ones, and one asks again who can read those.
        ("import", items(&[207]), (1, 26)),
        ("import", items(&[207]), (1, 11)),
        ("import", items(&[202, 203]), (1, 27)),
        ("import", items(&[202, 203, 204]), (1, 33)),
        ("preview", json!({ "item": scan }), (4, 14)),
        ("dismiss", json!({ "items": [scan] }), (0, 15)),
        ("import", json!({ "items": [scan] }), (5, 25)),
        ("import", json!({ "items": [scan] }), (4, 11)),
    ];
    for (path, body, limit) in requests {
        work.take();
        let url = format!("/api/connected-accounts/items/{path}");
        alice.post_json(&url, body, StatusCode::OK).await?;
        check(path, work.take(), limit);
    }
    for (imported, limit) in [(1, (1, 38)), (0, (1, 19))] {
        sqlx::query("UPDATE ingest.connected_accounts SET next_sync_at = NULL")
            .execute(&env.ephemeral_admin_pool)
            .await?;
        work.take();
        let outcomes = env.sync_engine.sync_due_connected_accounts().await?;
        check("sync", work.take(), limit);
        let documents: Vec<_> = outcomes
            .iter()
            .map(|done| done.imported_documents)
            .collect();
        assert_eq!(documents, [imported]);
    }
    Ok(())
}

fn check(what: &str, done: (usize, usize), limit: (usize, usize)) {
    println!("{what}: {done:?}");
    assert!(done.1 > 0, "{what}: the test sees no queries");
    assert_eq!(done.0 > 0, limit.0 > 0, "{what}: connections");
    assert!(
        done.0 <= limit.0 && done.1 <= limit.1,
        "{what}: {done:?} connections and queries instead of {limit:?}"
    );
}

pub fn another_thread_logs_first() -> Result<()> {
    let query = || tracing::debug!(target: "sqlx::query", summary = "SELECT");
    let (work, _counting) = Work::of_this_thread();
    std::thread::spawn(query)
        .join()
        .map_err(|_panic| anyhow::anyhow!("the other thread failed"))?;
    query();
    assert_eq!(work.take(), (0, 1));
    Ok(())
}
