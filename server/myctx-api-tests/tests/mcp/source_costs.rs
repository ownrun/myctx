//! How often a request opens a connection to another system and asks the database.
use std::fmt::Debug;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use http::StatusCode;
use myctx_test_support::fixtures::{TestServer, json_str};
use serde_json::{Value, json};
use tracing::dispatcher::DefaultGuard;
use tracing::field::Field;
use tracing::level_filters::LevelFilter;
use tracing::subscriber::set_default;
use tracing::{Dispatch, Level};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt as _};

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
    /// Counts until the caller drops the second value. With a single subscriber, `tracing` only asks the thread that
    /// reaches a log statement first. If that is another test, nobody hears the statement again. So there is a silent one
    /// too, and it comes first, because nothing is logged before the second one is there.
    fn of_this_thread() -> (Self, (Dispatch, DefaultGuard)) {
        let work = Self::default();
        let silent = Dispatch::new(tracing_subscriber::registry().with(LevelFilter::OFF));
        let counting = set_default(tracing_subscriber::registry().with(work.clone()));
        (work, (silent, counting))
    }

    /// The work since the last call.
    fn take(&self) -> (usize, usize) {
        let take = |counter: &AtomicUsize| counter.swap(0, Ordering::Relaxed);
        (take(&self.connections), take(&self.queries))
    }
}

pub async fn work_for_sources(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let source = async |fields: Value| -> Result<String> {
        let created = alice
            .post_json("/api/sources", fields, StatusCode::CREATED)
            .await?;
        Ok(json_str(&created["source"], "id")?.to_owned())
    };
    let mail = source(json!({
        "name": "Mail", "host": "imap.gmail.com", "username": "alice@gmail.com",
        "password": "super-secret-app-pw", "folders": ["INBOX"], "sync_mode": "auto"
    }))
    .await?;
    let scans = source(json!({
        "name": "Scans", "kind": "paperless", "base_url": "https://paperless.example.com",
        "api_token": "pl-test-token-secret", "save_pdf": true
    }))
    .await?;

    let (work, _counting) = Work::of_this_thread();
    let message = |uid: u32| json!({ "folder": "INBOX", "uid": uid, "uidvalidity": 9001 });
    let thread = |uids: &[u32]| json!({ "messages": uids.iter().map(|uid| message(*uid)).collect::<Value>() });
    let mails = format!("/api/sources/{mail}/emails");
    let documents = format!("/api/sources/{scans}/paperless");
    // The most connections and queries of each request. Raise a number only for work that people need.
    let requests = [
        (
            "/api/sources/feed".to_owned(),
            json!({ "refresh": true }),
            (2, 11),
        ),
        ("/api/sources/feed".to_owned(), json!({}), (0, 11)),
        (
            format!("{mails}/search"),
            json!({ "query": "receipt" }),
            (1, 11),
        ),
        (format!("{mails}/preview"), message(207), (1, 14)),
        (format!("{mails}/import"), message(207), (1, 25)),
        (format!("{mails}/import"), message(207), (1, 11)),
        (
            format!("{mails}/import-thread"),
            thread(&[202, 203]),
            (1, 26),
        ),
        (
            format!("{mails}/import-thread"),
            thread(&[202, 203, 204]),
            (1, 29),
        ),
        (
            format!("{documents}/preview"),
            json!({ "doc_id": 418 }),
            (1, 14),
        ),
        (
            format!("{documents}/import"),
            json!({ "doc_id": 418 }),
            (2, 24),
        ),
        (
            format!("{documents}/import"),
            json!({ "doc_id": 418 }),
            (1, 11),
        ),
    ];
    for (path, body, limit) in requests {
        work.take();
        alice.post_json(&path, body, StatusCode::OK).await?;
        check(&path, work.take(), limit);
    }
    for (imported, limit) in [(1, (1, 41)), (0, (1, 19))] {
        sqlx::query("UPDATE ingest.sources SET next_sync_at = NULL")
            .execute(&env.ephemeral_admin_pool)
            .await?;
        work.take();
        let outcomes = env.sync_engine.sync_due_sources().await?;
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
