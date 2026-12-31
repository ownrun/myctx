//! What people and assistants find, and what they may read, for documents and files.
use std::sync::Arc;

use anyhow::{Context, Result};
use http::StatusCode;
use myctx_records::files::{load_document_files, load_file_in_tx};
use myctx_search::Search;
use myctx_search::documents::{
    DocumentSortOrder, SearchDocumentsQuery, catalog, query_search_documents,
};
use myctx_search::lists::{ListQuery, RecordFilter, browse_in_tx, list_records};
use myctx_test_server::fixtures::{NewFile, TestServer, json_arr, json_str, protect, shown};
use myctx_types::{
    AgentId, ApprovalTime, AuthScope, EffectiveScopes, FILE_EXTRACTOR_VERSION, FileKind,
    RecordKind, RecordUuid, UserId,
};
use serde_json::{Value, json};
use sqlx::Executor;
use uuid::Uuid;

#[derive(Clone, Copy)]
struct Seed<'a> {
    kind: RecordKind,
    space: &'a str,
    title: &'a str,
    text: &'a str,
    tags: &'a [&'a str],
    prefix: &'a str,
    sensitive: bool,
    days_left: Option<i32>,
    attach_to: Option<RecordUuid>,
}

impl<'a> Seed<'a> {
    fn new(kind: RecordKind, space: &'a str, title: &'a str, text: &'a str) -> Self {
        Self {
            kind,
            space,
            title,
            text,
            tags: &[],
            prefix: "",
            sensitive: false,
            days_left: None,
            attach_to: None,
        }
    }
}

/// Add a record as this person. A file is a link to another system, which needs no contents.
async fn add(env: &TestServer, user: UserId, seed: Seed<'_>) -> Result<RecordUuid> {
    let is_file = seed.kind == RecordKind::File;
    let mut tx = env.begin_user_tx(user).await?;
    let id = RecordUuid::now_v7();
    let (body, sealed) = protect(&env.keys, id, seed.text, seed.sensitive)?;
    sqlx::query(
        "SELECT context.add_record($1, $2, $3, p_body => $4, p_tags => $5, p_prefix => $6, p_sensitive => $7,
                p_ends => now() + make_interval(days => $8), p_mime => $9, p_uri => $10, p_attach_to => $11,
                p_id => $12, p_sealed => $13)",
    )
    .bind(seed.kind.as_str())
    .bind(seed.space)
    .bind(seed.title)
    .bind(body)
    .bind(seed.tags)
    .bind(seed.prefix)
    .bind(seed.sensitive)
    .bind(seed.days_left)
    .bind(is_file.then_some("application/pdf"))
    .bind(is_file.then_some("paperless:doc/7"))
    .bind(seed.attach_to.map(RecordUuid::into_uuid))
    .bind(id.as_uuid())
    .bind(sealed)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

fn has(list: &[Value], key: &str, id: RecordUuid) -> bool {
    list.iter().any(|hit| hit[key] == json!(id))
}

/// An assistant pages through a list, picks a kind, and gets the versions and search aliases of a document.
pub async fn pages_and_versions(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    for (kind, title) in [
        (RecordKind::Document, "Tent list"),
        (RecordKind::Document, "Tent repair"),
        (RecordKind::File, "tent.pdf"),
    ] {
        let seed = Seed {
            prefix: "Camping",
            ..Seed::new(kind, &env.alice_space, title, "tent")
        };
        add(env, env.alice_id, seed).await?;
    }
    for (query, kind, expected) in [
        (None, None, 3),
        (Some("tent"), None, 3),
        (None, Some("document"), 2),
        (Some("tent"), Some("file"), 1),
    ] {
        let mut search = json!({ "query": query, "kind": kind, "prefix": "Camping", "limit": 1 });
        let mut seen = std::collections::HashSet::new();
        for shown in 1..=expected {
            let found = env.tool_ok(&jwt, "search_records", search.clone()).await?;
            assert_eq!(
                found.get("next_cursor").is_some(),
                shown < expected,
                "{found}"
            );
            assert!(found.get("narrow_search").is_none(), "{found}");
            search["cursor"] = found["next_cursor"].clone();
            seen.insert(found["records"][0]["id"].to_string());
        }
        assert_eq!(seen.len(), expected, "{query:?} {kind:?}");
    }
    // Titles that match less well than short notes keep their places from page to page.
    for n in 1..=20 {
        let (title, tags, text): (_, &'static [&'static str], _) = if n <= 12 {
            (format!("Lantern {n}"), &[], "wick and oil ".repeat(n * 40))
        } else {
            (
                format!("Note {n}"),
                &["lantern"],
                "lantern lantern lantern".to_owned(),
            )
        };
        let seed = Seed {
            tags,
            ..Seed::new(RecordKind::Document, &env.alice_space, &title, &text)
        };
        add(env, env.alice_id, seed).await?;
    }
    let mut seen = std::collections::HashSet::new();
    let mut search = json!({ "query": "lantern", "limit": 5 });
    for _ in 0..4 {
        let found = env.tool_ok(&jwt, "search_records", search.clone()).await?;
        search["cursor"] = found["next_cursor"].clone();
        seen.extend(
            json_arr(&found, "records")?
                .iter()
                .map(|hit| hit["title"].to_string()),
        );
    }
    assert_eq!(seen.len(), 20, "{seen:?}");
    paging_while_records_change(env).await?;

    let save = json!({
        "title": "Stove", "text": "Gas", "search_aliases": ["cooker"], "reason": "first"
    });
    let saved = env.tool_ok(&jwt, "save_record", save).await?;
    let id = json_str(&saved, "id")?;
    let save = json!({
        "id": id, "expected_revision": 1, "text": "Petrol", "search_aliases": ["burner"],
        "reason": "changed the fuel"
    });
    env.tool_ok(&jwt, "save_record", save).await?;
    let read = json!({ "id": id, "include_versions": true });
    let found = env.tool_ok(&jwt, "get_record", read.clone()).await?;
    assert_eq!(found["search_aliases"], json!(["burner"]));
    let versions: Vec<_> = json_arr(&found, "versions")?
        .iter()
        .map(|v| (&v["version"], &v["change_reason"], &v["changed_fields"]))
        .collect();
    assert_eq!(
        versions,
        [
            (&json!(2), &json!("changed the fuel"), &json!(["text"])),
            (&json!(1), &json!("first"), &json!([]))
        ]
    );
    let second = json!({ "id": id, "version": 2 });
    let second = env.tool_ok(&jwt, "get_record", second).await?;
    assert_eq!(second["changed_fields"], json!(["text"]), "{second}");
    let first = json!({ "id": id, "version": 1 });
    let first = env.tool_ok(&jwt, "get_record", first).await?;
    assert_eq!(first["text"], "Gas");
    assert!(first.get("search_aliases").is_none(), "{first}");
    assert!(first.get("versions").is_none(), "{first}");
    alice.set_sensitive(id, true).await?;
    let closed = env.tool_ok(&jwt, "get_record", read.clone()).await?;
    assert_eq!(closed.get("versions"), None, "{closed}");
    assert!(!closed.to_string().contains("changed the fuel"), "{closed}");
    let ask = json!({ "read_ids": [id], "reason": "test" });
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::TenMinutes)).await?;
    let open = env.tool_ok(&jwt, "get_record", read).await?;
    assert_eq!(open["text"], "Petrol", "{open}");
    assert_eq!(open["versions"][0]["change_reason"], "changed the fuel");
    assert_eq!(open["versions"][1]["change_reason"], "first", "{open}");
    assert_eq!(open["hidden_earlier_versions"], false);
    Ok(())
}

/// A cursor belongs to its inputs, and a record that leaves the list between two pages hides no other one.
async fn paging_while_records_change(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let search = json!({ "tags": ["lantern"], "limit": 3 });
    let first = env.tool_ok(&jwt, "search_records", search.clone()).await?;
    let on = |mut search: Value, page: &Value| {
        search["cursor"] = page["next_cursor"].clone();
        search
    };
    for other in [
        json!({ "limit": 3 }),
        json!({ "tags": ["lantern"], "query": "lantern" }),
        json!({ "tags": ["lantern"], "archived": "include" }),
    ] {
        env.tool_err(&jwt, "search_records", on(other, &first), "INVALID_INPUT")
            .await?;
    }
    let of_first = |key: &str| -> Result<Vec<Value>> {
        let hits = json_arr(&first, "records")?.iter();
        Ok(hits.map(|hit| hit[key].clone()).collect())
    };
    assert_eq!(of_first("title")?, ["Note 20", "Note 19", "Note 18"]);
    let archive = json!({ "ids": of_first("id")?, "action": "archive", "reason": "test" });
    env.tool_ok(&jwt, "manage_record", archive).await?;
    let next = env
        .tool_ok(&jwt, "search_records", on(search.clone(), &first))
        .await?;
    assert_eq!(next["records"][0]["title"], "Note 17", "{next}");

    for (archived, count) in [("exclude", 5), ("include", 8), ("only", 3)] {
        let args = json!({ "tags": ["lantern"], "limit": 30, "archived": archived });
        let found = env.tool_ok(&jwt, "search_records", args).await?;
        assert_eq!(json_arr(&found, "records")?.len(), count, "{archived}");
    }
    Ok(())
}

/// Files have the tags, dates, spaces and prefixes of documents, but no list or count of documents in the console may
/// show them. An assistant gets both when it browses by something that files have.
pub async fn files_stay_out_of_document_lists(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let contract = Seed {
        tags: &["car", "insurance"],
        prefix: "House",
        days_left: Some(10),
        ..Seed::new(
            RecordKind::Document,
            &env.alice_space,
            "Car insurance",
            "Renew it in time.",
        )
    };
    let id = add(env, env.alice_id, contract).await?;
    let lists = async || -> Result<Vec<Value>> {
        let space = &env.alice_space;
        let overview = alice
            .get_json(&format!("/api/content/overview?space={space}&prefix=house"))
            .await?;
        let mut seen = vec![overview["total_documents"].clone()];
        ["spaces", "prefixes", "circles"]
            .into_iter()
            .try_for_each(|key| -> Result<()> {
                let rows = json_arr(&overview, key)?.iter();
                seen.extend(rows.map(|row| row["document_count"].clone()));
                Ok(())
            })?;
        for query in [
            "",
            "tags=car",
            "prefix=House",
            "expiring_within_days=30",
            "expiring_within_days=30&prefix=house",
            "sort=title",
            "sort=expiring",
            "query=car",
        ] {
            let page = alice
                .get_json(&format!(
                    "/api/content/records?kind=document&space={space}&{query}"
                ))
                .await?;
            seen.push(page["records"][0]["id"].clone());
            seen.push(json!(json_arr(&page, "records")?.len()));
            seen.push(page["related_tags"].clone());
        }
        let relations = alice
            .get_json(&format!("/api/content/records/{id}/relations"))
            .await?;
        seen.push(relations["related"].clone());
        let orient = env.tool_ok(&jwt, "orient", json!({})).await?;
        seen.push(orient["tags"][0]["document_count"].clone());
        for args in [
            json!({ "kind": "document" }),
            json!({ "kind": "document", "space": space }),
        ] {
            seen.push(env.tool_ok(&jwt, "search_records", args).await?);
        }
        Ok(seen)
    };
    let before = lists().await?;
    assert_eq!(before[0], 1);
    for title in ["Car policy.pdf", "Car invoice.pdf", "Car photo.pdf"] {
        let file = Seed {
            kind: RecordKind::File,
            title,
            ..contract
        };
        add(env, env.alice_id, file).await?;
    }
    assert_eq!(before, lists().await?);
    let orient = env.tool_ok(&jwt, "orient", json!({})).await?;
    assert_eq!(orient["tags"][0]["file_count"], 3);
    let kinds = |rows: &Value, key: &str| {
        let is_file = |row: &&Value| row["kind"] == "file";
        json_arr(rows, key).map(|rows| (rows.len(), rows.iter().filter(is_file).count()))
    };
    assert_eq!(kinds(&orient, "expiring_soon")?, (4, 3));
    assert_eq!(kinds(&orient, "recent_records")?, (4, 3));
    for args in [
        json!({}),
        json!({ "tags": ["car"] }),
        json!({ "prefix": "house" }),
        json!({ "expiring_within_days": 30 }),
    ] {
        let found = env.tool_ok(&jwt, "search_records", args.clone()).await?;
        assert_eq!(kinds(&found, "records")?, (4, 3), "{args}");
    }
    let old = Seed {
        days_left: Some(2),
        ..Seed::new(RecordKind::File, &env.alice_space, "old pass.pdf", "")
    };
    let old = add(env, env.alice_id, old).await?;
    let archive = shown([(old, 1)], json!({}));
    alice
        .post_json("/api/content/records/archive", archive, StatusCode::OK)
        .await?;
    let args = json!({ "expiring_within_days": 30, "archived": "include" });
    let found = env.tool_ok(&jwt, "search_records", args).await?;
    assert_eq!(kinds(&found, "records")?, (5, 4), "{found}");
    assert_eq!(found["records"][0]["id"], json!(old), "{found}");

    let overview = alice
        .get_json(&format!("/api/content/overview?space={}", env.alice_space))
        .await?;
    assert_eq!(overview["total_files"], 3);
    // Tags and what ends soon are counted for both kinds.
    assert_eq!(overview["expiring_soon_count"], 4);
    assert_eq!(
        overview["tags"],
        json!([{ "tag": "car", "record_count": 4 }, { "tag": "insurance", "record_count": 4 }])
    );
    assert_eq!(overview["prefixes"][0]["file_count"], 3);
    let files = alice
        .get_json("/api/content/records?kind=file&prefix=house")
        .await?;
    assert_eq!(json_arr(&files, "records")?.len(), 3);
    Ok(())
}

/// A prefix is a filter for itself and what is below it, also for the counts of the first page.
pub async fn prefixes_filter_lists(env: &TestServer) -> Result<()> {
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    for (title, prefix, tag) in [
        ("Lease", "House", "contract"),
        ("Boiler manual", "House/Heating", "manual"),
        ("Greenhouse plan", "Houses", "garden"),
        ("Shopping list", "", "food"),
    ] {
        for kind in [RecordKind::Document, RecordKind::File] {
            let tags = &[tag];
            let seed = Seed {
                tags,
                prefix,
                days_left: Some(5),
                ..Seed::new(kind, &env.alice_space, title, "")
            };
            add(env, env.alice_id, seed).await?;
        }
    }
    let documents = alice
        .get_json("/api/content/records?kind=document&prefix=house&sort=title")
        .await?;
    let titles: Vec<_> = json_arr(&documents, "records")?
        .iter()
        .map(|row| &row["title"])
        .collect();
    assert_eq!(titles, ["Boiler manual", "Lease"]);
    let files = alice
        .get_json("/api/content/records?kind=file&prefix=house")
        .await?;
    assert_eq!(json_arr(&files, "records")?.len(), 2);
    let overview = alice.get_json("/api/content/overview?prefix=house").await?;
    assert_eq!(overview["expiring_soon_count"], 4);
    let tags: Vec<_> = json_arr(&overview, "tags")?
        .iter()
        .map(|row| &row["tag"])
        .collect();
    assert_eq!(tags, ["contract", "manual"]);

    // Without a space, those of all.
    let prefixes = "/api/content/overview";
    let listed = alice.get_json(prefixes).await?;
    let listed: Vec<_> = json_arr(&listed, "prefixes")?
        .iter()
        .map(|row| (&row["prefix"], &row["document_count"], &row["file_count"]))
        .map(|(prefix, documents, files)| json!([prefix, documents, files]))
        .collect();
    assert_eq!(
        listed,
        [
            json!(["House", 1, 1]),
            json!(["House/Heating", 1, 1]),
            json!(["Houses", 1, 1])
        ]
    );
    // Somebody else does not learn the names of prefixes.
    assert_eq!(bob.get_json(prefixes).await?["prefixes"], json!([]));
    Ok(())
}

/// The level of the assistant for the kind, the sensitivity of the record and the rights of the sign-in decide what
/// an assistant gets, for documents and files alike.
pub async fn finding_and_reading(env: &TestServer) -> Result<()> {
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let (jwt, bob_jwt) = (env.alice_jwt()?, env.bob_jwt()?);
    let path = {
        env.tool_ok(&jwt, "orient", json!({})).await?;
        let agents = alice.get_json("/api/agents").await?;
        let agent = agents.get(0).context("no assistant")?;
        format!("/api/agents/{}", json_str(agent, "id")?)
    };
    let set_level = async |revision: i32, level: &str| {
        let limits = json!({
            "revision": revision, "selected": false, "level": level, "records": [], "circles": []
        });
        alice.put_status(&path, limits, StatusCode::OK).await
    };
    for &kind in RecordKind::VARIANTS {
        for sensitive in [false, true] {
            let title = format!("Wombat {} {sensitive}", kind.as_str());
            let word = format!("quokka{}{sensitive}", kind.as_str());
            let text = format!("The code is {word}.");
            let seed = Seed {
                sensitive,
                ..Seed::new(kind, &env.alice_space, &title, &text)
            };
            let id = add(env, env.alice_id, seed).await?;
            let hits = async |jwt: &str, query: &str| -> Result<Vec<Value>> {
                let args = json!({ "query": query, "kind": kind });
                let found = env.tool_ok(jwt, "search_records", args).await?;
                let found = json_arr(&found, "records")?;
                Ok(found
                    .iter()
                    .filter(|hit| hit["id"] == json!(id))
                    .cloned()
                    .collect())
            };
            let open = async |jwt: &str| env.tool_ok(jwt, "get_record", json!({ "id": id })).await;
            let case = format!("{title}, by its text");

            // Everybody who sees the record finds it by its name.
            let named = hits(&jwt, &title).await?;
            assert_eq!(named.len(), 1, "{title}");
            assert_eq!(named[0]["needs_approval"], sensitive, "{title}");
            assert_eq!(named[0]["sensitive"], sensitive, "{title}");
            // Only a text that it may read finds the record, and shows in the results.
            assert_eq!(
                hits(&jwt, &word).await?.len(),
                usize::from(!sensitive),
                "{case}"
            );
            assert_eq!(named[0].to_string().contains(&word), !sensitive, "{case}");
            let opened = open(&jwt).await?;
            assert_eq!(opened["title"], title.as_str());
            assert_eq!(opened["needs_approval"], sensitive, "{title}");
            assert_eq!(opened.to_string().contains(&word), !sensitive, "{case}");
            assert_eq!(
                opened.get("text_total_chars").is_some(),
                !sensitive,
                "{title}"
            );

            // The person finds it by its text too, unless that is encrypted.
            let page = format!("/api/content/records?kind={kind}");
            let found = alice.get_json(&format!("{page}&query={word}")).await?;
            assert_eq!(
                has(json_arr(&found, "records")?, "id", id),
                !sensitive,
                "{case}"
            );
            let browsed = alice.get_json(&page).await?;
            assert_eq!(browsed.to_string().contains(&word), !sensitive, "{browsed}");
            let record = format!("/api/content/records/{id}");
            assert_eq!(alice.get_json(&record).await?["text"], text);
            let reads = alice.get_json(&format!("{record}/reads")).await?;
            assert_eq!(
                reads.as_array().map(Vec::len),
                Some(usize::from(sensitive)),
                "{reads}"
            );

            // Nobody else learns of it.
            assert!(hits(&bob_jwt, &title).await?.is_empty(), "{title}");
            env.tool_err(&bob_jwt, "get_record", json!({ "id": id }), "NOT_FOUND")
                .await?;
            let found = bob.get_json(&format!("{page}&query={word}")).await?;
            assert_eq!(found["records"], json!([]), "{case}");
            for path in [
                record.clone(),
                format!("{record}/relations"),
                format!("{record}?version=1"),
            ] {
                bob.get_status(&path, StatusCode::NOT_FOUND).await?;
            }
        }
    }

    // At the level Find, ordinary records are withheld like sensitive ones.
    set_level(0, "find").await?;
    for &kind in RecordKind::VARIANTS {
        let search = |query: &str| {
            let args = json!({ "query": query, "kind": kind });
            env.tool_ok(&jwt, "search_records", args)
        };
        let word = format!("quokka{}false", kind.as_str());
        assert_eq!(search(&word).await?["records"], json!([]));
        let title = format!("Wombat {} false", kind.as_str());
        let found = search(&title).await?;
        let hit = json_arr(&found, "records")?
            .iter()
            .find(|hit| hit["title"] == title.as_str())
            .context("found by its name")?;
        assert_eq!(hit["needs_approval"], true);
        let id = hit["id"].clone();
        let opened = env.tool_ok(&jwt, "get_record", json!({ "id": id })).await?;
        assert_eq!(opened["needs_approval"], true);
        assert!(!opened.to_string().contains(&word), "{opened}");
    }
    set_level(1, "read").await?;
    let args = json!({ "query": "quokkafilefalse" });
    let found = env.tool_ok(&jwt, "search_records", args).await?;
    assert_eq!(json_arr(&found, "records")?.len(), 1);
    Ok(())
}

/// A sign-in for files only learns nothing about documents, and one for documents only gets names of files.
pub async fn sign_in_rights_for_files(env: &TestServer) -> Result<()> {
    let document = Seed {
        tags: &["tax"],
        ..Seed::new(
            RecordKind::Document,
            &env.alice_space,
            "Tax return",
            "Numbat income",
        )
    };
    let document = add(env, env.alice_id, document).await?;
    let file = Seed {
        attach_to: Some(document),
        ..Seed::new(
            RecordKind::File,
            &env.alice_space,
            "payslip.pdf",
            "Bilby salary",
        )
    };
    let file = add(env, env.alice_id, file).await?;
    // The server asks for `context:read` at sign-in unless it is configured otherwise.
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    tx.execute("SET LOCAL myctx.scopes = 'vault:read'").await?;
    let opened = load_file_in_tx(&mut tx, file.into(), None, &env.keys)
        .await?
        .context("the file")?;
    assert_eq!(
        opened
            .contents
            .context("contents")?
            .description
            .context("description")?
            .as_ref()
            .expose(),
        "Bilby salary"
    );
    assert!(opened.attached_to.is_empty());
    let (tags, _) = catalog::load_catalog(&mut tx, None, 10).await?;
    let tags: Vec<_> = tags
        .iter()
        .map(|row| (row.tag.as_str(), row.document_count, row.file_count))
        .collect();
    assert_eq!(tags, [("(untagged)", 0, 1)], "tags of documents");
    tx.rollback().await?;

    // It finds the file, also by its text, and nothing of the document.
    let search = Search::new(Arc::default(), env.pools.clone(), env.keys.clone());
    env.tool_ok(&env.alice_jwt()?, "orient", json!({})).await?;
    let agents = env.alice_web().await?.get_json("/api/agents").await?;
    let agent = AgentId::try_new(json_str(&agents[0], "id")?)?;
    let scopes =
        EffectiveScopes::from_scopes([AuthScope::VaultRead])?.with_agent(Some(agent.clone()));
    let files_only = crate::alice_with(env, scopes);
    for (query, file_type, expected) in [
        (None, None, 1),
        (None, Some(FileKind::Pdf), 1),
        (Some("bilby"), None, 1),
        (Some("Tax return"), None, 0),
        (Some("Numbat"), None, 0),
    ] {
        let list = ListQuery {
            query: query.map(str::to_owned),
            filter: RecordFilter {
                file_type,
                ..RecordFilter::default()
            },
            limit: 10,
            ..ListQuery::default()
        };
        let found = Box::pin(list_records(&search, &files_only, list))
            .await?
            .rows;
        assert_eq!(found.len(), expected, "{query:?} {file_type:?}");
        assert!(found.iter().all(|hit| hit.id == file));
        assert!(found.iter().all(|hit| {
            hit.file
                .as_ref()
                .is_some_and(|file| file.attached_to.is_empty() && file.contents.is_some())
        }));
    }

    let documents_only = env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read")?;
    let id = json!({ "id": file });
    let opened = env.tool_ok(&documents_only, "get_record", id).await?;
    assert_eq!(opened["title"], "payslip.pdf");
    assert_eq!(opened["links"]["incoming"][0]["title"], "Tax return");
    assert_eq!(opened["needs_approval"], true);
    ["contents", "text", "version"]
        .into_iter()
        .for_each(|key| assert!(opened.get(key).is_none(), "{key} in {opened}"));
    let args = json!({ "query": "bilby" });
    let found = env.tool_ok(&documents_only, "search_records", args).await?;
    assert_eq!(found["records"], json!([]));
    // It finds the file on its document, but does not learn what kind of file it is.
    let on = json!({ "document_id": document });
    let found = env
        .tool_ok(&documents_only, "search_records", on.clone())
        .await?;
    let hit = &found["records"][0];
    assert_eq!(
        (&hit["id"], &hit["needs_approval"]),
        (&json!(file), &json!(true))
    );
    assert_eq!(hit["attached_to"][0]["id"], json!(document));
    assert!(hit.get("mime_type").is_none(), "{hit}");
    // The answer is the same for a type that the file does not have.
    for (query, left_out) in [
        (json!(null), json!(true)),
        (json!("payslip"), json!(true)),
        (json!("bilby"), json!(null)),
    ] {
        for file_type in ["pdf", "image"] {
            let args = json!({ "file_type": file_type, "query": query });
            let found = env.tool_ok(&documents_only, "search_records", args).await?;
            assert_eq!(found["records"], json!([]));
            assert_eq!(
                found["needs_approval_left_out"], left_out,
                "{query} {found}"
            );
        }
    }
    // The file that it cannot read takes no place from others: the search is not at its limit of one.
    let scopes = EffectiveScopes::from_scopes([AuthScope::ContextRead])?.with_agent(Some(agent));
    let payslips = SearchDocumentsQuery {
        query: Some("payslip".to_owned()),
        filter: RecordFilter {
            file_type: Some(FileKind::Pdf),
            ..RecordFilter::default()
        },
        sort: DocumentSortOrder::Relevance,
        sql_limit: 1,
    };
    let caller = crate::alice_with(env, scopes);
    let hits = Box::pin(query_search_documents(&search, &caller, payslips, 0..1)).await?;
    assert!(hits.rows.is_empty() && !hits.at_limit && hits.unreadable_left_out);

    let found = env.tool_ok(&env.alice_jwt()?, "search_records", on).await?;
    assert_eq!(json_arr(&found, "records")?.len(), 1, "{found}");
    assert_eq!(found["records"][0]["mime_type"], "application/pdf");

    // Neither the count nor the list of a shared document tells that it has a file that is not shared.
    let web = env.alice_web().await?;
    let path = format!("/api/content/records/{document}");
    let share = json!({ "member": env.bob_role, "role": "read" });
    web.share([document], share).await?;
    let bob = env.bob_web().await?;
    assert_eq!(bob.get_json(&path).await?["files"], json!([]));
    let list = bob
        .get_json("/api/content/records?kind=document&query=tax")
        .await?;
    assert_eq!(list["records"][0]["file_count"], 0);
    let files = bob
        .get_json(&format!(
            "/api/content/records?kind=file&document_id={document}"
        ))
        .await?;
    assert_eq!(files["records"], json!([]));
    Ok(())
}

/// A document shows the files attached last. The rest, and every match of a search, is one page further.
pub async fn many_files(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let document = Seed::new(RecordKind::Document, &env.alice_space, "Archive", "");
    let document = add(env, env.alice_id, document).await?;
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    sqlx::query(
        "SELECT context.add_record('file', $1, 'manyhits-' || n || '.txt', p_mime => 'text/plain', p_uri => 'paperless:doc/7',
                p_attach_to => $2) FROM generate_series(1, 120) n",
    )
    .bind(&env.alice_space)
    .bind(document.as_uuid())
    .execute(&mut *tx)
    .await?;
    // The files must not push a link to a document out of the list.
    let index: Uuid = sqlx::query_scalar("SELECT context.add_record('document', $1, 'Index')")
        .bind(&env.alice_space)
        .fetch_one(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO context.record_links (from_id, to_id, relation) VALUES ($1, $2, 'part_of')",
    )
    .bind(document.as_uuid())
    .bind(index)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let detail = alice
        .get_json(&format!("/api/content/records/{document}"))
        .await?;
    assert_eq!(json_arr(&detail, "files")?.len(), 50);
    let relations = alice
        .get_json(&format!("/api/content/records/{document}/relations"))
        .await?;
    let links = json_arr(&relations, "links")?;
    assert_eq!(
        links.len(),
        1,
        "attached files are not in the list of links"
    );
    assert_eq!(links[0]["document"]["id"], index.to_string());
    // A list goes to its end, and a search to its best hundred.
    for (filter, pages) in [
        ("query=manyhits&file_type=text".to_owned(), vec![50, 50]),
        (format!("document_id={document}"), vec![50, 50, 20]),
        ("file_type=text".to_owned(), vec![50, 50, 20]),
    ] {
        let mut names = std::collections::HashSet::new();
        let mut cursor = String::new();
        let all = pages.iter().sum::<usize>();
        for expected in pages {
            let page = alice
                .get_json(&format!(
                    "/api/content/records?limit=50&{filter}&cursor={cursor}"
                ))
                .await?;
            let files = json_arr(&page, "records")?;
            assert_eq!(files.len(), expected, "{filter}");
            names.extend(files.iter().map(|file| file["title"].to_string()));
            cursor = page["next_cursor"].as_str().unwrap_or_default().to_owned();
            assert_eq!(cursor.is_empty(), names.len() == all, "{filter}");
            assert_eq!(
                page["narrow_search"] == true,
                names.len() == 100 && all == 100,
                "{filter}"
            );
        }
        assert_eq!(names.len(), all, "{filter}");
    }

    let jwt = env.alice_jwt()?;
    let read = json!({ "id": document });
    let read = env.tool_ok(&jwt, "get_record", read).await?;
    assert_eq!(json_arr(&read, "files")?.len(), 50);
    assert_eq!(read["files_has_more"], true);

    // The kind is a filter of the list, so it must reach behind any number of newer hits.
    let old = Seed::new(RecordKind::File, &env.alice_space, "invoice.pdf", "");
    let old = add(env, env.alice_id, old).await?;
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    sqlx::query(
        "SELECT context.add_record('file', $1, 'invoice ' || n || '.png', p_mime => 'image/png', p_uri => 'paperless:doc/7')
         FROM generate_series(1, 1001) n",
    )
    .bind(&env.alice_space)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let found = alice
        .get_json("/api/content/records?query=invoice&file_type=pdf")
        .await?;
    let files = json_arr(&found, "records")?;
    assert_eq!(files.len(), 1, "{found}");
    assert!(has(files, "id", old), "{found}");
    // The newest files are on no document.
    let search = json!({ "document_id": document, "limit": 1 });
    let on = env.tool_ok(&jwt, "search_records", search).await?;
    assert_eq!(on["records"][0]["attached_to"][0]["id"], json!(document));
    Ok(())
}

/// A list checks the access once and reads the texts of one page, however many records there are.
pub async fn lists_read_one_page(env: &TestServer) -> Result<()> {
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    sqlx::query(
        "SELECT context.add_record('document', $1, 'Note ' || n) FROM generate_series(1, 300) n",
    )
    .bind(&env.alice_space)
    .execute(&mut *tx)
    .await?;
    tx.execute("RESET ROLE; SET LOCAL track_functions = 'all'; SET LOCAL ROLE myctx_user")
        .await?;
    let calls = "SELECT coalesce(sum(calls), 0)::bigint FROM pg_stat_xact_user_functions
                 WHERE funcname IN ('my_record_access', 'may_read', 'person_name', 'record_key')";
    let before: i64 = sqlx::query_scalar(calls).fetch_one(&mut *tx).await?;
    let list = ListQuery {
        filter: RecordFilter {
            space: Some(env.alice_space.clone()),
            ..RecordFilter::default()
        },
        limit: 10,
        ..ListQuery::default()
    };
    assert_eq!(browse_in_tx(&mut tx, list).await?.rows.len(), 10);
    let after: i64 = sqlx::query_scalar(calls).fetch_one(&mut *tx).await?;
    // Each of the four once or twice for a row that is shown.
    assert!(
        (1..=100).contains(&(after - before)),
        "{} calls",
        after - before
    );
    Ok(())
}

/// Search finds a page of a file with all words, and shows the part that has them. The text of a sensitive file is
/// found only by people.
pub async fn pages_of_files(env: &TestServer) -> Result<()> {
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let jwt = env.alice_jwt()?;
    let document = Seed::new(RecordKind::Document, &env.alice_space, "Proofs", "");
    let document = add(env, env.alice_id, document).await?;
    let file = NewFile {
        space: &env.alice_space,
        filename: "solo-proof.pdf",
        mime_type: "application/pdf",
        sensitive: false,
        attach_to: Some(document.into_uuid()),
    };
    let file = env.add_file(env.alice_id, file, b"%PDF-1.4\n").await?;
    let long = format!(
        "longproof {}sectionproof of the longproof",
        "filler ".repeat(4000)
    );
    for (page, text) in [(2, "A rare verificationphrase here"), (3, &long)] {
        sqlx::query(
            "INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
             SELECT id, record_id, $2, $3, $4 FROM context.record_versions WHERE record_id = $1",
        )
        .bind(file.as_uuid())
        .bind(FILE_EXTRACTOR_VERSION)
        .bind(page)
        .bind(text)
        .execute(&env.ephemeral_admin_pool)
        .await?;
    }
    let search = async |query: &str| -> Result<[Value; 2]> {
        let args = json!({ "query": query, "file_type": "pdf" });
        Ok([
            alice
                .get_json(&format!("/api/content/records?kind=file&query={query}"))
                .await?,
            env.tool_ok(&jwt, "search_records", args).await?,
        ])
    };
    for (query, page, excerpt) in [
        (
            "verificationphrase RARE",
            2,
            "A rare verificationphrase here",
        ),
        // Not the first word of a long page.
        ("longproof sectionproof", 3, "sectionproof of the longproof"),
    ] {
        search(query)
            .await?
            .iter()
            .try_for_each(|found| -> Result<()> {
                let hit = &found["records"][0];
                assert_eq!((&hit["id"], &hit["page"]), (&json!(file), &json!(page)));
                assert!(json_str(hit, "excerpt")?.ends_with(excerpt), "{hit}");
                Ok(())
            })?;
        let hidden = bob
            .get_json(&format!("/api/content/records?kind=file&query={query}"))
            .await?;
        assert_eq!(hidden["records"], json!([]));
        // The document of the file does not have the words.
        let documents = alice
            .get_json(&format!("/api/content/records?kind=document&query={query}"))
            .await?;
        assert_eq!(documents["records"], json!([]));
        // A search of both kinds finds the file with its page. Somebody else does not find it.
        let path = format!("/api/content/records?query={query}");
        let hit = &alice.get_json(&path).await?["records"][0];
        assert_eq!((&hit["id"], &hit["kind"]), (&json!(file), &json!("file")));
        assert_eq!(hit["page"], json!(page));
        assert!(json_str(hit, "excerpt")?.ends_with(excerpt), "{hit}");
        assert_eq!(bob.get_json(&path).await?["records"], json!([]));
    }
    // An archived file is found by its pages too, but only with the filter.
    let manage = |action| {
        let call = json!({ "ids": [file], "action": action, "reason": "test" });
        env.tool_ok(&jwt, "manage_record", call)
    };
    manage("archive").await?;
    assert_eq!(
        search("verificationphrase")
            .await?
            .map(|found| found["records"].clone()),
        [json!([]), json!([])]
    );
    let words = "verificationphrase";
    let args = json!({ "query": words, "file_type": "pdf", "archived": "only" });
    [
        alice
            .get_json(&format!(
                "/api/content/records?kind=file&query={words}&archived=only"
            ))
            .await?,
        env.tool_ok(&jwt, "search_records", args).await?,
    ]
    .iter()
    .for_each(|found| {
        let hit = &found["records"][0];
        assert_eq!((&hit["id"], &hit["page"]), (&json!(file), &json!(2)));
    });
    manage("restore").await?;
    let named = alice.get_json("/api/content/records?query=proofs").await?;
    assert_eq!(named["records"][0]["id"], json!(document));

    alice.set_sensitive(&file.to_string(), true).await?;
    let found = alice
        .get_json("/api/content/records?query=verificationphrase")
        .await?;
    assert_eq!(found["records"], json!([]));
    let [web, assistant] = search("verificationphrase").await?;
    assert_eq!(web["records"], json!([]));
    assert_eq!(assistant["records"], json!([]));
    // What kind of file it is belongs to its contents, so the assistant finds it only by the name.
    let [_, by_type] = search("solo-proof.pdf").await?;
    assert_eq!(by_type["records"], json!([]));
    assert_eq!(by_type["needs_approval_left_out"], true, "{by_type}");
    let args = json!({ "query": "solo-proof.pdf" });
    let by_name = env.tool_ok(&jwt, "search_records", args).await?;
    let hit = &by_name["records"][0];
    assert_eq!(
        (&hit["id"], &hit["needs_approval"]),
        (&json!(file), &json!(true))
    );
    assert!(hit.get("excerpt").is_none(), "{hit}");
    Ok(())
}

/// The archive hides a record from lists. The trash hides it from everybody, also from its owner outside the trash.
pub async fn archived_and_deleted(env: &TestServer) -> Result<()> {
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let jwt = env.alice_jwt()?;
    for &kind in RecordKind::VARIANTS {
        let title = format!("Numbat {}", kind.as_str());
        let tags = &["numbat"];
        let seed = Seed {
            tags,
            prefix: "Numbats",
            ..Seed::new(kind, &env.alice_space, &title, "Text")
        };
        let id = add(env, env.alice_id, seed).await?;
        let record = format!("/api/content/records/{id}");
        // By the list, by a search and by an assistant.
        let found = async || -> Result<[bool; 3]> {
            let listed = alice.get_json("/api/content/records").await?;
            let searched = alice
                .get_json(&format!("/api/content/records?kind={kind}&query=numbat"))
                .await?;
            let assistant = env
                .tool_ok(&jwt, "search_records", json!({ "query": "numbat" }))
                .await?;
            Ok([
                has(json_arr(&listed, "records")?, "id", id),
                has(json_arr(&searched, "records")?, "id", id),
                has(json_arr(&assistant, "records")?, "id", id),
            ])
        };
        assert_eq!(found().await?, [true; 3], "{title}");

        let change = shown([(id, 1)], json!({}));
        alice
            .post_json("/api/content/records/archive", change, StatusCode::OK)
            .await?;
        assert_eq!(found().await?, [false; 3], "{title}");
        // Whoever has the ID can still open it.
        let page = alice.get_json(&record).await?;
        assert!(page["archived_at"].is_string(), "{page}");
        let open = json!({ "id": id });
        assert!(env.tool_ok(&jwt, "get_record", open.clone()).await?["archived_at"].is_string());
        // Somebody who gets access later can open it too, as those who had it before.
        let mut tx = env.begin_user_tx(env.alice_id).await?;
        sqlx::query(
            "INSERT INTO context.record_members (record_id, user_id, role) VALUES ($1, $2, 'read')",
        )
        .bind(id.as_uuid())
        .bind(env.bob_id.as_uuid())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        bob.get_status(&record, StatusCode::OK).await?;

        let change = shown([(id, page["revision"].clone())], json!({}));
        alice.delete(change).await?;
        assert_eq!(found().await?, [false; 3], "{title}");
        env.tool_err(&jwt, "get_record", open, "NOT_FOUND").await?;
        for path in [
            record.clone(),
            format!("{record}/versions"),
            format!("{record}/relations"),
        ] {
            alice.get_status(&path, StatusCode::NOT_FOUND).await?;
        }
    }
    let documents = alice
        .get_json("/api/content/records?archived=include")
        .await?;
    assert_eq!(documents["records"], json!([]));
    let overview = alice.get_json("/api/content/overview").await?;
    [
        "total_documents",
        "total_files",
        "archived_count",
        "archived_file_count",
    ]
    .into_iter()
    .for_each(|count| assert_eq!(overview[count], 0, "{count}"));
    ["tags", "prefixes"]
        .into_iter()
        .for_each(|list| assert_eq!(overview[list], json!([]), "{list}"));
    Ok(())
}

/// The description of a file is its text. Lists leave out that of a sensitive one, because only opening it is logged.
pub async fn lists_hide_sensitive_descriptions(env: &TestServer) -> Result<()> {
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let seed = |kind, title, text| Seed::new(kind, "family", title, text);
    let trip = add(
        env,
        env.alice_id,
        seed(RecordKind::Document, "Trip", "To the sea"),
    )
    .await?;
    for (title, text, sensitive) in [
        ("codes.pdf", "The door code is 1234", true),
        ("map.pdf", "All the beaches", false),
        ("ticket.pdf", "", false),
    ] {
        let file = Seed {
            sensitive,
            attach_to: Some(trip),
            ..seed(RecordKind::File, title, text)
        };
        add(env, env.alice_id, file).await?;
    }
    let reads = async || -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT count(*) FROM context.audit_log WHERE action = 'READ'")
                .fetch_one(&env.ephemeral_admin_pool)
                .await?,
        )
    };
    for (path, rows) in [
        ("/api/content/records?kind=file".to_owned(), "records"),
        (
            "/api/content/records?kind=file&query=pdf".to_owned(),
            "records",
        ),
        (format!("/api/content/records/{trip}"), "files"),
    ] {
        let page = bob.get_json(&path).await?;
        // Neither in a snippet.
        assert!(!page.to_string().contains("door code"), "{path}: {page}");
        let mut files: Vec<_> = json_arr(&page, rows)?
            .iter()
            .map(|row| row.get("file").unwrap_or(row))
            .map(|file| (&file["filename"], &file["description"]))
            .collect();
        files.sort_unstable_by_key(|(name, _)| name.to_string());
        assert_eq!(
            files,
            [
                (&json!("codes.pdf"), &json!("")),
                (&json!("map.pdf"), &json!("All the beaches")),
                (&json!("ticket.pdf"), &json!(""))
            ],
            "{path}"
        );
    }
    // The console shows a hidden one like an empty one, but the server knows the difference.
    let mut tx = env.begin_user_tx(env.bob_id).await?;
    let (mut files, _) = load_document_files(&mut tx, trip).await?;
    tx.rollback().await?;
    files.sort_unstable_by(|a, b| a.filename.cmp(&b.filename));
    let descriptions: Vec<_> = files
        .iter()
        .filter_map(|file| file.contents.as_ref())
        .map(|contents| {
            contents
                .description
                .as_ref()
                .map(|text| text.as_ref().expose())
        })
        .collect();
    assert_eq!(descriptions, [None, Some("All the beaches"), Some("")]);
    assert_eq!(reads().await?, 0);
    let list = alice
        .get_json("/api/content/records?kind=file&query=codes")
        .await?;
    let id = json_str(&list["records"][0], "id")?;
    let opened = bob.get_json(&format!("/api/content/records/{id}")).await?;
    assert_eq!(opened["contents"]["description"], "The door code is 1234");
    assert_eq!(reads().await?, 1);
    Ok(())
}
