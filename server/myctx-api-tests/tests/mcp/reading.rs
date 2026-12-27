//! What people and assistants find, and what they may read, for documents and files.
use anyhow::{Context, Result};
use http::StatusCode;
use myctx_store::documents::{
    BrowseDocumentsQuery, DocumentSortOrder, catalog, query_browse_documents,
};
use myctx_store::files::{FileFilter, FileSearch, browse_files, load_file};
use myctx_test_support::fixtures::{NewFile, TestServer, json_arr, json_str, protect};
use myctx_types::{FILE_EXTRACTOR_VERSION, RecordKind, RecordUuid, UserId};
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
    let (body, sealed) = protect(env.pools.keys(), id, seed.text, seed.sensitive)?;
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
        let page = async |offset: i32| {
            let search = json!({
                "query": query, "kind": kind, "prefix": "Camping", "limit": 1, "offset": offset
            });
            env.tool_ok(&jwt, "search_records", search).await
        };
        let mut seen = std::collections::HashSet::new();
        for offset in 0..expected {
            let found = page(offset).await?;
            let last = offset + 1 == expected;
            assert_eq!(found["has_more"], !last, "{found}");
            assert_eq!(
                found.get("next_offset"),
                (!last).then_some(&json!(offset + 1)),
                "{found}"
            );
            seen.insert(found["records"][0]["id"].to_string());
        }
        assert_eq!(seen.len(), usize::try_from(expected)?, "{query:?} {kind:?}");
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
    for offset in [0, 5, 10, 15] {
        let search = json!({ "query": "lantern", "limit": 5, "offset": offset });
        let found = env.tool_ok(&jwt, "search_records", search).await?;
        seen.extend(
            json_arr(&found, "records")?
                .iter()
                .map(|hit| hit["title"].to_string()),
        );
    }
    assert_eq!(seen.len(), 20, "{seen:?}");
    for (query, offset) in [(Some("tent"), 100), (None, 1000)] {
        let search = json!({ "query": query, "offset": offset });
        env.tool_err(&jwt, "search_records", search, "INVALID_INPUT")
            .await?;
    }

    let save = json!({
        "title": "Stove", "body": "Gas", "search_aliases": ["cooker"], "reason": "first"
    });
    let saved = env.tool_ok(&jwt, "save_record", save).await?;
    let id = json_str(&saved, "id")?;
    let save = json!({
        "id": id, "expected_revision": 1, "body": "Petrol", "search_aliases": ["burner"],
        "reason": "changed the fuel"
    });
    env.tool_ok(&jwt, "save_record", save).await?;
    let read = json!({ "id": id, "include_versions": true });
    let found = env.tool_ok(&jwt, "get_record", read.clone()).await?;
    assert_eq!(found["search_aliases"], json!(["burner"]));
    let versions: Vec<_> = json_arr(&found, "versions")?
        .iter()
        .map(|v| (&v["version"], &v["change_reason"]))
        .collect();
    assert_eq!(
        versions,
        [
            (&json!(2), &json!("changed the fuel")),
            (&json!(1), &json!("first"))
        ]
    );
    let first = json!({ "id": id, "version": 1 });
    let first = env.tool_ok(&jwt, "get_record", first).await?;
    assert_eq!(first["body"], "Gas");
    assert!(first.get("search_aliases").is_none(), "{first}");
    assert!(first.get("versions").is_none(), "{first}");
    alice.set_sensitive(id, true).await?;
    let closed = env.tool_ok(&jwt, "get_record", read).await?;
    assert_eq!(closed.get("versions"), None, "{closed}");
    assert!(!closed.to_string().contains("changed the fuel"), "{closed}");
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
        let mut seen = vec![
            overview["total_documents"].clone(),
            overview["expiring_soon_count"].clone(),
            overview["tags"].clone(),
        ];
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
            "expiring_days=30",
            "expiring_days=30&prefix=house",
            "sort=title",
            "sort=expiring",
            "q=car",
        ] {
            let page = alice
                .get_json(&format!("/api/content/documents?space={space}&{query}"))
                .await?;
            seen.push(page["documents"][0]["id"].clone());
            seen.push(json!(json_arr(&page, "documents")?.len()));
            seen.push(page["related_tags"].clone());
        }
        let relations = alice
            .get_json(&format!("/api/content/records/{id}/relations"))
            .await?;
        seen.push(relations["related"].clone());
        let orient = env.tool_ok(&jwt, "orient", json!({})).await?;
        seen.push(orient["catalog"][0]["document_count"].clone());
        seen.push(orient["recent_documents"].clone());
        for args in [json!({}), json!({ "space": space })] {
            seen.push(env.tool_ok(&jwt, "search_records", args).await?);
        }
        Ok(seen)
    };
    let before = lists().await?;
    assert_eq!(before[0], 1);
    assert_eq!(before[1], 1);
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
    assert_eq!(orient["catalog"][0]["file_count"], 3);
    let kinds = |rows: &Value, key: &str| {
        let is_file = |row: &&Value| row["kind"] == "file";
        json_arr(rows, key).map(|rows| (rows.len(), rows.iter().filter(is_file).count()))
    };
    assert_eq!(kinds(&orient, "expiring_soon")?, (4, 3));
    for args in [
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
    let archive = json!({ "expected_revision": 1 });
    let path = format!("/api/content/records/{old}/archive");
    alice.post_json(&path, archive, StatusCode::OK).await?;
    let args = json!({ "expiring_within_days": 30, "include_archived": true });
    let found = env.tool_ok(&jwt, "search_records", args).await?;
    assert_eq!(kinds(&found, "records")?, (5, 4), "{found}");
    assert_eq!(found["records"][0]["id"], json!(old), "{found}");

    let overview = alice
        .get_json(&format!("/api/content/overview?space={}", env.alice_space))
        .await?;
    assert_eq!(overview["total_files"], 3);
    assert_eq!(overview["prefixes"][0]["file_count"], 3);
    let files = alice.get_json("/api/content/files?prefix=house").await?;
    assert_eq!(json_arr(&files, "files")?.len(), 3);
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
        .get_json("/api/content/documents?prefix=house&sort=title")
        .await?;
    let titles: Vec<_> = json_arr(&documents, "documents")?
        .iter()
        .map(|row| &row["title"])
        .collect();
    assert_eq!(titles, ["Boiler manual", "Lease"]);
    let files = alice.get_json("/api/content/files?prefix=house").await?;
    assert_eq!(json_arr(&files, "files")?.len(), 2);
    let overview = alice.get_json("/api/content/overview?prefix=house").await?;
    assert_eq!(overview["expiring_soon_count"], 2);
    let tags: Vec<_> = json_arr(&overview, "tags")?
        .iter()
        .map(|row| &row["tag"])
        .collect();
    assert_eq!(tags, ["contract", "manual"]);

    let prefixes = format!("/api/content/prefixes?space={}", env.alice_space);
    let listed = alice.get_json(&prefixes).await?;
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
    assert_eq!(bob.get_json(&prefixes).await?["prefixes"], json!([]));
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
            "revision": revision, "selected": false, "documents": level, "files": level, "records": [], "circles": []
        });
        alice.put_status(&path, limits, StatusCode::OK).await
    };
    let tools = [
        (
            RecordKind::Document,
            "search_records",
            "records",
            "id",
            "get_record",
            "id",
        ),
        (
            RecordKind::File,
            "search_files",
            "files",
            "file_id",
            "get_file",
            "file_id",
        ),
    ];
    let web_list = |kind| match kind {
        RecordKind::Document => ("/api/content/documents", "documents"),
        RecordKind::File => ("/api/content/files", "files"),
    };
    for (kind, search, list, key, get, arg) in tools {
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
                let found = env.tool_ok(jwt, search, json!({ "query": query })).await?;
                let found = json_arr(&found, list)?;
                Ok(found
                    .iter()
                    .filter(|hit| hit[key] == json!(id))
                    .cloned()
                    .collect())
            };
            let open = async |jwt: &str| env.tool_ok(jwt, get, json!({ arg: id })).await;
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
            assert!(opened["title"].is_string() || opened["filename"].is_string());
            assert_eq!(opened["needs_approval"], sensitive, "{title}");
            assert_eq!(opened.to_string().contains(&word), !sensitive, "{case}");
            if kind == RecordKind::Document {
                assert_eq!(
                    opened.get("body_total_chars").is_some(),
                    !sensitive,
                    "{title}"
                );
            }

            // The person finds it by its text too, unless that is encrypted.
            let (page, rows) = web_list(kind);
            let found = alice.get_json(&format!("{page}?q={word}")).await?;
            assert_eq!(has(json_arr(&found, rows)?, "id", id), !sensitive, "{case}");
            if kind == RecordKind::Document {
                let browsed = alice.get_json(page).await?;
                assert_eq!(browsed.to_string().contains(&word), !sensitive, "{browsed}");
            }
            let record = format!("/api/content/records/{id}");
            assert_eq!(alice.get_json(&record).await?["body"], text);
            let reads = alice.get_json(&format!("{record}/reads")).await?;
            assert_eq!(
                reads.as_array().map(Vec::len),
                Some(usize::from(sensitive)),
                "{reads}"
            );

            // Nobody else learns of it.
            assert!(hits(&bob_jwt, &title).await?.is_empty(), "{title}");
            env.tool_err(&bob_jwt, get, json!({ arg: id }), "NOT_FOUND")
                .await?;
            let found = bob.get_json(&format!("{page}?q={word}")).await?;
            assert_eq!(found[rows], json!([]), "{case}");
            for path in [
                record.clone(),
                format!("{record}/relations"),
                format!("{record}/versions/1"),
            ] {
                bob.get_status(&path, StatusCode::NOT_FOUND).await?;
            }
        }
    }

    // At the level Find, ordinary records are withheld like sensitive ones.
    set_level(0, "find").await?;
    for (kind, search, list, _, get, arg) in tools {
        let word = format!("quokka{}false", kind.as_str());
        let found = env.tool_ok(&jwt, search, json!({ "query": word })).await?;
        assert_eq!(found[list], json!([]));
        let title = format!("Wombat {} false", kind.as_str());
        let found = env.tool_ok(&jwt, search, json!({ "query": title })).await?;
        let hit = json_arr(&found, list)?
            .iter()
            .find(|hit| hit["title"] == title.as_str() || hit["filename"] == title.as_str())
            .context("found by its name")?;
        assert_eq!(hit["needs_approval"], true);
        let id = hit.get("file_id").unwrap_or(&hit["id"]).clone();
        let opened = env.tool_ok(&jwt, get, json!({ arg: id })).await?;
        assert_eq!(opened["needs_approval"], true);
        assert!(!opened.to_string().contains(&word), "{opened}");
    }
    set_level(1, "read").await?;
    let args = json!({ "query": "quokkafilefalse" });
    let found = env.tool_ok(&jwt, "search_files", args).await?;
    assert_eq!(json_arr(&found, "files")?.len(), 1);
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
    let opened = load_file(&mut tx, file.into(), None, env.pools.keys())
        .await?
        .context("the file")?;
    assert_eq!(
        opened.contents.context("contents")?.description,
        "Bilby salary"
    );
    assert!(opened.attached_to.is_empty());
    for (query, expected) in [("bilby", 1), ("Tax return", 0), ("Numbat", 0)] {
        let search = FileSearch::new(Some(query.into()), FileFilter::default(), None, 10)?;
        let found = browse_files(&mut tx, search).await?.files;
        assert_eq!(found.len(), expected, "{query}");
        assert!(found.iter().all(|hit| hit.file.attached_to.is_empty()));
    }
    let (tags, _) = catalog::load_catalog(&mut tx, None, 10).await?;
    let tags: Vec<_> = tags
        .iter()
        .map(|row| (row.tag.as_str(), row.document_count, row.file_count))
        .collect();
    assert_eq!(tags, [("(untagged)", 0, 1)], "tags of documents");
    tx.rollback().await?;

    let documents_only = env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read")?;
    let id = json!({ "file_id": file });
    let opened = env.tool_ok(&documents_only, "get_file", id).await?;
    assert_eq!(opened["filename"], "payslip.pdf");
    assert_eq!(opened["attached_to"][0]["title"], "Tax return");
    assert_eq!(opened["needs_approval"], true);
    ["description", "mime_type", "size_bytes", "external_uri"]
        .into_iter()
        .for_each(|key| assert!(opened.get(key).is_none(), "{key} in {opened}"));
    let args = json!({ "query": "bilby" });
    let found = env.tool_ok(&documents_only, "search_files", args).await?;
    assert_eq!(found["files"], json!([]));

    // Neither the count nor the list of a shared document tells that it has a file that is not shared.
    let web = env.alice_web().await?;
    let path = format!("/api/content/records/{document}");
    let share = json!({ "member": env.bob_role, "role": "read" });
    web.post_status(&format!("{path}/members"), share, StatusCode::CREATED)
        .await?;
    let bob = env.bob_web().await?;
    assert_eq!(bob.get_json(&path).await?["files"], json!([]));
    let list = bob.get_json("/api/content/documents?q=tax").await?;
    assert_eq!(list["documents"][0]["file_count"], 0);
    let files = bob
        .get_json(&format!("/api/content/files?document={document}"))
        .await?;
    assert_eq!(files["files"], json!([]));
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
    for filter in [
        "q=manyhits&kind=text".to_owned(),
        format!("document={document}"),
    ] {
        let mut names = std::collections::HashSet::new();
        let mut before = String::new();
        for expected in [50, 50, 20] {
            let page = alice
                .get_json(&format!("/api/content/files?limit=50&{filter}{before}"))
                .await?;
            let files = json_arr(&page, "files")?;
            assert_eq!(files.len(), expected, "{filter}");
            names.extend(files.iter().map(|file| file["filename"].to_string()));
            let cursor = page["next_cursor"].as_str().unwrap_or_default();
            let cursor: String = url::form_urlencoded::byte_serialize(cursor.as_bytes()).collect();
            before = format!("&before={cursor}");
        }
        assert_eq!(names.len(), 120, "{filter}");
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
        .get_json("/api/content/files?q=invoice&kind=pdf")
        .await?;
    let files = json_arr(&found, "files")?;
    assert_eq!(files.len(), 1, "{found}");
    assert!(has(files, "id", old), "{found}");

    // The last page that an assistant can get says that there is more.
    for (query, offset) in [(Some("invoice"), 90), (None, 990)] {
        let search = json!({ "query": query, "kind": "file", "limit": 10, "offset": offset });
        let page = env.tool_ok(&jwt, "search_records", search).await?;
        assert_eq!(json_arr(&page, "records")?.len(), 10);
        assert_eq!(page["has_more"], true, "{query:?}");
        assert!(page.get("next_offset").is_none(), "{query:?}");
    }
    // The newest files are on no document.
    let search = json!({ "document_id": document, "limit": 1 });
    let on = env.tool_ok(&jwt, "search_files", search).await?;
    assert_eq!(
        on["files"][0]["attached_to"][0]["document_id"],
        json!(document)
    );
    Ok(())
}

/// A list checks the access once and reads the texts of one page, however many records there are.
pub async fn lists_read_one_page(env: &TestServer) -> Result<()> {
    let mut tx = env.ephemeral_admin_pool.begin().await?;
    sqlx::query(
        "SELECT set_config('myctx.user_id', $1, true), set_config('myctx.scopes', 'console:full', true)",
    )
    .bind(env.alice_id.as_uuid().to_string())
    .execute(&mut *tx)
    .await?;
    tx.execute("SET LOCAL ROLE myctx_user").await?;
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
    let rows = query_browse_documents(
        &mut tx,
        &BrowseDocumentsQuery {
            include_archived: false,
            space: Some(&env.alice_space),
            prefix: None,
            tags: None,
            origin: None,
            source_prefix: None,
            sort: DocumentSortOrder::Updated,
            limit: 10,
            offset: 0,
        },
    )
    .await?;
    assert_eq!(rows.len(), 10);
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
        let args = json!({ "query": query, "kind": "pdf" });
        Ok([
            alice
                .get_json(&format!("/api/content/files?q={query}"))
                .await?,
            env.tool_ok(&jwt, "search_files", args).await?,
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
            .zip(["id", "file_id"])
            .try_for_each(|(found, key)| -> Result<()> {
                let hit = &found["files"][0];
                assert_eq!((&hit[key], &hit["page"]), (&json!(file), &json!(page)));
                assert!(json_str(hit, "excerpt")?.ends_with(excerpt), "{hit}");
                assert!(hit.get("external_uri").is_none_or(Value::is_null), "{hit}");
                Ok(())
            })?;
        let hidden = bob
            .get_json(&format!("/api/content/files?q={query}"))
            .await?;
        assert_eq!(hidden["files"], json!([]));
        // The document of the file does not have the words.
        let documents = alice
            .get_json(&format!("/api/content/documents?q={query}"))
            .await?;
        assert_eq!(documents["documents"], json!([]));
        // A search of both kinds finds the file with its page. Somebody else does not find it.
        let path = format!("/api/content/search?q={query}");
        let hit = &alice.get_json(&path).await?["documents"][0];
        assert_eq!((&hit["id"], &hit["kind"]), (&json!(file), &json!("file")));
        assert_eq!(hit["page"], json!(page));
        assert!(json_str(hit, "excerpt")?.ends_with(excerpt), "{hit}");
        assert_eq!(bob.get_json(&path).await?["documents"], json!([]));
    }
    let named = alice.get_json("/api/content/search?q=proofs").await?;
    assert_eq!(named["documents"][0]["id"], json!(document));
    let without_words = "/api/content/search?kind=file";
    alice
        .get_status(without_words, StatusCode::BAD_REQUEST)
        .await?;

    alice.set_sensitive(&file.to_string(), true).await?;
    let found = alice
        .get_json("/api/content/search?q=verificationphrase")
        .await?;
    assert_eq!(found["documents"], json!([]));
    let [web, assistant] = search("verificationphrase").await?;
    assert_eq!(web["files"], json!([]));
    assert_eq!(assistant["files"], json!([]));
    // What kind of file it is belongs to its contents, so the assistant finds it only by the name.
    assert_eq!(search("solo-proof.pdf").await?[1]["files"], json!([]));
    let args = json!({ "query": "solo-proof.pdf" });
    let by_name = env.tool_ok(&jwt, "search_files", args).await?;
    let hit = &by_name["files"][0];
    assert_eq!(
        (&hit["file_id"], &hit["needs_approval"]),
        (&json!(file), &json!(true))
    );
    assert!(hit.get("excerpt").is_none(), "{hit}");
    Ok(())
}

/// The archive hides a record from lists. The trash hides it from everybody, also from its owner outside the trash.
pub async fn archived_and_deleted(env: &TestServer) -> Result<()> {
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let jwt = env.alice_jwt()?;
    let list =
        |rows: &'static str, search, hits, key, get, arg| (rows, search, hits, key, get, arg);
    for (kind, (rows, search, hits, key, get, arg)) in [
        (
            RecordKind::Document,
            list(
                "documents",
                "search_records",
                "records",
                "id",
                "get_record",
                "id",
            ),
        ),
        (
            RecordKind::File,
            list(
                "files",
                "search_files",
                "files",
                "file_id",
                "get_file",
                "file_id",
            ),
        ),
    ] {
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
            let listed = alice.get_json(&format!("/api/content/{rows}")).await?;
            let searched = alice
                .get_json(&format!("/api/content/{rows}?q=numbat"))
                .await?;
            let assistant = env
                .tool_ok(&jwt, search, json!({ "query": "numbat" }))
                .await?;
            Ok([
                has(json_arr(&listed, rows)?, "id", id),
                has(json_arr(&searched, rows)?, "id", id),
                has(json_arr(&assistant, hits)?, key, id),
            ])
        };
        assert_eq!(found().await?, [true; 3], "{title}");

        let change = json!({ "expected_revision": 1 });
        alice
            .post_json(&format!("{record}/archive"), change, StatusCode::OK)
            .await?;
        assert_eq!(found().await?, [false; 3], "{title}");
        alice.get_status(&record, StatusCode::NOT_FOUND).await?;
        let shown = alice
            .get_json(&format!("{record}?include_archived=true"))
            .await?;
        assert!(shown["archived_at"].is_string(), "{shown}");
        // Whoever has the ID can still open it. A document has to be asked for as archived.
        let mut open = json!({ arg: id });
        if kind == RecordKind::Document {
            let missing = env.tool_err(&jwt, get, open.clone(), "NOT_FOUND").await?;
            assert!(
                missing.to_string().contains("include_archived"),
                "{missing}"
            );
            open["include_archived"] = json!(true);
        }
        assert!(env.tool_ok(&jwt, get, open.clone()).await?["archived_at"].is_string());
        // Somebody who gets access later does not learn of a file that was already in the archive.
        let mut tx = env.begin_user_tx(env.alice_id).await?;
        sqlx::query(
            "INSERT INTO context.record_members (record_id, user_id, role) VALUES ($1, $2, 'read')",
        )
        .bind(id.as_uuid())
        .bind(env.bob_id.as_uuid())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let expected = if kind == RecordKind::Document {
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        };
        bob.get_status(&format!("{record}?include_archived=true"), expected)
            .await?;

        let change = json!({ "expected_revision": shown["revision"] });
        alice
            .post_json(&format!("{record}/delete"), change, StatusCode::OK)
            .await?;
        assert_eq!(found().await?, [false; 3], "{title}");
        env.tool_err(&jwt, get, open, "NOT_FOUND").await?;
        for path in [
            format!("{record}?include_archived=true"),
            format!("{record}/versions"),
            format!("{record}/relations"),
        ] {
            alice.get_status(&path, StatusCode::NOT_FOUND).await?;
        }
    }
    let documents = alice
        .get_json("/api/content/documents?include_archived=true")
        .await?;
    assert_eq!(documents["documents"], json!([]));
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
    for path in [
        "/api/content/files".to_owned(),
        "/api/content/files?q=pdf".to_owned(),
        format!("/api/content/records/{trip}"),
    ] {
        let page = bob.get_json(&path).await?;
        let mut files: Vec<_> = json_arr(&page, "files")?
            .iter()
            .map(|file| (&file["filename"], &file["description"]))
            .collect();
        files.sort_unstable_by_key(|(name, _)| name.to_string());
        assert_eq!(
            files,
            [
                (&json!("codes.pdf"), &json!("")),
                (&json!("map.pdf"), &json!("All the beaches"))
            ],
            "{path}"
        );
    }
    assert_eq!(reads().await?, 0);
    let list = alice.get_json("/api/content/files?q=codes").await?;
    let id = json_str(&list["files"][0], "id")?;
    let opened = bob.get_json(&format!("/api/content/records/{id}")).await?;
    assert_eq!(opened["contents"]["description"], "The door code is 1234");
    assert_eq!(reads().await?, 1);
    Ok(())
}
