//! What our crates promise, but neither the compiler nor Clippy checks. `deny.toml` says which crates may use the
//! database, the file stores and the settings.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result};
use myctx_types::ConnectorKind;
use rstest::rstest;
use serde::Deserialize;

struct FoundCrate {
    name: String,
    has_introduction: bool,
    forbidden_connections: Vec<String>,
    /// Its public items that hand out the database, each with its file.
    gives_database: Vec<(String, PathBuf)>,
    /// Its files with an exception that covers too much for `clippy::disallowed_methods`.
    broad_exceptions: Vec<PathBuf>,
    /// Cargo features. An optional dependency makes one too.
    features: Vec<String>,
    /// The file that its `clippy.toml` is or links to.
    clippy: Option<PathBuf>,
}

/// Whoever holds one of these can use the database or its keys, also without a dependency on `myctx-database`. The
/// file stores and their keys count too, because a store does not check who reads. All names that end with `BlobStore`
/// belong to them.
const DATABASE: [&str; 17] = [
    "DataKey",
    "DbPools",
    "EncryptedStore",
    "Executor",
    "Keys",
    "MultipartUploadStore",
    "OpenedKey",
    "PgConnection",
    "PgExecutor",
    "PgPool",
    "Pool",
    "PoolConnection",
    "StoreKeys",
    "StoreRegistry",
    "SystemTx",
    "Transaction",
    "UserTx",
];

/// They have the database, but routes and tools hold them, so they must not hand it out.
const SERVICES: [&str; 5] = [
    "myctx-connector-host",
    "myctx-database",
    "myctx-identity",
    "myctx-search",
    "myctx-transfers",
];

/// The transactions of `myctx-database` give their connection. That is fine, because their module is private.
const CONNECTION_OF_A_TRANSACTION: (&str, &str) =
    ("type Target = PgConnection;", "myctx-database/src/tx.rs");

/// The topics of `myctx-database`. Each uses only those before it, as decision 0021 says.
const TOPICS: [&str; 8] = [
    "auth",
    "access",
    "records",
    "transfers",
    "connected_accounts",
    "changes",
    "search",
    "maintenance",
];

/// All Rust files below a folder, without the ones for tests, such as `tests.rs` and `test_support.rs`.
fn files_in(folder: &Path) -> Result<Vec<PathBuf>> {
    let files: Vec<_> = fs::read_dir(folder)
        .with_context(|| format!("reading {}", folder.display()))?
        .map(|entry| {
            let path = entry?.path();
            let is_kind = |kind| path.extension().is_some_and(|found| found == kind);
            let name = path.file_stem().unwrap_or_default().to_string_lossy();
            if matches!(&*name, "tests" | "test_support")
                || name.ends_with("_tests")
                || is_kind("tests")
            {
                Ok(Vec::new())
            } else if path.is_dir() {
                files_in(&path)
            } else if is_kind("rs") {
                Ok(vec![path])
            } else {
                Ok(Vec::new())
            }
        })
        .collect::<Result<_>>()?;
    let mut files = files.concat();
    files.sort();
    Ok(files)
}

/// Leaves out each item behind `#[cfg(test)]`. It ends at the first line that closes it at its own indentation, as
/// `rustfmt` writes it. A text over several lines can end it too early.
fn without_tests(source: &str) -> String {
    let mut test_item = None;
    source
        .lines()
        .filter(|line| {
            let code = line.trim_start();
            let indentation = line.len() - code.len();
            if let Some(start) = test_item {
                let code = code.split(" //").next().unwrap_or(code).trim_end();
                if !code.is_empty() && indentation <= start && code.ends_with(['}', ';', ',']) {
                    test_item = None;
                }
                return false;
            }
            let is_test = ["#[cfg(test", "#[cfg(all(test"]
                .iter()
                .any(|start| code.starts_with(start));
            test_item = is_test.then_some(indentation);
            !is_test
        })
        .flat_map(|line| [line, "\n"])
        .collect()
}

/// The public fields, types and functions that hand out the database, the file stores or their keys. To take them is fine, because routes
/// and tools have none to give. This finds mistakes, not code that hides them, for example in an enum or behind an
/// alias.
fn gives_database(code: &str) -> Vec<String> {
    let lines: Vec<_> = code.lines().map(str::trim).collect();
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| {
            let is_item = ["pub ", "type ", "impl ", "impl<"]
                .iter()
                .any(|start| line.starts_with(start));
            is_item && !line.starts_with("pub trait ")
        })
        .filter_map(|(start, line)| {
            let is_function = line.split('(').next()?.contains("fn ");
            let is_impl = line.starts_with("impl");
            let ends: &[char] = if is_function || is_impl {
                &['{', '}', ';']
            } else {
                &['{', ';', ',']
            };
            // A wrapped pattern of a parameter has a brace too.
            let mut open = 0_isize;
            let length = lines[start..].iter().position(|line| {
                if is_function {
                    open += line.matches('(').count() as isize;
                    open -= line.matches(')').count() as isize;
                }
                open == 0 && line.ends_with(ends)
            })?;
            let item = lines[start..=start + length].join(" ");
            let names = |text: &str, wanted: &dyn Fn(&str) -> bool| {
                text.split(|c: char| !c.is_alphanumeric() && c != '_')
                    .any(wanted)
            };
            let given = if is_function {
                // A closure among the parameters gets what it takes.
                let given = [item.find("->"), item.find("Fn")]
                    .into_iter()
                    .flatten()
                    .min()?;
                &item[given..]
            } else if is_impl {
                // `From` gives the type that has it. All other traits give what they name.
                let (gives, receiver) = item.split_once(" for ")?;
                if gives.contains("From<") {
                    receiver
                } else {
                    // Whoever implements a store hands out none.
                    gives.trim_end_matches("BlobStore")
                }
            } else if item.starts_with("pub use ")
                && names(&item, &|word| {
                    ["myctx_blobs", "myctx_sealing", "myctx_database", "sqlx"].contains(&word)
                })
            {
                return Some(item);
            } else if item.starts_with("pub struct ") {
                item[4..].split_once("pub ")?.1
            } else {
                &item[..]
            };
            names(given, &|word| {
                DATABASE.contains(&word) || word.ends_with("BlobStore")
            })
            .then_some(item)
        })
        .collect()
}

/// Whether an exception for a whole file, a module or a group of lints also covers `clippy::disallowed_methods`. It must
/// be at one function or statement, so that a person sees each place that makes a `Caller`.
fn has_broad_exception(code: &str) -> bool {
    let code: Vec<_> = without_tests(code)
        .lines()
        .filter_map(|line| line.split("//").next().map(|line| line.trim().to_owned()))
        .collect();
    code.join(" ")
        .split('#')
        .filter_map(|part| part.split_once(")]"))
        .filter(|(attribute, _)| {
            attribute.starts_with(['[', '!'])
                && ["expect(", "allow("]
                    .iter()
                    .any(|kind| attribute.contains(kind))
        })
        .any(|(attribute, item)| {
            let item = item.split(['{', ';']).next().unwrap_or(item);
            let is_group = ["clippy::style", "clippy::all", "(warnings"]
                .iter()
                .any(|group| attribute.contains(group));
            let is_wide =
                attribute.starts_with('!') || item.split_whitespace().any(|word| word == "mod");
            is_group || is_wide && attribute.contains("disallowed_methods")
        })
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    manifest_path: PathBuf,
    targets: Vec<Target>,
    features: BTreeMap<String, Vec<String>>,
    dependencies: Vec<Dependency>,
}

#[derive(Deserialize)]
struct Dependency {
    name: String,
}

// Use the package name, even when the dependency has a different name in the code.
fn forbidden_connection(package: &str, name: &str) -> bool {
    let connector = name.starts_with("myctx-connector-");
    match package {
        "myctx-database" => {
            connector
                || matches!(
                    name,
                    "myctx-net-guard" | "myctx-oidc" | "async-imap" | "tokio-rustls"
                )
        }
        "myctx-connector-host" => {
            connector && !matches!(name, "myctx-connector-api" | "myctx-connector-imap")
        }
        _ => false,
    }
}

// Like the other source checks, this looks for names. A string or a block comment can match too.
fn names_socket(source: &str) -> bool {
    const SOCKETS: [&str; 8] = [
        "TcpStream",
        "TcpListener",
        "TcpSocket",
        "UdpSocket",
        "UnixStream",
        "UnixListener",
        "UnixDatagram",
        "UnixSocket",
    ];
    without_tests(source)
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .filter_map(|line| line.split(" //").next())
        .flat_map(|line| line.split(|c: char| !c.is_alphanumeric() && c != '_'))
        .any(|name| SOCKETS.contains(&name))
}

fn has_introduction(source: &str) -> bool {
    let mut lines = source.lines().take_while(|line| line.starts_with("//!"));
    lines.next().is_some_and(|line| line.contains('?'))
        && lines.any(|line| {
            line.strip_prefix("//! Never knows: ")
                .is_some_and(|limit| !limit.trim().is_empty())
        })
}

#[derive(Deserialize)]
struct Target {
    kind: Vec<String>,
    src_path: PathBuf,
}

fn found_crates(metadata: Metadata) -> Result<Vec<FoundCrate>> {
    metadata
        .packages
        .into_iter()
        .map(|package| {
            let target = |kind: &str| {
                let is_kind = |target: &&Target| target.kind.iter().any(|k| k == kind);
                package.targets.iter().find(is_kind)
            };
            let root = target("lib")
                .or_else(|| target("bin"))
                .with_context(|| format!("{} has no library or program", package.name))?;
            let folder = root.src_path.parent().context("a crate has a folder")?;
            let files: Vec<_> = files_in(folder)?
                .into_iter()
                .map(|path| Ok((fs::read_to_string(&path)?, path)))
                .collect::<Result<_>>()?;
            Ok(FoundCrate {
                has_introduction: files
                    .iter()
                    .any(|(code, path)| path == &root.src_path && has_introduction(code)),
                forbidden_connections: package
                    .dependencies
                    .into_iter()
                    .map(|dep| dep.name)
                    .filter(|name| forbidden_connection(&package.name, name))
                    .collect(),
                gives_database: files
                    .iter()
                    .flat_map(|(code, path)| {
                        let items = gives_database(&without_tests(code)).into_iter();
                        items.map(|item| (item, path.clone()))
                    })
                    .collect(),
                broad_exceptions: files
                    .iter()
                    .filter(|(code, _)| has_broad_exception(code))
                    .map(|(_, path)| path.clone())
                    .collect(),
                features: package.features.into_keys().collect(),
                clippy: package
                    .manifest_path
                    .with_file_name("clippy.toml")
                    .canonicalize()
                    .ok(),
                name: package.name,
            })
        })
        .collect()
}

fn problems(found: &[FoundCrate]) -> Vec<String> {
    found
        .iter()
        .flat_map(|c| {
            feature_problem(c)
                .into_iter()
                .chain((!c.has_introduction).then(|| {
                    format!(
                        "Start {} with its question and what it never knows.",
                        c.name
                    )
                }))
                .chain(c.forbidden_connections.iter().map(move |name| {
                    format!(
                        "{} must not use {name} directly. See decision 0021.",
                        c.name
                    )
                }))
                .chain(connector_problem(c))
                .chain(database_problems(c))
                .chain(exception_problems(c))
        })
        .collect()
}

fn database_problems(found: &FoundCrate) -> impl Iterator<Item = String> {
    let is_service = SERVICES.contains(&found.name.as_str());
    let given = found.gives_database.iter().filter(move |(item, file)| {
        let (allowed, place) = CONNECTION_OF_A_TRANSACTION;
        is_service && !(item == allowed && file.ends_with(place))
    });
    given.map(|(item, file)| {
        format!(
            "{} gives the database or its keys to routes and tools in {}: {item}. Keep it private.",
            found.name,
            file.display()
        )
    })
}

fn exception_problems(found: &FoundCrate) -> impl Iterator<Item = String> {
    found.broad_exceptions.iter().map(|file| {
        format!(
            "{} has an exception that covers too much for clippy::disallowed_methods. Put it at one function or statement.",
            file.display()
        )
    })
}

fn feature_problem(found: &FoundCrate) -> Option<String> {
    (!found.features.is_empty()).then(|| {
        format!(
            "{} has Cargo features: {}. Remove them and make optional dependencies normal ones. Helpers for tests go to a crate for tests.",
            found.name,
            found.features.join(", ")
        )
    })
}

/// A connector connects to servers that a person entered, so Clippy must refuse connections that nobody checked.
fn connector_problem(found: &FoundCrate) -> Option<String> {
    let is_connector = found
        .name
        .strip_prefix("myctx-connector-")
        .is_some_and(|name| !matches!(name, "api" | "host"));
    let is_guarded = found
        .clippy
        .as_deref()
        .is_some_and(|file| file.ends_with("guarded-network.clippy.toml"));
    (is_connector && !is_guarded).then(|| {
        format!(
            "{} could connect to our own network. Add a link `clippy.toml` to guarded-network.clippy.toml in its folder.",
            found.name
        )
    })
}

#[test]
fn crates_keep_their_promises() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = Command::new(env!("CARGO"))
        .current_dir(&root)
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .output()
        .context("running cargo metadata")?;
    anyhow::ensure!(
        output.status.success(),
        "cargo metadata: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let found = found_crates(serde_json::from_slice(&output.stdout)?)?;
    let missing: Vec<_> = SERVICES
        .iter()
        .filter(|name| !found.iter().any(|c| c.name == **name))
        .collect();
    assert!(missing.is_empty(), "SERVICES has old names: {missing:?}");
    let problems = problems(&found);
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
    let database = fs::read_to_string(root.join("crates/myctx-database/src/lib.rs"))?;
    assert!(
        database.lines().any(|line| line == "mod tx;"),
        "the module of the transactions must stay private"
    );
    Ok(())
}

/// The topics after the one of this file that its code uses. The path starts in `src`.
fn later_topics(file: &Path, code: &str) -> Vec<&'static str> {
    let module = file.with_extension("");
    let module: Vec<_> = module
        .iter()
        .filter_map(|part| part.to_str())
        .filter(|part| *part != "mod")
        .collect();
    let code: String = without_tests(code)
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<String>()
        // As often as the module is deep, `super::` is the crate.
        .replace(&"super::".repeat(module.len()), "crate::");
    let used: Vec<_> = code
        .split("crate::")
        .skip(1)
        .flat_map(|path| {
            let is_name = |c: char| c.is_alphanumeric() || c == '_';
            // `crate::{` names several, up to the end of the import.
            let end = if path.starts_with('{') {
                path.find(';')
            } else {
                path.find(|c| !is_name(c))
            };
            path[..end.unwrap_or(path.len())].split(move |c| !is_name(c))
        })
        .collect();
    TOPICS
        .into_iter()
        .skip_while(|other| module.first() != Some(other))
        .skip(1)
        .filter(|other| used.contains(other))
        .collect()
}

#[rstest]
#[case::before("use crate::auth::users;", &[])]
#[case::itself("use crate::access::rights;", &[])]
#[case::after("use crate::records::texts;", &["records"])]
#[case::one_of_several("use crate::{\n    Database,\n    changes::run,\n};", &["changes"])]
#[case::in_a_function("fn a() { crate::search::find() }", &["search"])]
#[case::comment("    // crate::records does it", &[])]
fn topics_in_the_wrong_order_are_found(#[case] code: &str, #[case] expected: &[&str]) {
    assert_eq!(later_topics(Path::new("access/rights.rs"), code), expected);
}

#[rstest]
#[case::file_of_a_topic("access.rs", "use crate::records::texts;", &["records"])]
#[case::parent_of_a_file("access.rs", "use super::records::texts;", &["records"])]
#[case::parent_of_a_folder("access/mod.rs", "use super::{auth, records};", &["records"])]
#[case::parent_of_the_parent("access/rights.rs", "use super::super::records::texts;", &["records"])]
#[case::same_name_in_the_topic("access/rights.rs", "use super::records::texts;", &[])]
#[case::no_topic("db.rs", "use crate::records::texts;", &[])]
#[case::maintenance_comes_last("search/mod.rs", "use crate::maintenance;", &["maintenance"])]
#[case::maintenance_uses_search("maintenance.rs", "use crate::search;", &[])]
fn topics_are_found_from_every_file(
    #[case] file: &str,
    #[case] code: &str,
    #[case] expected: &[&str],
) {
    assert_eq!(later_topics(Path::new(file), code), expected);
}

#[test]
fn database_files_keep_to_the_topic_order_and_leave_connections_to_sqlx() -> Result<()> {
    let database = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/myctx-database/src");
    let files = files_in(&database)?;
    anyhow::ensure!(!files.is_empty(), "no code in {}", database.display());
    files.iter().try_for_each(|file| {
        let code = fs::read_to_string(file)?;
        anyhow::ensure!(
            !names_socket(&code),
            "{} names a socket. Only sqlx connects in myctx-database.",
            file.display()
        );
        let later = later_topics(file.strip_prefix(&database)?, &code);
        anyhow::ensure!(
            later.is_empty(),
            "{} uses {later:?}, which come after its own topic",
            file.display()
        );
        Ok(())
    })
}

#[rstest]
#[case("//! What is shared?\n//!\n//! Never knows: The server.", true)]
#[case("//! What is shared?\nmod other;\n//! Never knows: The server.", false)]
#[case("//! Shared values\n//! Never knows: The server.", false)]
#[case("//! What is shared?\n//! Never knows:   ", false)]
fn a_crate_starts_with_its_question_and_limit(#[case] code: &str, #[case] expected: bool) {
    assert_eq!(has_introduction(code), expected);
}

#[rstest]
#[case("myctx-database", "myctx-connector-files", true)]
#[case("myctx-database", "myctx-net-guard", true)]
#[case("myctx-database", "sqlx", false)]
#[case("myctx-database", "tokio-rustls", true)]
#[case("myctx-connector-host", "myctx-connector-files", true)]
#[case("myctx-connector-host", "myctx-connector-api", false)]
#[case("myctx-connector-host", "myctx-connector-imap", false)]
fn direct_connections_are_checked(
    #[case] package: &str,
    #[case] name: &str,
    #[case] forbidden: bool,
) {
    assert_eq!(forbidden_connection(package, name), forbidden);
}

#[rstest]
#[case("use tokio::net::{TcpListener, TcpStream};", true)]
#[case("std::net::UdpSocket::bind(address)", true)]
#[case("use std::net::IpAddr; // TcpStream", false)]
#[case(
    "let pair = (\"https://example.com\", TcpStream::connect(address));",
    true
)]
#[case("#[cfg(test)]\nuse tokio::net::TcpStream;", false)]
fn socket_types_are_found_outside_tests(#[case] code: &str, #[case] found: bool) {
    assert_eq!(names_socket(code), found);
}

/// The files that may name mailboxes, for what nothing else can do. Decision 0021 says which actions these are.
const KNOW_MAILBOXES: [&str; 6] = [
    "crates/myctx-connector-host/src/connectors.rs",
    "crates/myctx-connector-host/src/sync/mail_changes.rs",
    "crates/myctx-connector-host/src/sync/mail_deletions.rs",
    "crates/myctx-connector-host/src/sync/mail_drafts.rs",
    "crates/myctx-connector-host/src/sync/sync_account.rs",
    "crates/myctx-connector-host/src/sync/thread.rs",
];

/// What all systems share must not know a single one of them, except mailboxes in the files above. That belongs into the crate
/// of the system.
#[test]
fn shared_connector_code_names_no_system() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let sources = ["crates/myctx-connector-api", "crates/myctx-connector-host"]
        .map(|folder| files_in(&root.join(folder).join("src")))
        .into_iter()
        .collect::<Result<Vec<_>>>()?
        .concat();
    assert!(!sources.is_empty());
    let named = sources
        .iter()
        .map(|file| {
            let knows_mailboxes = KNOW_MAILBOXES.iter().any(|known| file.ends_with(known));
            let names = systems_in(&fs::read_to_string(file)?, knows_mailboxes);
            Ok(names.map(|name| format!("{} names {name}", file.display())))
        })
        .collect::<Result<Vec<_>>>()?;
    let named: Vec<_> = named.into_iter().flatten().collect();
    assert!(named.is_empty(), "\n{}", named.join("\n"));
    Ok(())
}

/// The first system that the code names, except in comments and tests.
fn systems_in(source: &str, knows_mailboxes: bool) -> Option<&'static str> {
    let code: String = without_tests(source)
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| [line, "\n"])
        .collect::<String>()
        .to_lowercase();
    // Mail, but without that name in it.
    let of_mail = [
        "mailbox",
        "mailsettings",
        "maillogin",
        "mailpassword",
        "senderrule",
        ".mail(",
    ];
    ConnectorKind::VARIANTS
        .iter()
        .filter(|kind| !(knows_mailboxes && **kind == ConnectorKind::Imap))
        .map(|kind| kind.as_str())
        .chain(of_mail.into_iter().filter(|_| !knows_mailboxes))
        .find(|name| code.contains(name))
}

#[rstest]
#[case::kind("if kind == ConnectorKind::Imap {}", Some("imap"))]
#[case::settings("fn a(settings: &PaperlessSettings) {}", Some("paperless"))]
#[case::login("use myctx_types::{MailLogin, SyncPart};", Some("maillogin"))]
#[case::text("\"The mailbox changed.\"", Some("mailbox"))]
#[case::call("self.systems.mail(kind).is_some()", Some(".mail("))]
#[case::comment("    // Such as Bitwarden\nfn a() {}", None)]
#[case::in_tests("#[cfg(test)]\nmod tests {\n    use a::MailboxImap;\n}", None)]
#[case::none("fn a(kind: ConnectorKind) {}", None)]
fn names_of_systems_are_found(#[case] code: &str, #[case] expected: Option<&str>) {
    assert_eq!(systems_in(code, false), expected);
}

#[test]
fn mailbox_code_still_cannot_name_another_system() {
    let code = "use myctx_connector_imap::TrashCheck;\nuse myctx_types::PaperlessSettings;";
    assert_eq!(systems_in(code, true), Some("paperless"));
}

fn example(name: &str) -> FoundCrate {
    FoundCrate {
        name: name.to_owned(),
        has_introduction: true,
        forbidden_connections: Vec::new(),
        gives_database: Vec::new(),
        broad_exceptions: Vec::new(),
        features: Vec::new(),
        clippy: None,
    }
}

#[test]
fn a_missing_introduction_does_not_hide_forbidden_connections() {
    let found = FoundCrate {
        has_introduction: false,
        forbidden_connections: vec!["myctx-net-guard".to_owned(), "async-imap".to_owned()],
        ..example("myctx-database")
    };
    let problems = problems(&[found]);
    assert_eq!(problems.len(), 3);
    assert!(
        ["question", "myctx-net-guard", "async-imap"]
            .into_iter()
            .all(|text| problems.iter().any(|p| p.contains(text))),
        "{problems:#?}"
    );
}

#[rstest]
#[case::nothing(example("myctx-search"), None)]
#[case::feature(
    FoundCrate { features: vec!["test-util".to_owned()], ..example("files") },
    Some("files has Cargo features: test-util.")
)]
#[case::service_gives_database(
    FoundCrate {
        gives_database: vec![("pub pools: DbPools,".to_owned(), "lib.rs".into())],
        ..example("myctx-search")
    },
    Some("myctx-search gives the database or its keys to routes and tools in lib.rs: pub pools: DbPools,")
)]
#[case::other_crate_gives_database(
    FoundCrate {
        gives_database: vec![("pub pools: DbPools,".to_owned(), "lib.rs".into())],
        ..example("myctx-test-server")
    },
    None
)]
#[case::connection_of_a_private_type(
    FoundCrate {
        gives_database: vec![(
            "type Target = PgConnection;".to_owned(),
            "/a/crates/myctx-database/src/tx.rs".into(),
        )],
        ..example("myctx-database")
    },
    None
)]
#[case::transaction_next_to_its_type(
    FoundCrate {
        gives_database: vec![(
            "pub async fn begin(&self) -> Result<UserTx, ServiceError> {".to_owned(),
            "/a/crates/myctx-database/src/tx.rs".into(),
        )],
        ..example("myctx-database")
    },
    Some("myctx-database gives the database or its keys to routes and tools in /a/crates/myctx-database/src/tx.rs")
)]
#[case::topic_gives_a_transaction(
    FoundCrate {
        gives_database: vec![(
            "pub async fn begin() -> SystemTx {".to_owned(),
            "/a/crates/myctx-database/src/auth/users.rs".into(),
        )],
        ..example("myctx-database")
    },
    Some("myctx-database gives the database or its keys to routes and tools in /a/crates/myctx-database/src/auth/users.rs")
)]
#[case::broad_exception(
    FoundCrate { broad_exceptions: vec!["links.rs".into()], ..example("files") },
    Some("links.rs has an exception that covers too much")
)]
fn problems_are_reported(#[case] found: FoundCrate, #[case] expected: Option<&str>) {
    let problems = problems(&[found]);
    assert_eq!(
        problems.len(),
        usize::from(expected.is_some()),
        "{problems:#?}"
    );
    assert!(
        problems
            .iter()
            .all(|p| expected.is_some_and(|text| p.starts_with(text))),
        "{problems:#?}"
    );
}

#[rstest]
#[case::no_file("myctx-connector-files", None, true)]
#[case::other_file("myctx-connector-files", Some("/a/clippy.toml"), true)]
#[case::link("myctx-connector-files", Some("/a/guarded-network.clippy.toml"), false)]
#[case::shared_code("myctx-connector-api", None, false)]
#[case::no_connector("files", None, false)]
fn a_connector_that_could_connect_anywhere_is_reported(
    #[case] name: &str,
    #[case] clippy: Option<&str>,
    #[case] reported: bool,
) {
    let found = FoundCrate {
        clippy: clippy.map(PathBuf::from),
        ..example(name)
    };
    assert_eq!(connector_problem(&found).is_some(), reported);
}

#[rstest]
#[case::one_line(
    "#[expect(clippy::disallowed_methods, reason = \"a link\")]\nfn a() {}",
    false
)]
#[case::several_lines(
    "#[expect(\n    clippy::disallowed_methods,\n    reason = \"a link\"\n)]\nfn a() {}",
    false
)]
#[case::in_tests(
    "#[cfg(test)]\nmod tests {\n    #[expect(clippy::disallowed_methods, reason = \"a test\")]\n    fn a() {}\n}",
    false
)]
#[case::after_tests_with_a_comment(
    "#[cfg(test)]\nmod tests; // unit tests\n#[expect(clippy::disallowed_methods, reason = \"a link\")]\nfn a() {}",
    false
)]
#[case::stricter("#[deny(clippy::disallowed_methods)]\nfn a() {}", false)]
#[case::other_group("#[expect(clippy::pedantic, reason = \"old\")]\nfn a() {}", false)]
#[case::comment("// clippy::disallowed_methods", false)]
#[case::none("fn a(caller: &Caller) {}", false)]
#[case::file("#![expect(clippy::disallowed_methods, reason = \"links\")]", true)]
#[case::module(
    "#[expect(clippy::disallowed_methods, reason = \"links\")]\npub(crate) mod links;",
    true
)]
#[case::group("#[expect(clippy::style, reason = \"links\")]\nfn a() {}", true)]
#[case::all_of_clippy(
    "#[expect(\n    clippy::all,\n    reason = \"links\"\n)]\nfn a() {}",
    true
)]
#[case::all_warnings("#[expect(warnings, reason = \"links\")]\nfn a() {}", true)]
fn exceptions_that_cover_too_much_are_found(#[case] code: &str, #[case] expected: bool) {
    assert_eq!(has_broad_exception(code), expected);
}

#[rstest]
#[case::module("#[cfg(test)]\nmod tests {\n    b();\n}\nfn a() {}", "fn a() {}\n")]
#[case::function(
    "    #[cfg(test)]\n    fn b(\n    ) {\n    }\n    fn a() {}",
    "    fn a() {}\n"
)]
#[case::import("#[cfg(test)]\nuse a::b;\nfn a() {}", "fn a() {}\n")]
#[case::not_only_tests(
    "#[cfg(any(test, unix))]\nfn a() {}",
    "#[cfg(any(test, unix))]\nfn a() {}\n"
)]
fn tests_are_left_out(#[case] code: &str, #[case] expected: &str) {
    assert_eq!(without_tests(code), expected);
}

#[rstest]
#[case::field("pub struct Files {\n    pub pools: DbPools,\n}", true)]
#[case::field_of_a_tuple("pub struct Files(pub Arc<DbPools>);", true)]
#[case::result("pub fn keys(&self) -> &myctx_sealing::Keys {", true)]
#[case::result_on_its_own_line(
    "pub async fn begin(\n    pools: &DbPools,\n) -> Result<UserTx, ServiceError> {",
    true
)]
#[case::closure(
    "pub async fn run<F>(files: &Files, f: F)\nwhere\n    F: FnOnce(&mut UserTx),\n{",
    true
)]
#[case::reference_to_the_field("type Target = DbPools;", true)]
#[case::other_name("pub use myctx_database::db::DbPools;", true)]
#[case::pattern_on_several_lines(
    "pub async fn begin(\n    FileTransfers {\n        pools,\n        ..\n    }: &FileTransfers,\n) -> Result<UserTx, ServiceError> {",
    true
)]
#[case::single_statements("pub fn system(&self) -> impl PgExecutor<'_> {", true)]
#[case::connection("pub async fn connection(&self) -> PoolConnection<Postgres> {", true)]
#[case::stores("pub fn registry(&self) -> Option<&Arc<StoreRegistry>> {", true)]
#[case::contents_of_all_files("pub blobs: Arc<dyn BlobStore>,", true)]
#[case::one_store("pub fn s3(&self) -> Option<Arc<S3EncryptedBlobStore>> {", true)]
#[case::uploads_to_a_store(
    "pub fn multipart_upload_store(&self) -> Option<MultipartUploadStore> {",
    true
)]
#[case::all_of_the_stores("pub use myctx_blobs::*;", true)]
#[case::own_store("impl BlobStore for DatabaseContents {", false)]
#[case::as_ref_of_a_store("impl AsRef<dyn BlobStore> for Files {", true)]
#[case::keys_of_a_store("pub keys: Arc<StoreKeys>,", true)]
#[case::whole_crate("pub use sqlx;", true)]
#[case::glob("pub use myctx_database::*;", true)]
#[case::part_of_a_crate_name("pub use error::from_sqlx;", false)]
#[case::glob_of_keys("pub use myctx_sealing::*;", true)]
#[case::module("pub use myctx_database::db;", true)]
#[case::as_ref("impl AsRef<DbPools> for Database {", true)]
#[case::borrow(
    "impl<T> Borrow<DbPools>\n    for Files<T>\nwhere\n    T: Copy,\n{",
    true
)]
#[case::deref("impl Deref for Database {\n    type Target = DbPools;\n}", true)]
#[case::from_a_service("impl From<Database> for DbPools {", true)]
#[case::from_the_database("impl From<DbPools> for Database {", false)]
#[case::trait_of_a_transaction("impl UploadTx for UserTx {}", false)]
#[case::own_methods("impl Database {\n    fn pools(&self) -> &DbPools {", false)]
#[case::private_field(
    "pub struct Files {\n    pools: DbPools,\n    pub(crate) keys: Keys,\n}",
    false
)]
#[case::private_field_of_a_tuple("pub struct Files(DbPools);", false)]
#[case::parameter("pub fn new(pools: DbPools) -> Self {", false)]
#[case::pattern(
    "pub async fn list(\n    Files { pools }: &Files,\n    tx: &mut UserTx,\n) -> Result<(), ServiceError> {",
    false
)]
#[case::private_function("fn begin(&self) -> UserTx {", false)]
#[case::part_of_a_word("pub keys: KeysView,", false)]
#[case::bound("pub trait Tx: DerefMut<Target = PgConnection> {}", false)]
#[case::in_tests("#[cfg(test)]\npub fn pools() -> DbPools {\n}", false)]
fn items_that_give_the_database_are_found(#[case] code: &str, #[case] expected: bool) {
    let found = gives_database(&without_tests(code));
    assert_eq!(!found.is_empty(), expected, "{found:?}");
}

#[test]
fn only_mailboxes_have_an_exception() {
    assert_eq!(
        systems_in("myctx_connector_imap::MailConnector", true),
        None
    );
    assert_eq!(
        systems_in("ConnectorKind::Paperless", true),
        Some("paperless")
    );
}
