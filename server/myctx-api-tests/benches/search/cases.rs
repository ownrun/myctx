//! Each row names a request and its expected result. Keep these checks
//! independent of the generator's permutations and SQL score expressions.
use std::collections::HashSet;

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use uuid::Uuid;

use self::Client::*;
use self::Expected::*;
use super::corpus::{self, BLOCK, STRIDE};

pub const CLUSTER_QUERY: &str = "quasar";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Client {
    Console,
    Mcp,
    Selected,
    Shared,
    Text,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Expected {
    Keywords,
    Common,
    Pages,
    Note,
    Filename,
    DeepPage,
    Empty,
    Dense,
    Cluster,
    Fused,
    TextOnly,
}

pub struct Case(pub Client, pub &'static str, pub Expected);

pub const MODES: &[(&str, &[Case])] = &[
    (
        "off",
        &[
            Case(Console, "repo review", Keywords),
            Case(Mcp, "repo review", Keywords),
            Case(Selected, "repo review", Keywords),
            Case(Console, "project", Common),
            Case(Console, "log", Pages),
            Case(Mcp, "cobaltfinch", Note),
            Case(Selected, "cobaltfinch", Empty),
            Case(Shared, "cobaltfinch", Empty),
            Case(Console, "lunarledger", Filename),
            Case(Shared, "lunarledger", Filename),
            Case(Mcp, "moonquartz", DeepPage),
            Case(Shared, "moonquartz", DeepPage),
            Case(Console, "xylophonicvoid", Empty),
        ],
    ),
    (
        "fallback",
        &[
            Case(Console, "nebula", Dense),
            Case(Mcp, "nebula", Dense),
            Case(Selected, "nebula", Dense),
            Case(Mcp, "repo review", Keywords),
            Case(Mcp, CLUSTER_QUERY, Cluster),
        ],
    ),
    (
        "hybrid",
        &[
            Case(Console, "repo review", Fused),
            Case(Mcp, "repo review", Fused),
            Case(Selected, "repo review", Fused),
            Case(Shared, "repo review", Fused),
            Case(Text, "repo review", TextOnly),
        ],
    ),
];

const LOG_IDS: &[i32] = &[1, 58, 115, 172];
const PAGE_IDS: &[i32] = &[
    1, 19, 26, 51, 58, 76, 83, 108, 115, 140, 165, 172, 197, 222, 229, 254,
];
const NAME_IDS: &[i32] = &[
    1, 2, 5, 6, 9, 10, 12, 13, 16, 17, 19, 20, 23, 24, 26, 27, 30, 31,
];
const DENSE_IDS: &[i32] = &[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 23, 24, 26, 27, 30, 31,
    21, 22, 25, 28,
];

impl Case {
    pub fn check(&self, result: &Value, blocks: i32, calls: usize) -> Result<()> {
        let Case(client, _, expected) = *self;
        let encoded = matches!(expected, Dense | Cluster | Fused | TextOnly);
        ensure!(
            calls == usize::from(encoded),
            "unexpected encoder calls: {calls}"
        );
        let docs = result["documents"]
            .as_array()
            .context("missing documents")?;
        let limit = if client == Console { 30 } else { 10 };
        let hits = match expected {
            Empty => 0,
            Filename | Note | DeepPage | Cluster => 1,
            Pages => LOG_IDS.len(),
            _ => limit + 1,
        };
        ensure!(
            docs.len() == hits.min(limit) && result["has_more"] == (hits > limit),
            "wrong page size or continuation"
        );
        if client == Console && expected == Pages {
            ensure!(
                result["related_tags"]
                    .as_array()
                    .context("missing facets")?
                    .iter()
                    .any(|t| t["tag"] == "survey" && t["document_count"] == hits),
                "wrong page facet"
            );
        }
        let mut seen = HashSet::new();
        for (pos, d) in docs.iter().enumerate() {
            let id = Uuid::parse_str(d["id"].as_str().context("document ID")?)?;
            let n = i32::try_from(id.as_u128())?;
            let slot = n % STRIDE;
            let visible = match client {
                Text => (261..=BLOCK).contains(&slot),
                Selected => (1..=16).contains(&n),
                Shared => (1..=125).contains(&slot),
                Console | Mcp => (1..=260).contains(&slot),
            };
            ensure!(
                visible && n / STRIDE < blocks && seen.insert(n),
                "inaccessible or duplicate document {n}"
            );
            if client == Console {
                ensure!(
                    d["file_count"] == corpus::attachments(slot).0,
                    "wrong file count on {n}"
                );
            }
            let kind = &d["match_type"];
            let files = d["matches"].as_array().map_or(&[][..], Vec::as_slice);
            let pages = match slot {
                19 | 76 => 1,
                _ if PAGE_IDS.contains(&slot) => 3,
                _ => 0,
            };
            let keyword =
                (slot <= 24 && kind == "fts") || ((25..=64).contains(&slot) && kind == "partial");
            let valid = match expected {
                Keywords => keyword,
                Common => kind == "fts",
                Pages => LOG_IDS.contains(&n) && kind == "file",
                Note => n == 151 && kind == "fts",
                Filename => {
                    n == 101 && kind == "file" && d["matches"][0]["filename"] == "lunarledger.pdf"
                }
                DeepPage => n == 1 && kind == "file",
                Cluster => n == 1 && kind == "semantic",
                TextOnly => kind == "semantic",
                Dense => n == DENSE_IDS[pos] && kind == "semantic",
                Fused => {
                    keyword || (kind == "semantic" && (slot <= 40 || slot % 17 == 0 || pages > 0))
                }
                Empty => false,
            };
            ensure!(valid, "unexpected document {n} at position {pos}");
            // Each file contributes one match. A stronger filename wins over
            // the extracted page of that file. Later lexical hits may fall
            // outside the dense candidate window altogether.
            let (count, names) = match expected {
                Dense | Fused if n <= 40 || kind == "semantic" || !files.is_empty() => {
                    let name = usize::from(NAME_IDS.contains(&slot));
                    (pages.max(name), name)
                }
                Pages | Cluster => (pages, 0),
                DeepPage => (1, 0),
                Filename => (1, 1),
                _ => (0, 0),
            };
            ensure!(
                files.len() == count
                    && files.iter().all(|f| f["filename"].is_string())
                    && files.iter().filter(|f| f["page"].is_null()).count() == names
                    && files.iter().filter(|f| f["page"] == 1).count() == count - names,
                "wrong file evidence on {n}"
            );
        }
        if matches!(expected, Keywords | Fused) {
            ensure!(
                docs.iter().any(|d| d["match_type"] == "fts"),
                "missing keyword hit"
            );
        }
        if expected == Fused {
            ensure!(
                docs.iter().any(|d| d["matches"][0]["filename"].is_string()),
                "missing semantic file hit"
            );
        }
        Ok(())
    }
}
