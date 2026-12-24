//! Exercise case validation, comparison failures and history without a database.
mod cases;
mod corpus;
mod report;

use std::fs;

use anyhow::{Context, Result, bail};
use cases::{Case, Client::Mcp, MODES};
use report::{Metadata, Sample, Samples, regression, sample, summarize, write};
use serde_json::{Value, json};
use uuid::Uuid;

fn measurement(n: i32) -> Sample {
    Sample {
        ms: f64::from(n),
        hits: n.into(),
        reads: 3,
        temp: i64::from(n == 1),
    }
}

#[test]
fn alternates_revisions_and_discards_warmups() -> Result<()> {
    let mut order = Vec::new();
    let mut sides = vec![Samples::new(); 2];
    sample(&mut sides, "case", 1, 2, |side| {
        order.push(side);
        Ok(measurement(order.len() as i32))
    })?;
    assert_eq!(order, [0, 1, 1, 0, 0, 1]);
    for (side, expected) in sides.iter().zip([[4., 5.], [3., 6.]]) {
        assert_eq!(
            side["case"].iter().map(|v| v.ms).collect::<Vec<_>>(),
            expected
        );
    }
    Ok(())
}

#[test]
fn failed_base_discards_partial_results_and_keeps_head_samples() -> Result<()> {
    let mut sides = vec![Samples::new(); 2];
    sample(&mut sides, "first", 0, 1, |_| Ok(measurement(1)))?;
    sample(&mut sides, "second", 1, 2, |side| {
        if side == 1 {
            bail!("bad base page");
        }
        Ok(measurement(2))
    })?;
    assert_eq!(sides.len(), 1);
    assert_eq!(sides[0]["second"].len(), 2);
    assert!(sample(&mut sides, "third", 1, 2, |_| bail!("bad head page")).is_err());
    Ok(())
}

#[test]
fn nearest_rank_tail_and_transient_spills() {
    let rows = (1..=20).rev().map(measurement).collect();
    let stats = summarize(&Samples::from([("case".into(), rows)]));
    let m = &stats["case"];
    assert_eq!(
        [m["median"], m["p95"], m["hits"], m["reads"], m["temp"]],
        [10.5, 19., 10.5, 3., 1.]
    );
    assert!(!regression(10., 15.) && !regression(100., 115.) && regression(100., 116.));
}

fn run(n: i32) -> Samples {
    Samples::from([("case".into(), vec![measurement(n)])])
}

#[test]
fn failed_comparison_is_distinct_from_latency_warning() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let out = dir.path();
    let paired = || Metadata {
        base: Some("base"),
        ..Default::default()
    };
    let alerts = write(out, None, paired(), vec![run(120), run(100)])?;
    assert!(alerts[0].contains("median, p95"));
    assert!(fs::read_to_string(out.join("summary.md"))?.contains("100.00 / 120.00 (+20.0%)"));
    assert!(write(out, None, paired(), vec![run(120)])?[0].contains("Head only"));
    Ok(())
}

#[test]
fn history_uses_recent_matching_runs_and_resets_on_change() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let out = dir.path();
    let history = out.join("history.json");
    let record = |n, fingerprint| -> Result<Value> {
        let meta = Metadata {
            fingerprint,
            ..Default::default()
        };
        write(out, Some(&history), meta, vec![run(n)])?;
        Ok(serde_json::from_slice(&fs::read(
            out.join("samples.json"),
        )?)?)
    };
    for i in 0..10 {
        record(i, "v1")?;
    }
    assert_eq!(record(10, "v1")?["reference"]["case"]["median"], 6.);
    assert_eq!(record(11, "v2")?["reference"], json!({}));
    Ok(())
}

#[test]
fn pages_reject_unrelated_hits_missing_evidence_and_repeated_winners() -> Result<()> {
    let mcp = |mode, query| {
        MODES
            .iter()
            .filter(|(name, _)| *name == mode)
            .flat_map(|(_, rows)| *rows)
            .find(|Case(client, q, _)| *client == Mcp && *q == query)
            .context("missing MCP case")
    };
    let keyword = mcp("off", "repo review")?;
    let dense = mcp("fallback", "nebula")?;
    let docs: Vec<_> = (1..=10)
        .map(|id| json!({"id":Uuid::from_u128(id),"match_type":"fts"}))
        .collect();
    let mut page = json!({"documents":docs,"has_more":true});
    keyword.check(&page, 1, 0)?;
    page["documents"][0]["id"] = json!(Uuid::from_u128(151));
    assert!(keyword.check(&page, 1, 0).is_err());
    page["documents"][0]["id"] = json!(Uuid::from_u128(1));
    for i in 0..10 {
        page["documents"][i]["match_type"] = json!("semantic");
    }
    for i in [0, 1, 4, 5, 8, 9] {
        page["documents"][i]["matches"] = json!([{"filename":"survey.pdf"}]);
    }
    page["documents"][0]["matches"] = json!([{"filename":"survey.pdf"},{"filename":"survey2.pdf","page":1},{"filename":"survey3.pdf","page":1}]);
    for blocks in [1, 10, 50] {
        dense.check(&page, blocks, 1)?;
    }
    page["documents"][1]["id"] = json!(Uuid::from_u128(1001));
    assert!(dense.check(&page, 10, 1).is_err());
    page["documents"][1]["id"] = json!(Uuid::from_u128(2));
    page["documents"][4]["matches"] = json!([]);
    assert!(dense.check(&page, 1, 1).is_err());
    Ok(())
}

#[test]
fn selection_and_unique_lookups_stay_fixed_as_the_corpus_grows() {
    let selected: Vec<_> = (1..=corpus::SELECTED)
        .map(|n| corpus::attachments(n).0)
        .collect();
    assert!(selected.contains(&0) && selected.contains(&1) && selected.contains(&280));
    assert_eq!(corpus::layout(0)[150]["terms"], "cobaltfinch");
    assert_eq!(corpus::layout(1)[150]["terms"], "meeting notes");
    assert_eq!(corpus::expected_counts(10, true)["page_vectors"], 22000);
}
