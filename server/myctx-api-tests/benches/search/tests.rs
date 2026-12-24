//! Exercise the generator and coordinator without a database or container engine.
mod corpus;
mod report;

use std::fs;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::report::{Metadata, Sample, Samples, regression, sample, summarize, write};

fn measurement(n: i32) -> Sample {
    Sample {
        ms: f64::from(n),
        hits: n.into(),
        reads: 3,
        temp: i64::from(n == 1),
    }
}

#[test]
fn alternates_both_revisions_and_discards_warmups() -> Result<()> {
    let mut order = Vec::new();
    let mut sides = [Samples::new(), Samples::new()];
    sample(&mut sides, "case", 1, 2, |side| {
        order.push(side);
        Ok(measurement(order.len() as i32))
    })?;
    assert_eq!(order, [0, 1, 1, 0, 0, 1]);
    assert_eq!(
        sides[0]["case"].iter().map(|v| v.ms).collect::<Vec<_>>(),
        [4., 5.]
    );
    assert_eq!(
        sides[1]["case"].iter().map(|v| v.ms).collect::<Vec<_>>(),
        [3., 6.]
    );
    Ok(())
}

#[test]
fn worker_errors_abort_even_during_warmup() {
    let mut sides = [Samples::new(), Samples::new()];
    assert!(sample(&mut sides, "case", 1, 2, |_| bail!("invalid results")).is_err());
    assert!(sides.iter().all(Samples::is_empty));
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
}

#[test]
fn warnings_require_both_thresholds() {
    assert!(!regression(10., 15.));
    assert!(!regression(100., 115.));
    assert!(!regression(100., 80.));
    assert!(regression(100., 116.));
}

fn metadata() -> Metadata<'static> {
    Metadata {
        workload: "test",
        stats: &Value::Null,
        head: "current",
        base: None,
        profile: "bench",
        image: "test",
        fingerprint: "v1",
    }
}

fn cases(n: i32) -> Samples {
    Samples::from([("case".into(), vec![measurement(n)])])
}

#[test]
fn failed_base_build_is_distinct_from_paired_warning() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let out = dir.path();
    let paired = || Metadata {
        base: Some("base"),
        ..metadata()
    };
    let alerts = write(out, None, paired(), vec![cases(120), cases(100)])?;
    assert_eq!(
        alerts,
        ["Search case median, p95 increased by over 15% and 5 ms"]
    );
    let summary = fs::read_to_string(out.join("summary.md"))?;
    assert!(summary.contains("100.00 / 120.00 (+20.0%)"));
    assert!(summary.contains("median, p95"));
    assert!(write(out, None, paired(), vec![cases(120)])?.is_empty());
    assert!(fs::read_to_string(out.join("summary.md"))?.contains("Head only"));
    Ok(())
}

#[test]
fn history_uses_recent_matching_runs_and_resets_on_change() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let out = dir.path();
    let history = out.join("history.json");
    for i in 0..=10 {
        write(out, Some(&history), metadata(), vec![cases(i)])?;
    }
    let read = || -> Result<Value> {
        Ok(serde_json::from_slice(&fs::read(
            out.join("samples.json"),
        )?)?)
    };
    assert_eq!(read()?["reference"]["case"]["median"], 6.0);
    write(
        out,
        Some(&history),
        Metadata {
            fingerprint: "v2",
            ..metadata()
        },
        vec![cases(11)],
    )?;
    assert_eq!(read()?["reference"], serde_json::json!({}));
    Ok(())
}

#[test]
fn scaling_preserves_skew_and_one_live_rare_hit() -> Result<()> {
    use corpus::{ARCHIVED, BLOCK, STRIDE, layout};
    let first = layout(0);
    assert_eq!(first, layout(0));
    let mut rare = Vec::new();
    for (block, batch) in [first, layout(1)].iter().enumerate() {
        let docs = batch.as_array().context("batch")?;
        assert_eq!(docs.len(), (BLOCK + ARCHIVED) as usize);
        let mut both = 0;
        let mut partial = 0;
        let mut heavy_files = 0;
        let mut body_chunks = 0;
        for (index, doc) in docs.iter().enumerate() {
            let slot = index as i32 + 1;
            assert_eq!(doc["n"], block as i32 * STRIDE + slot);
            assert_eq!(doc["archived"], slot > BLOCK);
            if slot > BLOCK {
                continue;
            }
            let terms = doc["terms"].as_str().context("terms")?;
            match (terms.contains("repo"), terms.contains("review")) {
                (true, true) => {
                    assert!(!terms.contains("repo review"));
                    both += 1;
                }
                (true, false) | (false, true) => partial += 1,
                _ => {}
            }
            if terms.contains("cobaltfinch") {
                rare.push(doc["n"].as_i64().context("n")?);
            }
            let files = doc["files"].as_i64().context("files")?;
            if files > 20 {
                heavy_files += files;
            }
            assert!(doc["pages"].as_array().context("pages")?.len() <= files as usize);
            body_chunks += doc["chunks"].as_i64().context("chunks")?;
        }
        let stats = corpus::expected_counts(1, true);
        assert_eq!((both, partial), (24, 40));
        assert_eq!(stats["heavy_files"], heavy_files);
        assert_eq!(stats["body_vectors"], body_chunks);
    }
    assert_eq!(rare, [i64::from(corpus::PRIVATE_NOTE)]);
    Ok(())
}

#[test]
fn unique_lookups_isolate_grants_and_selection_mixes_file_counts() -> Result<()> {
    let first = corpus::layout(0);
    let docs = first.as_array().context("batch")?;
    let selected = &docs[..corpus::SELECTED as usize];
    assert!(selected.iter().any(|d| d["files"] == 0));
    assert!(selected.iter().any(|d| d["files"] == 1));
    assert!(
        selected
            .iter()
            .any(|d| d["files"].as_i64().is_some_and(|n| n > 20))
    );

    let page = &docs[(corpus::CIRCLE_PAGE - 1) as usize];
    let file = &docs[(corpus::DIRECT_FILE - 1) as usize];
    let note = &docs[(corpus::PRIVATE_NOTE - 1) as usize];
    assert!(page["deep_hit"] == true && page["pages"][0].as_i64().context("deep page")? > 100);
    assert!(file["name_hit"] == true && file["files"].as_i64().context("named file")? > 0);
    assert!(page["circle"] == true && page["direct"] == false);
    assert!(file["circle"] == false && file["direct"] == true);
    assert!(note["circle"] == false && note["direct"] == false);
    assert!(note["n"].as_i64().context("private note")? > i64::from(corpus::SELECTED));
    let next = corpus::layout(1);
    assert!(
        next.as_array()
            .context("second batch")?
            .iter()
            .all(|d| d["deep_hit"] == false && d["name_hit"] == false)
    );
    Ok(())
}

#[test]
fn report_records_actual_distribution_by_mode() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let stats = serde_json::json!({
        "off": corpus::expected_counts(10, false),
        "fallback": corpus::expected_counts(10, true),
        "hybrid": corpus::expected_counts(10, true)
    });
    write(
        dir.path(),
        None,
        Metadata {
            stats: &stats,
            ..metadata()
        },
        vec![cases(1)],
    )?;
    let raw: Value = serde_json::from_slice(&fs::read(dir.path().join("samples.json"))?)?;
    assert_eq!(raw["stats"], stats);
    assert!(
        fs::read_to_string(dir.path().join("summary.md"))?
            .contains("| page vectors | 0 | 22000 | 22000 |")
    );
    assert_eq!(raw["stats"]["off"]["page_vectors"], 0);
    assert_eq!(raw["stats"]["hybrid"]["name_vectors"], 22000);
    assert_eq!(raw["workload"], "test");
    Ok(())
}
