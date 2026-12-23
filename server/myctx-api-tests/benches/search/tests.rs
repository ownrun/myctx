//! Exercise the coordinator without a database or container engine.
mod report;

use std::fs;

use anyhow::{Result, bail};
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
    write(out, None, paired(), vec![cases(120), cases(100)])?;
    let summary = fs::read_to_string(out.join("summary.md"))?;
    assert!(summary.contains("100.00 / 120.00 (+20.0%)"));
    assert!(summary.contains("median, p95"));
    write(out, None, paired(), vec![cases(120)])?;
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
