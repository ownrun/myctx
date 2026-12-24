use std::collections::BTreeMap;
use std::fmt::Write;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Deserialize, Serialize)]
pub struct Sample {
    pub ms: f64,
    pub hits: i64,
    pub reads: i64,
    pub temp: i64,
}
pub type Samples = BTreeMap<String, Vec<Sample>>;
type Summary = BTreeMap<String, BTreeMap<String, f64>>;

// Alternate which revision runs first. Always exercise the same checks during warmup.
pub fn sample(
    results: &mut [Samples],
    case: &str,
    warmups: usize,
    count: usize,
    mut request: impl FnMut(usize) -> Result<Sample>,
) -> Result<()> {
    for i in 0..warmups + count {
        for j in 0..results.len() {
            let side = (i + j) % results.len();
            let result = request(side)?;
            if i >= warmups {
                results[side]
                    .entry(case.to_owned())
                    .or_default()
                    .push(result);
            }
        }
    }
    Ok(())
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(f64::total_cmp);
    let n = values.len();
    f64::midpoint(values[(n - 1) / 2], values[n / 2])
}

pub fn summarize(samples: &Samples) -> Summary {
    samples
        .iter()
        .map(|(case, rows)| {
            let mut ms = rows.iter().map(|r| r.ms).collect::<Vec<_>>();
            let mid = median(&mut ms);
            let p95 = ms[(95 * ms.len()).div_ceil(100) - 1];
            let metrics = [
                ("median", mid),
                ("p95", p95),
                (
                    "hits",
                    median(&mut rows.iter().map(|r| r.hits as f64).collect::<Vec<_>>()),
                ),
                (
                    "reads",
                    median(&mut rows.iter().map(|r| r.reads as f64).collect::<Vec<_>>()),
                ),
                (
                    "temp",
                    rows.iter().map(|r| r.temp).max().unwrap_or_default() as f64,
                ),
            ];
            (
                case.clone(),
                metrics
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v))
                    .collect(),
            )
        })
        .collect()
}

#[derive(Serialize, Deserialize)]
struct Run {
    commit: String,
    time: String,
    cases: Summary,
}

pub fn regression(old: f64, new: f64) -> bool {
    new - old > 5.0 && new * 100.0 > old * 115.0
}

fn render(
    current: &Summary,
    previous: &Summary,
    description: &str,
) -> Result<(String, Vec<String>)> {
    let mut alerts = Vec::new();
    let mut text = format!(
        "## Search performance\n\n{description}\n\nLatency in ms. Median shared buffer hits and reads, maximum temporary blocks written. Paired values show reference / current.\n\n| Documents / client and query / embedding mode | Median | p95 | Hits | Reads | Temp | Warning |\n|---|---:|---:|---:|---:|---:|---|\n"
    );
    for (case, values) in current {
        write!(text, "| {case} |")?;
        let mut warnings = Vec::new();
        for metric in ["median", "p95", "hits", "reads", "temp"] {
            let value = values[metric];
            if let Some(&old) = previous.get(case).and_then(|v| v.get(metric)) {
                write!(text, " {old:.2} /")?;
                if matches!(metric, "median" | "p95") && old > 0.0 {
                    write!(text, " {value:.2} ({:+.1}%) |", 100.0 * (value / old - 1.0))?;
                    if regression(old, value) {
                        warnings.push(metric);
                    }
                    continue;
                }
            }
            write!(text, " {value:.2} |")?;
        }
        let warnings = warnings.join(", ");
        if !warnings.is_empty() {
            alerts.push(format!(
                "Search {case} {warnings} increased by over 15% and 5 ms"
            ));
        }
        writeln!(text, " {warnings} |")?;
    }
    Ok((text, alerts))
}

pub struct Metadata<'a> {
    pub workload: &'a str,
    pub stats: &'a Value,
    pub head: &'a str,
    pub base: Option<&'a str>,
    pub profile: &'a str,
    pub image: &'a str,
    pub fingerprint: &'a str,
}

pub fn write(
    out: &Path,
    history: Option<&Path>,
    meta: Metadata<'_>,
    samples: Vec<Samples>,
) -> Result<Vec<String>> {
    let Metadata {
        workload,
        stats,
        head,
        base,
        profile,
        image,
        fingerprint,
    } = meta;
    let mut runs: Vec<Run> = Vec::new();
    if let Some(path) = history
        && path.try_exists()?
    {
        let mut data: Value = serde_json::from_slice(&fs::read(path)?)?;
        if data["fingerprint"] == fingerprint {
            runs = serde_json::from_value(data["runs"].take())?;
        }
    }
    let current = summarize(&samples[0]);
    let mut raw = BTreeMap::from([("head", &samples[0])]);
    let mut reference = Summary::new();
    let description = if let Some(rev) = base {
        if let Some(other) = samples.get(1) {
            raw.insert("base", other);
            reference = summarize(other);
            format!("Alternating `{rev:.12}` and `{head:.12}` on one runner.")
        } else {
            format!("Head only at `{head:.12}`. Base `{rev:.12}` failed to build. No comparison.")
        }
    } else if runs.is_empty() {
        format!("Baseline for `{head:.12}`.")
    } else {
        let recent = &runs[runs.len().saturating_sub(7)..];
        reference = current.clone();
        for (name, metrics) in &mut reference {
            for (metric, value) in metrics {
                let mut values = recent
                    .iter()
                    .map(|run| run.cases.get(name).and_then(|v| v.get(metric)).copied())
                    .collect::<Option<Vec<_>>>()
                    .context("incomplete benchmark history")?;
                *value = median(&mut values);
            }
        }
        format!(
            "Comparing `{head:.12}` with the median of {} previous runs.",
            recent.len()
        )
    };
    let count = samples[0].values().next().map_or(0, Vec::len);
    let (mut text, alerts) = render(
        &current,
        &reference,
        &format!("{description} Cargo profile `{profile}`. {count} measurements per case."),
    )?;
    writeln!(text, "\n### Generated workload ({workload})\n")?;
    writeln!(
        text,
        "| Fixture | Off | Fallback | Hybrid |\n|---|---:|---:|---:|"
    )?;
    for metric in stats["hybrid"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.keys())
    {
        writeln!(
            text,
            "| {} | {} | {} | {} |",
            metric.replace('_', " "),
            stats["off"][metric],
            stats["fallback"][metric],
            stats["hybrid"][metric]
        )?;
    }
    let time = chrono::Utc::now().to_rfc3339();
    fs::create_dir_all(out)?;
    fs::write(out.join("summary.md"), &text)?;
    fs::write(
        out.join("samples.json"),
        serde_json::to_vec(&json!({
            "workload":workload,"stats":stats,"head":head,"base":base,"time":time,"profile":profile,"image":image,
            "fingerprint":fingerprint,"samples":raw,"reference":reference
        }))?,
    )?;
    runs.push(Run {
        commit: head.to_owned(),
        time,
        cases: current,
    });
    let runs = &runs[runs.len().saturating_sub(30)..];
    fs::write(
        out.join("history.json"),
        serde_json::to_vec(&json!({"fingerprint":fingerprint,"runs":runs}))?,
    )?;
    print!("{text}");
    Ok(alerts)
}
