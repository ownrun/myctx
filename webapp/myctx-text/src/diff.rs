pub const MAX_DIFF_LINES: usize = 1500;
const MAX_MYERS_D: usize = 800;
const COLLAPSE_MIN_RUN: usize = 7;
const CONTEXT_KEEP: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffLineKind {
    Context,
    Add,
    Del,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffRenderItem {
    Line(DiffLine),
    Collapsed { id: usize, lines: Vec<DiffLine> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineDiffResult {
    pub too_large: bool,
    pub fallback_used: bool,
    pub added: usize,
    pub removed: usize,
    pub items: Vec<DiffRenderItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataChange {
    pub field: &'static str,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionMetaSnapshot<'a> {
    pub title: &'a str,
    pub space: &'a str,
    pub tags: &'a [String],
    pub starts_on: Option<&'a str>,
    pub ends_on: Option<&'a str>,
    pub archived_at: Option<&'a str>,
}

fn split_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut rest = Some(text);
    std::iter::from_fn(|| {
        let line = rest?;
        let Some(end) = line.find(['\r', '\n']) else {
            rest = None;
            return Some(line);
        };
        let tail = &line[end..];
        rest = Some(tail.strip_prefix("\r\n").unwrap_or(&tail[1..]));
        Some(&line[..end])
    })
    .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditOp {
    Eq,
    Add,
    Del,
}

fn get_v(arr: &[isize], idx: isize) -> isize {
    usize::try_from(idx)
        .ok()
        .and_then(|i| arr.get(i).copied())
        .unwrap_or(0)
}

fn set_v(arr: &mut [isize], idx: isize, val: isize) {
    if let Ok(i) = usize::try_from(idx)
        && let Some(slot) = arr.get_mut(i)
    {
        *slot = val;
    }
}

fn myers_diff(a: &[&str], b: &[&str], max_d: usize) -> Option<Vec<EditOp>> {
    let n = a.len();
    let m = b.len();
    let limit = (n + m).min(max_d);
    let offset = limit as isize;
    let size = 2 * limit + 1;
    let mut v = vec![0isize; size];
    let mut trace: Vec<Vec<isize>> = Vec::new();

    (0..=limit)
        .find_map(|d| {
            trace.push(v.clone());
            let mut next = v.clone();
            let d_i = d as isize;
            let reached_end = (-d_i..=d_i).step_by(2).any(|k| {
                let start = if k == -d_i
                    || (k != d_i && get_v(&v, k - 1 + offset) < get_v(&v, k + 1 + offset))
                {
                    get_v(&v, k + 1 + offset)
                } else {
                    get_v(&v, k - 1 + offset) + 1
                };
                let matching = a
                    .iter()
                    .skip(start as usize)
                    .zip(b.iter().skip((start - k) as usize))
                    .take_while(|(left, right)| left == right)
                    .count();
                let x = start + matching as isize;
                set_v(&mut next, k + offset, x);
                (x as usize) >= n && ((x - k) as usize) >= m
            });
            if reached_end {
                return Some(backtrack(&trace, n, m, offset));
            }
            v = next;
            None
        })
        .flatten()
}

fn backtrack(trace: &[Vec<isize>], n: usize, m: usize, offset: isize) -> Option<Vec<EditOp>> {
    let mut ops = Vec::new();
    let mut bx = n as isize;
    let mut by = m as isize;
    (1..trace.len()).rev().try_for_each(|step| {
        let prev_v = trace.get(step)?;
        let step_i = step as isize;
        let cur_k = bx - by;
        let prev_k = if cur_k == -step_i
            || (cur_k != step_i
                && get_v(prev_v, cur_k - 1 + offset) < get_v(prev_v, cur_k + 1 + offset))
        {
            cur_k + 1
        } else {
            cur_k - 1
        };
        let prev_x = get_v(prev_v, prev_k + offset);
        let prev_y = prev_x - prev_k;

        let diagonal = (bx - prev_x).min(by - prev_y).max(0);
        ops.extend(std::iter::repeat_n(EditOp::Eq, diagonal as usize));
        ops.push(if bx - diagonal == prev_x {
            EditOp::Add
        } else {
            EditOp::Del
        });
        bx = prev_x;
        by = prev_y;
        Some(())
    })?;
    ops.extend(std::iter::repeat_n(EditOp::Eq, bx.min(by).max(0) as usize));
    ops.reverse();
    Some(ops)
}

fn collapse_unchanged(lines: Vec<DiffLine>) -> Vec<DiffRenderItem> {
    let mut out = Vec::new();
    let mut collapse_id = 0usize;
    let total = lines.len();
    let mut run_end = 0usize;

    lines
        .chunk_by(|left, right| {
            left.kind == DiffLineKind::Context && right.kind == DiffLineKind::Context
        })
        .for_each(|run| {
            let run_start = run_end;
            run_end += run.len();
            if run.len() < COLLAPSE_MIN_RUN {
                out.extend(run.iter().cloned().map(DiffRenderItem::Line));
                return;
            }

            let head_keep = if run_start == 0 { 0 } else { CONTEXT_KEEP };
            let tail_keep = if run_end == total { 0 } else { CONTEXT_KEEP };
            let (head, rest) = run.split_at(head_keep);
            let (hidden, tail) = rest.split_at(rest.len() - tail_keep);

            out.extend(head.iter().cloned().map(DiffRenderItem::Line));
            out.push(DiffRenderItem::Collapsed {
                id: collapse_id,
                lines: hidden.to_vec(),
            });
            collapse_id += 1;
            out.extend(tail.iter().cloned().map(DiffRenderItem::Line));
        });

    out
}

pub fn compute_line_diff(before: &str, after: &str) -> LineDiffResult {
    let a = split_lines(before);
    let b = split_lines(after);

    if a.len() > MAX_DIFF_LINES || b.len() > MAX_DIFF_LINES {
        return LineDiffResult {
            too_large: true,
            fallback_used: false,
            added: 0,
            removed: 0,
            items: Vec::new(),
        };
    }

    // O(N) common prefix/suffix trimming keeps large documents with localized edits fast
    // and well within the Myers edit-distance budget.
    let prefix = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();

    let a_mid = &a[prefix..a.len() - suffix];
    let b_mid = &b[prefix..b.len() - suffix];

    if let Some(mid_ops) = myers_diff(a_mid, b_mid, MAX_MYERS_D) {
        let mut lines = Vec::with_capacity(prefix + mid_ops.len() + suffix);
        let mut old_idx = 0usize;
        let mut new_idx = 0usize;
        let mut added = 0usize;
        let mut removed = 0usize;

        a[..prefix].iter().for_each(|line| {
            old_idx += 1;
            new_idx += 1;
            lines.push(DiffLine {
                kind: DiffLineKind::Context,
                old_line: Some(old_idx),
                new_line: Some(new_idx),
                text: (*line).to_string(),
            });
        });

        mid_ops.into_iter().for_each(|op| match op {
            EditOp::Eq => {
                let text = a.get(old_idx).copied().unwrap_or_default().to_string();
                old_idx += 1;
                new_idx += 1;
                lines.push(DiffLine {
                    kind: DiffLineKind::Context,
                    old_line: Some(old_idx),
                    new_line: Some(new_idx),
                    text,
                });
            }
            EditOp::Del => {
                let text = a.get(old_idx).copied().unwrap_or_default().to_string();
                old_idx += 1;
                removed += 1;
                lines.push(DiffLine {
                    kind: DiffLineKind::Del,
                    old_line: Some(old_idx),
                    new_line: None,
                    text,
                });
            }
            EditOp::Add => {
                let text = b.get(new_idx).copied().unwrap_or_default().to_string();
                new_idx += 1;
                added += 1;
                lines.push(DiffLine {
                    kind: DiffLineKind::Add,
                    old_line: None,
                    new_line: Some(new_idx),
                    text,
                });
            }
        });

        a[a.len() - suffix..].iter().for_each(|line| {
            old_idx += 1;
            new_idx += 1;
            lines.push(DiffLine {
                kind: DiffLineKind::Context,
                old_line: Some(old_idx),
                new_line: Some(new_idx),
                text: (*line).to_string(),
            });
        });

        return LineDiffResult {
            too_large: false,
            fallback_used: false,
            added,
            removed,
            items: collapse_unchanged(lines),
        };
    }

    // Fallback: preserve trimmed prefix/suffix context and mark only the middle block del/add.
    let mut lines = Vec::with_capacity(prefix + a_mid.len() + b_mid.len() + suffix);
    let mut old_idx = 0usize;
    let mut new_idx = 0usize;
    a[..prefix].iter().for_each(|line| {
        old_idx += 1;
        new_idx += 1;
        lines.push(DiffLine {
            kind: DiffLineKind::Context,
            old_line: Some(old_idx),
            new_line: Some(new_idx),
            text: (*line).to_string(),
        });
    });
    a_mid.iter().for_each(|line| {
        old_idx += 1;
        lines.push(DiffLine {
            kind: DiffLineKind::Del,
            old_line: Some(old_idx),
            new_line: None,
            text: (*line).to_string(),
        });
    });
    b_mid.iter().for_each(|line| {
        new_idx += 1;
        lines.push(DiffLine {
            kind: DiffLineKind::Add,
            old_line: None,
            new_line: Some(new_idx),
            text: (*line).to_string(),
        });
    });
    a[a.len() - suffix..].iter().for_each(|line| {
        old_idx += 1;
        new_idx += 1;
        lines.push(DiffLine {
            kind: DiffLineKind::Context,
            old_line: Some(old_idx),
            new_line: Some(new_idx),
            text: (*line).to_string(),
        });
    });
    LineDiffResult {
        too_large: false,
        fallback_used: true,
        added: b_mid.len(),
        removed: a_mid.len(),
        items: collapse_unchanged(lines),
    }
}

pub fn compute_metadata_changes(
    before: &VersionMetaSnapshot<'_>,
    after: &VersionMetaSnapshot<'_>,
) -> Vec<MetadataChange> {
    let mut changes = Vec::new();
    if before.title != after.title {
        changes.push(MetadataChange {
            field: "Title",
            before: before.title.to_string(),
            after: after.title.to_string(),
        });
    }
    if before.space != after.space {
        changes.push(MetadataChange {
            field: "Space",
            before: before.space.to_string(),
            after: after.space.to_string(),
        });
    }
    let mut before_sorted: Vec<&str> = before.tags.iter().map(String::as_str).collect();
    let mut after_sorted: Vec<&str> = after.tags.iter().map(String::as_str).collect();
    before_sorted.sort_unstable();
    after_sorted.sort_unstable();
    if before_sorted != after_sorted {
        let format_tags = |tags: &[String]| -> String {
            if tags.is_empty() {
                "\u{2014}".to_string()
            } else {
                tags.iter()
                    .map(|t| format!("#{t}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            }
        };
        changes.push(MetadataChange {
            field: "Tags",
            before: format_tags(before.tags),
            after: format_tags(after.tags),
        });
    }
    if before.starts_on != after.starts_on {
        changes.push(MetadataChange {
            field: "Starts",
            before: before.starts_on.unwrap_or("\u{2014}").to_string(),
            after: after.starts_on.unwrap_or("\u{2014}").to_string(),
        });
    }
    if before.ends_on != after.ends_on {
        changes.push(MetadataChange {
            field: "Ends",
            before: before.ends_on.unwrap_or("\u{2014}").to_string(),
            after: after.ends_on.unwrap_or("\u{2014}").to_string(),
        });
    }
    if before.archived_at.is_some() != after.archived_at.is_some() {
        changes.push(MetadataChange {
            field: "Status",
            before: if before.archived_at.is_some() {
                "Archived"
            } else {
                "Active"
            }
            .to_string(),
            after: if after.archived_at.is_some() {
                "Archived"
            } else {
                "Active"
            }
            .to_string(),
        });
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_add_and_delete_lines() {
        let diff = compute_line_diff("alpha\nbeta\ngamma", "alpha\nbeta2\ngamma\ndelta");
        assert!(!diff.too_large);
        assert!(!diff.fallback_used);
        assert_eq!(diff.added, 2);
        assert_eq!(diff.removed, 1);
    }

    #[test]
    fn collapses_long_unchanged_runs() {
        let mut lines: Vec<String> = (1..=15).map(|n| format!("line {n}")).collect();
        let before = lines.join("\n");
        lines[0] = "line 1 changed".to_string();
        let after = lines.join("\n");
        let diff = compute_line_diff(&before, &after);
        assert!(
            diff.items
                .iter()
                .any(|item| matches!(item, DiffRenderItem::Collapsed { .. }))
        );
    }

    #[test]
    fn computes_metadata_changes() {
        let old_tags = vec!["draft".to_string()];
        let new_tags = vec!["final".to_string()];
        let changes = compute_metadata_changes(
            &VersionMetaSnapshot {
                title: "Old",
                space: "personal",
                tags: &old_tags,
                starts_on: None,
                ends_on: None,
                archived_at: None,
            },
            &VersionMetaSnapshot {
                title: "New",
                space: "family",
                tags: &new_tags,
                starts_on: None,
                ends_on: None,
                archived_at: None,
            },
        );
        assert_eq!(changes.len(), 3);
        assert_eq!(changes[0].field, "Title");
        assert_eq!(changes[1].field, "Space");
        assert_eq!(changes[2].field, "Tags");
        assert_eq!(changes[2].before, "#draft");
        assert_eq!(changes[2].after, "#final");

        // Reordered tags are not reported as a change.
        let reordered_a = vec!["b".to_string(), "a".to_string()];
        let reordered_b = vec!["a".to_string(), "b".to_string()];
        let no_change = compute_metadata_changes(
            &VersionMetaSnapshot {
                title: "Same",
                space: "personal",
                tags: &reordered_a,
                starts_on: None,
                ends_on: None,
                archived_at: None,
            },
            &VersionMetaSnapshot {
                title: "Same",
                space: "personal",
                tags: &reordered_b,
                starts_on: None,
                ends_on: None,
                archived_at: None,
            },
        );
        assert!(no_change.is_empty());
    }

    #[test]
    fn prefix_suffix_trimming_avoids_fallback_on_localized_edit() {
        let mut lines: Vec<String> = (0..1000).map(|i| format!("row {i}")).collect();
        let before = lines.join("\n");
        lines[500] = "row 500 updated".to_string();
        let after = lines.join("\n");
        let diff = compute_line_diff(&before, &after);
        assert!(!diff.too_large);
        assert!(!diff.fallback_used);
        assert_eq!(diff.added, 1);
        assert_eq!(diff.removed, 1);
    }

    #[test]
    fn guards_per_document_max_lines_and_normalizes_status_and_dates() {
        let huge = (0..1501)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let diff = compute_line_diff(&huge, "small");
        assert!(diff.too_large);
        assert!(diff.items.is_empty());

        let changes = compute_metadata_changes(
            &VersionMetaSnapshot {
                title: "Doc",
                space: "alice",
                tags: &[],
                starts_on: None,
                ends_on: Some("2026-01-01"),
                archived_at: None,
            },
            &VersionMetaSnapshot {
                title: "Doc",
                space: "alice",
                tags: &["travel".to_string(), "id".to_string()],
                starts_on: Some("2026-02-01"),
                ends_on: None,
                archived_at: Some("2026-03-01T00:00:00Z"),
            },
        );
        assert_eq!(changes.len(), 4);
        assert_eq!(changes[0].field, "Tags");
        assert_eq!(changes[0].before, "\u{2014}");
        assert_eq!(changes[0].after, "#travel #id");
        assert_eq!(changes[1].field, "Starts");
        assert_eq!(changes[1].before, "\u{2014}");
        assert_eq!(changes[1].after, "2026-02-01");
        assert_eq!(changes[2].field, "Ends");
        assert_eq!(changes[2].before, "2026-01-01");
        assert_eq!(changes[2].after, "\u{2014}");
        assert_eq!(changes[3].field, "Status");
        assert_eq!(changes[3].before, "Active");
        assert_eq!(changes[3].after, "Archived");
    }

    #[test]
    fn handles_identical_empty_and_myers_fallback_inputs() {
        let identical = compute_line_diff("same\nlines", "same\nlines");
        assert!(!identical.too_large);
        assert!(!identical.fallback_used);
        assert_eq!(identical.added, 0);
        assert_eq!(identical.removed, 0);

        let from_empty = compute_line_diff("", "line 1\nline 2");
        assert!(!from_empty.too_large);
        assert_eq!(from_empty.added, 2);
        assert_eq!(from_empty.removed, 0);

        // Two completely disjoint 450-line inputs (edit distance 900) exceed MAX_MYERS_D (800).
        let left = (0..450)
            .map(|i| format!("old-{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let right = (0..450)
            .map(|i| format!("new-{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let fallback = compute_line_diff(&left, &right);
        assert!(!fallback.too_large);
        assert!(fallback.fallback_used);
        assert_eq!(fallback.added, 450);
        assert_eq!(fallback.removed, 450);
    }
}
