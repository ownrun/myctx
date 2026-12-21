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
    text.split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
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

    for d in 0..=limit {
        trace.push(v.clone());
        let mut next = v.clone();
        let d_i = d as isize;
        let mut k = -d_i;
        while k <= d_i {
            let mut x = if k == -d_i
                || (k != d_i && get_v(&v, k - 1 + offset) < get_v(&v, k + 1 + offset))
            {
                get_v(&v, k + 1 + offset)
            } else {
                get_v(&v, k - 1 + offset) + 1
            };
            let mut y = x - k;
            while (x as usize) < n && (y as usize) < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            set_v(&mut next, k + offset, x);
            if (x as usize) >= n && (y as usize) >= m {
                let mut ops = Vec::new();
                let mut bx = n as isize;
                let mut by = m as isize;
                for step in (1..=d).rev() {
                    let prev_v = trace.get(step)?;
                    let step_i = step as isize;
                    let cur_k = bx - by;
                    let prev_k = if cur_k == -step_i
                        || (cur_k != step_i
                            && get_v(prev_v, cur_k - 1 + offset)
                                < get_v(prev_v, cur_k + 1 + offset))
                    {
                        cur_k + 1
                    } else {
                        cur_k - 1
                    };
                    let prev_x = get_v(prev_v, prev_k + offset);
                    let prev_y = prev_x - prev_k;

                    while bx > prev_x && by > prev_y {
                        ops.push(EditOp::Eq);
                        bx -= 1;
                        by -= 1;
                    }
                    if bx == prev_x {
                        ops.push(EditOp::Add);
                    } else {
                        ops.push(EditOp::Del);
                    }
                    bx = prev_x;
                    by = prev_y;
                }
                while bx > 0 && by > 0 {
                    ops.push(EditOp::Eq);
                    bx -= 1;
                    by -= 1;
                }
                ops.reverse();
                return Some(ops);
            }
            k += 2;
        }
        v = next;
    }

    None
}

fn collapse_unchanged(lines: Vec<DiffLine>) -> Vec<DiffRenderItem> {
    let mut out = Vec::new();
    let mut collapse_id = 0usize;
    let total = lines.len();
    let mut i = 0usize;

    while i < total {
        if lines[i].kind != DiffLineKind::Context {
            out.push(DiffRenderItem::Line(lines[i].clone()));
            i += 1;
            continue;
        }

        let run_start = i;
        while i < total && lines[i].kind == DiffLineKind::Context {
            i += 1;
        }
        let run_end = i;
        let run_len = run_end - run_start;

        if run_len < COLLAPSE_MIN_RUN {
            for line in &lines[run_start..run_end] {
                out.push(DiffRenderItem::Line(line.clone()));
            }
            continue;
        }

        let head_keep = if run_start == 0 { 0 } else { CONTEXT_KEEP };
        let tail_keep = if run_end == total { 0 } else { CONTEXT_KEEP };
        let hidden_start = run_start + head_keep;
        let hidden_end = run_end.saturating_sub(tail_keep);

        for line in &lines[run_start..hidden_start] {
            out.push(DiffRenderItem::Line(line.clone()));
        }
        if hidden_end > hidden_start {
            out.push(DiffRenderItem::Collapsed {
                id: collapse_id,
                lines: lines[hidden_start..hidden_end].to_vec(),
            });
            collapse_id += 1;
        }
        for line in &lines[hidden_end..run_end] {
            out.push(DiffRenderItem::Line(line.clone()));
        }
    }

    out
}

pub fn compute_line_diff(before: &str, after: &str) -> LineDiffResult {
    let a = split_lines(before);
    let b = split_lines(after);

    if a.len() + b.len() > MAX_DIFF_LINES * 2 {
        return LineDiffResult {
            too_large: true,
            fallback_used: false,
            added: b.len(),
            removed: a.len(),
            items: Vec::new(),
        };
    }

    // O(N) common prefix/suffix trimming keeps large documents with localized edits fast
    // and well within the Myers edit-distance budget.
    let mut prefix = 0usize;
    let min_len = a.len().min(b.len());
    while prefix < min_len && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < (min_len - prefix) && a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix] {
        suffix += 1;
    }

    let a_mid = &a[prefix..a.len() - suffix];
    let b_mid = &b[prefix..b.len() - suffix];

    if let Some(mid_ops) = myers_diff(a_mid, b_mid, MAX_MYERS_D) {
        let mut lines = Vec::with_capacity(prefix + mid_ops.len() + suffix);
        let mut old_idx = 0usize;
        let mut new_idx = 0usize;
        let mut added = 0usize;
        let mut removed = 0usize;

        for line in &a[..prefix] {
            old_idx += 1;
            new_idx += 1;
            lines.push(DiffLine {
                kind: DiffLineKind::Context,
                old_line: Some(old_idx),
                new_line: Some(new_idx),
                text: (*line).to_string(),
            });
        }

        for op in mid_ops {
            match op {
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
            }
        }

        for line in &a[a.len() - suffix..] {
            old_idx += 1;
            new_idx += 1;
            lines.push(DiffLine {
                kind: DiffLineKind::Context,
                old_line: Some(old_idx),
                new_line: Some(new_idx),
                text: (*line).to_string(),
            });
        }

        return LineDiffResult {
            too_large: false,
            fallback_used: false,
            added,
            removed,
            items: collapse_unchanged(lines),
        };
    }

    // Fallback: mark all old lines deleted and all new lines added.
    let mut lines = Vec::with_capacity(a.len() + b.len());
    for (idx, line) in a.iter().enumerate() {
        lines.push(DiffLine {
            kind: DiffLineKind::Del,
            old_line: Some(idx + 1),
            new_line: None,
            text: (*line).to_string(),
        });
    }
    for (idx, line) in b.iter().enumerate() {
        lines.push(DiffLine {
            kind: DiffLineKind::Add,
            old_line: None,
            new_line: Some(idx + 1),
            text: (*line).to_string(),
        });
    }
    LineDiffResult {
        too_large: false,
        fallback_used: true,
        added: b.len(),
        removed: a.len(),
        items: lines.into_iter().map(DiffRenderItem::Line).collect(),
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
    let mut before_tags: Vec<&str> = before.tags.iter().map(String::as_str).collect();
    let mut after_tags: Vec<&str> = after.tags.iter().map(String::as_str).collect();
    before_tags.sort_unstable();
    after_tags.sort_unstable();
    if before_tags != after_tags {
        let format_tags = |tags: &[&str]| -> String {
            if tags.is_empty() {
                "none".to_string()
            } else {
                tags.iter()
                    .map(|t| format!("#{t}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        };
        changes.push(MetadataChange {
            field: "Tags",
            before: format_tags(&before_tags),
            after: format_tags(&after_tags),
        });
    }
    if before.starts_on != after.starts_on {
        changes.push(MetadataChange {
            field: "Starts on",
            before: before.starts_on.unwrap_or("-").to_string(),
            after: after.starts_on.unwrap_or("-").to_string(),
        });
    }
    if before.ends_on != after.ends_on {
        changes.push(MetadataChange {
            field: "Ends on",
            before: before.ends_on.unwrap_or("-").to_string(),
            after: after.ends_on.unwrap_or("-").to_string(),
        });
    }
    if before.archived_at != after.archived_at {
        changes.push(MetadataChange {
            field: "Archived",
            before: before.archived_at.unwrap_or("active").to_string(),
            after: after.archived_at.unwrap_or("active").to_string(),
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
}
