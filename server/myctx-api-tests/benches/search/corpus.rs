//! Repeat the same mix of documents at every scale. Only the first block
//! has the three unique lookup targets and the selected client grant.
use std::ops::RangeInclusive;

use serde_json::{Value, json};

pub const BLOCK: i32 = 400;
pub const ARCHIVED: i32 = 60;
pub const STRIDE: i32 = 1000;
pub const SELECTED: i32 = 16;

const OWNER_DOCS: i32 = 260;
pub const OWNER: RangeInclusive<i32> = 1..=OWNER_DOCS;
pub const TEXT_OWNER: RangeInclusive<i32> = OWNER_DOCS + 1..=BLOCK;
pub const CIRCLE: RangeInclusive<i32> = 1..=100;
pub const DIRECT: RangeInclusive<i32> = 51..=125;

// Exercise each grant independently, plus a private hit hidden from both.
pub const CIRCLE_PAGE: i32 = 1;
pub const DIRECT_FILE: i32 = 101;
pub const PRIVATE_NOTE: i32 = 151;

// Return file count and the passage counts of files with extracted text.
// A coprime multiplier spreads the heavy parents across grants and terms.
pub fn attachments(slot: i32) -> (i32, &'static [i32]) {
    if !OWNER.contains(&slot) {
        return (0, &[]);
    }
    match (slot - 1) * 73 % OWNER_DOCS {
        0 => (280, &[375, 10, 10]),
        1..=3 => (160, &[375, 10, 10]),
        4..=7 => (112, &[35, 10, 10]),
        8..=13 => (56, &[35, 10, 10]),
        14..=15 => (56, &[35]),
        16..=51 => (10, &[]),
        52..=99 => (3, &[]),
        100..=139 => (1, &[]),
        _ => (0, &[]),
    }
}

fn passages(slot: i32) -> i32 {
    // Most bodies fit one chunk. A small tail spans many chunks.
    match (slot * 137) % BLOCK {
        0..220 => 1,
        220..340 => 3,
        340..390 => 8,
        _ => 30,
    }
}

pub fn layout(block: i32) -> Value {
    Value::Array(
        (1..=BLOCK + ARCHIVED)
            .map(|slot| {
                let n = block * STRIDE + slot;
                let terms = match slot {
                    1..=24 => "repo changes for review",
                    25..=44 => "repo changes",
                    45..=64 => "review notes",
                    _ if n == PRIVATE_NOTE => "cobaltfinch",
                    _ if slot > BLOCK => "archived repo review cobaltfinch",
                    _ => "meeting notes",
                };
                let (files, pages) = attachments(slot);
                json!({
                    "n": n, "slot": slot, "terms": terms, "files": files,
                    "chunks": passages(slot), "pages": pages,
                    "archived": slot > BLOCK, "other_owner": TEXT_OWNER.contains(&slot),
                    "circle": CIRCLE.contains(&slot), "direct": DIRECT.contains(&slot),
                    "log_hit": block == 0 && files >= 160, "deep_hit": n == CIRCLE_PAGE, "name_hit": n == DIRECT_FILE,
                })
            })
            .collect(),
    )
}

// Check independent totals after loading, even if both revisions agree.
pub fn expected_counts(blocks: i32, embeddings: bool) -> Value {
    let indexed = if embeddings { blocks } else { 0 };
    json!({
        "active": BLOCK * blocks, "archived": ARCHIVED * blocks,
        "without_files": 260 * blocks, "files": 2200 * blocks, "max_files": 280,
        "heavy_files": 1656 * blocks, "pages": 44 * blocks,
        "circle_only": 50 * blocks, "direct_only": 25 * blocks, "both_grants": 50 * blocks,
        "body_vectors": 1280 * indexed, "name_vectors": 2200 * indexed,
        "page_vectors": 2200 * indexed,
    })
}
