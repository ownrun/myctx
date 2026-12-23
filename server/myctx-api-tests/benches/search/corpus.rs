//! A fixed distribution per block keeps the rare, broad and skewed cases
//! comparable as the library grows. IDs reserve room for archived records.
use serde_json::{Value, json};

pub const BLOCK: i32 = 400;
pub const ARCHIVED: i32 = 60;
pub const STRIDE: i32 = 1000;
pub const SELECTED: i32 = 16;

pub fn files(slot: i32) -> i32 {
    const HEAVY: [i32; 16] = [
        280, 200, 180, 150, 130, 125, 120, 80, 75, 65, 60, 50, 40, 35, 30, 36,
    ];
    match slot {
        1..=16 => HEAVY[(slot - 1) as usize],
        17..=52 => 10,
        53..=100 => 3,
        101..=140 => 1,
        _ => 0,
    }
}

fn passages(slot: i32) -> i32 {
    // Permute lengths independently of file counts and permissions.
    match (slot * 137) % BLOCK {
        0..230 => 1,
        230..290 => 2,
        290..340 => 3,
        340..360 => 7,
        360..380 => 11,
        380..395 => 17,
        _ => 33,
    }
}

fn page_chunks(slot: i32) -> i32 {
    match slot {
        1 => 520,
        2 => 480,
        3 => 465,
        4..=16 => 35,
        _ => 0,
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
                    _ if n == 111 => "cobaltfinch",
                    _ if slot > BLOCK => "archived repo review cobaltfinch",
                    _ => "meeting notes",
                };
                json!({
                    "n": n, "slot": slot, "terms": terms, "files": files(slot),
                    "chunks": passages(slot), "page_chunks": page_chunks(slot),
                    "archived": slot > BLOCK, "other_owner": (261..=BLOCK).contains(&slot),
                })
            })
            .collect(),
    )
}

// Check the database after loading. Identical mistakes in both revisions
// must not silently shrink the work being timed.
pub fn expected_counts(blocks: i32, embeddings: bool) -> Value {
    let indexed = if embeddings { blocks } else { 0 };
    json!({
        "active": BLOCK * blocks, "archived": ARCHIVED * blocks,
        "without_files": 260 * blocks, "files": 2200 * blocks, "max_files": 280,
        "heavy_files": 1656 * blocks, "pages": 44 * blocks,
        "circle_links": 100 * blocks, "direct_reads": 75 * blocks,
        "body_vectors": 1280 * indexed, "name_vectors": 2200 * indexed,
        "page_vectors": 2200 * indexed,
    })
}
