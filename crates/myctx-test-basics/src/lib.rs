//! What do tests share that needs none of our crates?
//!
//! Never knows: Types defined by other myctx crates.
//!
//! The tests of every crate can use these helpers, also the ones inside `myctx-blobs` and `myctx-age-keys`. A helper
//! that uses a type of ours goes to another crate: the tests inside the crate of that type would get a second,
//! different copy of it.

mod age_keys;
mod temp_dir;

pub use age_keys::{test_classical_age_recipient, test_encode_bech32, test_pq_age_recipient};
pub use temp_dir::TestTempDir;
