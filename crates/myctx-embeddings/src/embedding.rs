//! In a file of its own, because `nutype` makes an `EmbeddingError` here too.

use nutype::nutype;

/// The vector of one text. It has no `Debug`, because it tells what the text is about.
#[nutype(
    validate(predicate = |v| v.iter().all(|x| x.is_finite()) && v.iter().any(|x| *x != 0.0)),
    derive(Deref, Deserialize)
)]
pub struct Embedding(Vec<f32>);
