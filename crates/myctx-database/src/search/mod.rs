//! How do I find it?
//!
//! Never knows: How a record is changed, or how a text becomes a vector.
//!
//! A list and a search have the same filters and rows. The caller joins what the searches by words and by meaning
//! find, and asks the model for the vectors.

pub mod catalog;
pub mod documents;
pub mod file_texts;
pub mod lists;
pub mod meaning;
pub mod orientation;
pub mod relations;
pub mod vectors;
#[cfg(test)]
mod workload;
