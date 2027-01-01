//! How do I find it?
//!
//! Never knows: How a record is changed, or how a text becomes a vector.
//!
//! A list and a search have the same filters and rows. `myctx-search` joins what the searches by words and by meaning
//! find, and asks the model for the vectors. It also still has the queries for the index of both.

pub mod catalog;
pub mod documents;
pub mod lists;
pub mod meaning;
pub mod orientation;
pub mod relations;
