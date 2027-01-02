//! What do the tests of a running server share?
//!
//! Never knows: How to start a browser or install a release.
//!
//! It prepares the server and provides HTTP clients for API and administrative tests.
mod client;
pub mod fixtures;
pub mod mocks;
