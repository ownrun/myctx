//! What does each part get from the settings?
//!
//! Never knows: Requests, the database and the rights of its owner.
//!
//! This crate holds only what the server and the commands of the owner both need. The options of a
//! service that only the server uses are made where the server is put together.

pub mod stores;
