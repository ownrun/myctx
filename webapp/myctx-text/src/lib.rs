//! What of a text is safe to show, and what changed in it?
//!
//! Never knows: The browser and the server.
//!
//! Pure Rust text engines for the myctx web console: safe Markdown parsing/link sanitization
//! and Myers line/metadata diffing.
//!
//! Keep this crate free of browser (`web-sys`, `gloo-net`), UI (`leptos`), and server crates
//! so all parsers, sanitizers, and diff algorithms stay fast to test natively.

#![warn(unreachable_pub)]

pub mod diff;
pub mod email;
pub mod markdown;
