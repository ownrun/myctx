//! What of a Markdown text is safe to show?
//!
//! Never knows: The browser and the server.
//!
//! `pulldown-cmark` reads the Markdown. This crate decides what of it may be shown, and gives plain
//! parts that the console draws without inserting HTML. Every link goes through `links.rs`. The
//! console passes in its own address and a function that knows its pages. It also calls `mark_hidden`
//! for all other texts, such as titles, so that no text hides something from a person. Without
//! `web-sys`, `gloo-net` and Leptos, the tests run natively.

#![warn(unreachable_pub)]

mod hidden;
mod links;
mod markdown;
mod parts;
mod web_addresses;

pub use hidden::mark_hidden;
pub use links::{ConsoleLinks, LinkTarget};
pub use markdown::parse_markdown;
pub use parts::{BlockNode, HeadingLevel, InlineNode, plain_text};
