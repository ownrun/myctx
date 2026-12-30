//! What of a Markdown text is safe to show?
//!
//! Never knows: The browser and the server.
//!
//! `pulldown-cmark` reads the Markdown. This crate decides what of it may be shown, and gives plain
//! parts that the console draws without inserting HTML. All rules for links are in `links.rs`. The
//! console passes in its own address, so that they also cover full links to itself. Without
//! `web-sys`, `gloo-net` and Leptos, the tests run natively.

#![warn(unreachable_pub)]

mod links;
mod markdown;
mod web_addresses;

pub use links::{ConsoleLinks, LinkTarget};
pub use markdown::{BlockNode, HeadingEntry, InlineNode, ParsedMarkdown, parse_markdown_with};
