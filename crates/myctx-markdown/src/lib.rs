//! What of a Markdown text is safe to show?
//!
//! Never knows: The browser and the server.
//!
//! `pulldown-cmark` reads the Markdown. This crate decides what of it may be shown, and gives plain
//! parts that the console draws without inserting HTML. Every link goes through `links.rs`. The
//! console passes in its own address, and decides what a link to it may open. Without
//! `web-sys`, `gloo-net` and Leptos, the tests run natively.

#![warn(unreachable_pub)]

mod links;
mod markdown;
mod web_addresses;

pub use links::{ConsoleLinks, LinkTarget};
pub use markdown::{BlockNode, HeadingLevel, InlineNode, Limits, parse_markdown_with, plain_text};
