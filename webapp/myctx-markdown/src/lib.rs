//! What of a Markdown text is safe to show?
//!
//! Never knows: The browser and the server.
//!
//! Turns Markdown from others into plain parts and drops links with an unsafe scheme. The console
//! draws the parts and never inserts HTML. It must also check absolute links to its own address,
//! which this crate cannot recognize. Without `web-sys`, `gloo-net` and Leptos, the tests run natively.

#![warn(unreachable_pub)]

mod markdown;

pub use markdown::{
    BlockNode, HeadingEntry, InlineNode, InternalLinkCanonicalizer, ListItemNode, ParsedMarkdown,
    parse_markdown_with,
};
