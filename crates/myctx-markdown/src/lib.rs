//! What of a text is safe to show?
//!
//! Never knows: The browser and the server.
//!
//! `pulldown-cmark` reads Markdown, and this crate decides what of it may be shown. It gives plain parts, which
//! the console draws without inserting HTML.
//!
//! - **The console must** pass in its own address and a function that knows its pages. For a text that is not
//!   Markdown, such as a title, it must call `mark_hidden`.
//! - **The crate promises** that only allowed addresses are links, that the website of each link shows, and that
//!   a person sees where a text hides something.

#![warn(unreachable_pub)]

mod hidden;
mod links;
mod markdown;
mod parts;
mod web_addresses;

pub use hidden::mark_hidden;
pub use links::{ConsoleLinks, LinkTarget};
pub use markdown::parse_markdown;
pub use parts::{BlockNode, InlineNode, plain_text};
pub use pulldown_cmark::HeadingLevel;
