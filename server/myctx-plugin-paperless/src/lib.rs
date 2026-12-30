//! How does this one system work?
//!
//! Never knows: Our database, records, settings, other plugins.
//!
//! The system is a Paperless-ngx server. The caller gives the settings and the login of one server and the private hosts
//! that it may call. It gets lists, documents and PDFs, and the document of ours that each one becomes.
//!
//! It uses the network through `myctx-net-guard`, but no files. It logs only when Paperless-ngx does not say the names of
//! correspondents or types, because the caller gets the documents without them.

mod address;
mod documents;
mod draft;
mod explain;
#[cfg(test)]
mod fake_server;
mod login;
mod plugin;
mod server;
mod settings;

pub use plugin::PaperlessPlugin;
