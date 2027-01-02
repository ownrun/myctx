//! How does this one system work?
//!
//! Never knows: Our database, records, settings, other connectors.
//!
//! The system is a Paperless-ngx server. The caller gives the settings and the login of one server and the private hosts
//! that it may call. It gets lists, documents and PDFs, and the document of ours that each one becomes.
//! For an upload it gets only the chosen text or file. It moves a document only to a confirmed trash.
//!
//! It uses the network through `myctx-net-guard`, but no files. It logs only when Paperless-ngx does not say the names of
//! correspondents or types, because the caller gets the documents without them.

mod connector;
mod doc_id;
mod documents;
mod draft;
#[cfg(test)]
mod fake_server;
mod login;
mod server;
mod settings;
mod trash;
mod upload;

pub use connector::PaperlessConnector;
