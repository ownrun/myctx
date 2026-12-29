//! How does this one system work?
//!
//! Never knows: Our database, records, settings, other plugins.
//!
//! The system is a Paperless-ngx server. The caller gives the settings and the login of one server and the private hosts
//! that it may call. It gets lists, documents and PDFs, and the document of ours that each one becomes.

mod client;
mod login;
mod settings;

pub use client::{
    LivePaperlessTransport, PaperlessDocumentDetail, PaperlessDocumentSummary,
    PaperlessDownloadedPdf, PaperlessListResult, PaperlessTestResult, PaperlessTransport,
    format_paperless_external_key, format_paperless_external_uri,
    prepare_paperless_document_for_import, validate_and_normalize_base_url,
};
pub use login::PaperlessCredentials;
pub use settings::PaperlessSourceConfig;
