//! How does this one system work?
//!
//! Never knows: Our database, records, settings, other plugins.
//!
//! The system is a Paperless-ngx server. The caller gives the settings and the login of one server and the private hosts
//! that it may call. It gets lists, documents and PDFs, and the document of ours that each one becomes.

mod client;
mod explain;
mod login;
mod plugin;
mod settings;

pub use client::{
    LivePaperlessTransport, PaperlessDocumentDetail, PaperlessDocumentSummary,
    PaperlessDownloadedPdf, PaperlessListResult, PaperlessPlace, PaperlessTestResult,
    PaperlessTransport,
};
pub use login::PaperlessCredentials;
pub use plugin::PaperlessPlugin;
pub use settings::PaperlessPluginConfig;
