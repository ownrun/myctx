//! What can change in a connected file account.
use std::time::Duration;

use myctx_types::{
    BoxFuture, DocumentTitle, FileChangeState, MimeType, RecordText, UploadFilename,
};

use crate::connection::Connection;
use crate::error::ConnectorError;

pub trait FileChanges: Sync {
    /// Submit one new file once, after the caller has reserved the change. An error means nothing was sent.
    fn upload<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        upload: Upload,
        time: Duration,
    ) -> BoxFuture<'a, Result<FileChangeState, ConnectorError>>;
}

/// Only the contents that the caller may send. No Debug because the file can be sensitive.
pub enum Upload {
    Text {
        title: DocumentTitle,
        text: RecordText,
    },
    File {
        name: UploadFilename,
        mime: MimeType,
        bytes: Vec<u8>,
    },
}
