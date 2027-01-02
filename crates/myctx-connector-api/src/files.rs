//! What can change in a connected file account.
use std::time::Duration;

use jiff::Timestamp;
use myctx_types::{
    BoxFuture, DocumentTitle, FileChangeState, MimeType, RecordText, UploadFilename,
};
use serde::{Deserialize, Serialize};

use crate::connection::Connection;
use crate::error::ConnectorError;
use crate::items::{ItemRef, Items};

pub trait FileChanges: Items {
    /// Submit one new file once, after the caller has reserved the change. An error means nothing was sent.
    fn upload<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        upload: Upload,
        time: Duration,
    ) -> BoxFuture<'a, Result<FileChangeState, ConnectorError>>;

    /// In request order. Do not ask the person unless all of them can go to the trash.
    fn check_trash<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        items: &'a [ItemRef],
        time: Duration,
    ) -> BoxFuture<'a, Result<TrashCheck, ConnectorError>>;

    /// Only for one item of a claimed selection. Check the trash and the snapshot again before moving it.
    fn move_to_trash<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        file: &'a FileSnapshot,
        time: Duration,
    ) -> BoxFuture<'a, FileChangeState>;
}

pub enum TrashCheck {
    Ready(Vec<FileSnapshot>),
    /// No confirmed trash. Links for the person, never a request.
    Manual(Vec<String>),
}

/// The host seals this with the request. No body or login goes in it.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSnapshot {
    pub item: ItemRef,
    pub version: ItemRef,
    pub title: String,
    pub filename: Option<String>,
    pub date: Option<Timestamp>,
    pub link: String,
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
