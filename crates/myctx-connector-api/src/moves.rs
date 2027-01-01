use std::time::Duration;

use myctx_types::{BoxFuture, MoveAction, SyncPart};

use crate::connection::Connection;
use crate::error::ConnectorError;
use crate::items::{ItemRef, Preview};

/// Only this and [`SavesDrafts`](crate::SavesDrafts) change something in the other system.
pub trait Moves: Send + Sync {
    /// Looks for mails that somebody wants to move, and changes nothing. Returns one result for each, in the same order.
    /// Fails if nothing can be moved there.
    fn find_to_move<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        action: MoveAction,
        mails: &'a [MailToFind],
        time: Duration,
    ) -> BoxFuture<'a, Result<Vec<Result<MailToMove, ConnectorError>>, ConnectorError>>;

    /// Moves each of them once, and returns one result for each, in the same order. It starts none in the last quarter of
    /// `time`.
    fn move_mails<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        moves: &'a [PlannedMove],
        time: Duration,
    ) -> BoxFuture<'a, Vec<Moved>>;
}

/// A mail that somebody wants to move.
#[derive(Debug, Clone)]
pub struct MailToFind {
    pub item: ItemRef,
    /// To move it back if it is not at `item`: what [`MailToMove::message_id`] said before it was archived.
    pub message_id: Option<String>,
    /// To move it back: the folder where it was. Missing for the inbox.
    pub back_to: Option<SyncPart>,
}

#[derive(Debug, Clone)]
pub struct MailToMove {
    pub plan: PlannedMove,
    pub preview: Preview,
    /// With this ID the server finds it again. Missing if it has none that a server can search for.
    pub message_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PlannedMove {
    /// Where the mail is now.
    pub item: ItemRef,
    pub from: SyncPart,
    pub to: SyncPart,
    /// The mail also stays in `from`, because that folder always has all mails.
    pub stays: bool,
}

#[derive(Debug)]
pub enum Moved {
    /// With its new place, if the server says it.
    Done(Option<ItemRef>),
    /// The mail is still where it was.
    Failed(ConnectorError),
    /// Nobody knows if the server did it.
    Unknown,
}
