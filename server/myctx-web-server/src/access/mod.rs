mod actions;
pub(crate) mod agents;
mod approvals;
mod circles;
pub mod sharing;
pub mod views;

use crate::http::ConsoleRouter;

pub fn router() -> ConsoleRouter {
    circles::router()
        .merge(agents::router())
        .merge(approvals::router())
        .merge(actions::router())
        .merge(sharing::router())
}
