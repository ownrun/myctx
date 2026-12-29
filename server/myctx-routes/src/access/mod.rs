mod agents;
mod approvals;
pub mod circles;
pub mod sharing;
pub mod views;

use crate::http::ConsoleRouter;

pub fn router() -> ConsoleRouter {
    circles::router()
        .merge(agents::router())
        .merge(approvals::router())
        .merge(sharing::router())
}
