pub mod document;
pub mod mutations;
mod parsing;
mod read;
mod trash;
pub mod views;

use crate::http::ConsoleRouter;

pub fn router(body_limit: usize) -> ConsoleRouter {
    document::router(body_limit)
        .merge(read::router())
        .merge(mutations::router())
        .merge(trash::router())
}
