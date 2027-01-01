//! What may be logged and shown of an error of `async-imap`.

use std::io;

use async_imap::error::Error;

/// Every error of the library goes through here. If the library cannot read an answer, it puts the answer into the error,
/// and that can be a mail. Then only `step` stays. A goodbye in the middle of a command has the same kind of error, so its
/// text goes too. What a server says when it refuses a command stays as it is.
pub(crate) fn without_answer<E: Into<Error>>(step: &str) -> impl FnOnce(E) -> Error {
    move |error| match error.into() {
        Error::Io(error) if error.kind() != io::ErrorKind::Other => Error::Io(error),
        error @ (Error::No(_)
        | Error::Bad(_)
        | Error::ConnectionLost
        | Error::Validate(_)
        | Error::Append) => error,
        _ => Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the mail server gave no usable answer ({step})"),
        )),
    }
}

#[cfg(test)]
mod tests;
