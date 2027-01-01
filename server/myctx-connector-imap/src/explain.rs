use myctx_connector_api::{ConnectorError, Reason};

/// Words for a person that never repeat a login, an address or an answer of the server.
pub(crate) fn explain(err: &ConnectorError) -> &'static str {
    match err {
        ConnectorError::Unavailable(failure) => match failure.reason {
            Reason::TimedOut => "Connection timed out.",
            Reason::LoginRefused => "Authentication failed. Check mailbox credentials in Settings.",
            Reason::Tls => "TLS connection failed.",
            Reason::Redirected | Reason::Other => "Unable to connect to IMAP server.",
        },
        ConnectorError::Refused(_) => "Mailbox folder could not be opened.",
        ConnectorError::Invalid(_) => {
            "This mailbox cannot search for that. Use ASCII words, or only the sender and the dates."
        }
        ConnectorError::NotFound => "Mailbox folder not found.",
        ConnectorError::Changed(_) => "Mailbox state changed; retry refresh.",
        ConnectorError::Validation(_)
        | ConnectorError::TooLarge(_)
        | ConnectorError::WrongFile(_)
        | ConnectorError::Other(_) => "Temporarily unable to read this mailbox.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_text_never_repeats_the_error() {
        let answer = "alice@example.com password=secret-pw at 10.0.0.42 timed out";
        [
            (
                ConnectorError::unavailable(Reason::LoginRefused, answer),
                "Authentication failed. Check mailbox credentials in Settings.",
            ),
            (
                ConnectorError::unavailable(Reason::Tls, answer),
                "TLS connection failed.",
            ),
            (
                ConnectorError::unavailable(Reason::Other, answer),
                "Unable to connect to IMAP server.",
            ),
            (
                ConnectorError::Refused(answer.into()),
                "Mailbox folder could not be opened.",
            ),
            (
                ConnectorError::Other(anyhow::anyhow!(answer)),
                "Temporarily unable to read this mailbox.",
            ),
        ]
        .into_iter()
        .for_each(|(err, short)| assert_eq!(explain(&err), short));
    }
}
