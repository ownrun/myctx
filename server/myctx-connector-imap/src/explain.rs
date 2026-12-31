use myctx_plugin_api::{PluginError, Reason};

/// Words for a person that never repeat a login, an address or an answer of the server.
pub fn explain(err: &PluginError) -> &'static str {
    match err {
        PluginError::Unavailable(failure) => match failure.reason {
            Reason::TimedOut => "Connection timed out.",
            Reason::LoginRefused => "Authentication failed. Check mailbox credentials in Settings.",
            Reason::Tls => "TLS connection failed.",
            Reason::Redirected | Reason::Other => "Unable to connect to IMAP server.",
        },
        PluginError::Refused(_) => "Mailbox folder could not be opened.",
        PluginError::Invalid(_) => {
            "This mailbox cannot search for that. Use ASCII words, or only the sender and the dates."
        }
        PluginError::NotFound => "Mailbox folder not found.",
        PluginError::Changed(_) => "Mailbox state changed; retry refresh.",
        PluginError::Validation(_)
        | PluginError::TooLarge(_)
        | PluginError::WrongFile(_)
        | PluginError::Other(_) => "Temporarily unable to read this mailbox.",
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
                PluginError::unavailable(Reason::LoginRefused, answer),
                "Authentication failed. Check mailbox credentials in Settings.",
            ),
            (
                PluginError::unavailable(Reason::Tls, answer),
                "TLS connection failed.",
            ),
            (
                PluginError::unavailable(Reason::Other, answer),
                "Unable to connect to IMAP server.",
            ),
            (
                PluginError::Refused(answer.into()),
                "Mailbox folder could not be opened.",
            ),
            (
                PluginError::Other(anyhow::anyhow!(answer)),
                "Temporarily unable to read this mailbox.",
            ),
        ]
        .into_iter()
        .for_each(|(err, short)| assert_eq!(explain(&err), short));
    }
}
