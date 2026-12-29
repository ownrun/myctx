use myctx_plugin_api::{PluginError, Reason};

/// Words for a person that never repeat a token, an address or an answer of the server.
pub fn explain(err: &PluginError) -> &'static str {
    match err {
        PluginError::Unavailable(failure) => match failure.reason {
            Reason::TimedOut => "Paperless-ngx connection timed out.",
            Reason::LoginRefused => {
                "Paperless-ngx rejected the API token. Check credentials in Settings."
            }
            Reason::Redirected => {
                "Paperless-ngx returned a redirect. Use the canonical server URL in Settings."
            }
            Reason::Tls | Reason::Other => "Unable to connect to Paperless-ngx server.",
        },
        PluginError::TooLarge(_) => "Paperless-ngx response exceeded size limit.",
        PluginError::Invalid(_)
        | PluginError::Validation(_)
        | PluginError::Refused(_)
        | PluginError::NotFound(_)
        | PluginError::Changed(_)
        | PluginError::WrongFile(_)
        | PluginError::Other(_) => "Temporarily unable to read this Paperless-ngx server.",
    }
}
