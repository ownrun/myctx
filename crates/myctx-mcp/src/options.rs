//! What the tools need to know. The caller reads its settings, checks them and fills in this type.

use std::time::Duration;

#[derive(Debug, Clone)]
pub struct McpOptions {
    /// The address of the server in the browser, without a slash at the end.
    pub public_base_url: String,
    /// Answer only requests for this host. It has the port if that is not the usual one.
    pub allowed_host: String,
    /// Answer browsers only on these websites. Each one has its port, also the usual one.
    pub allowed_origins: Vec<String>,
    /// The limit for one request.
    pub max_request_body_bytes: usize,
    /// How long a search may wait for the connected accounts, all together. Reading a whole thread may wait as long for
    /// its mailbox. Shorter than the limit for one request, or a slow mailbox would cost the whole answer.
    pub slow_search_time: Duration,
    /// Put an image into the answer if the assistant asks for it.
    pub allow_inline_images: bool,
    /// The limit for such an image.
    pub max_inline_image_bytes: usize,
}

/// Each value differs from the default of the settings.
#[cfg(test)]
pub fn test_options() -> McpOptions {
    McpOptions {
        public_base_url: "https://ctx.example.com".to_owned(),
        allowed_host: "ctx.example.com".to_owned(),
        allowed_origins: vec!["https://chat.example.com:443".to_owned()],
        max_request_body_bytes: 400,
        slow_search_time: Duration::from_secs(12),
        allow_inline_images: true,
        max_inline_image_bytes: 1_000,
    }
}
