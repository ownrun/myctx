use std::time::Duration;

use axum::http::HeaderMap;
use cookie::time::Duration as CookieDuration;
use cookie::{Cookie, SameSite};
use myctx_config::Config;
use myctx_oauth::AUTH_TX_TTL;

use crate::http_util::extract_cookie;

const INVITE_CSRF_TTL: Duration = Duration::from_secs(600);

/// Typed first-party authentication cookies.
/// Enforces consistent `__Host-` prefix, `Path=/`, `HttpOnly`, `SameSite=Lax`, and `Secure`
/// attributes across HTTPS production and loopback HTTP development.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthCookie {
    WebSession,
    AuthTx,
    InviteCsrf,
}

impl AuthCookie {
    const fn name(self, is_https: bool) -> &'static str {
        match (self, is_https) {
            (Self::WebSession, true) => "__Host-lc_session",
            (Self::WebSession, false) => "lc_session",
            (Self::AuthTx, true) => "__Host-lc_tx",
            (Self::AuthTx, false) => "lc_tx",
            (Self::InviteCsrf, true) => "__Host-lc_invite_csrf",
            (Self::InviteCsrf, false) => "lc_invite_csrf",
        }
    }

    fn build(self, is_https: bool, value: &str, max_age: Duration) -> String {
        let max_age = i64::try_from(max_age.as_secs()).unwrap_or(i64::MAX);
        Cookie::build((self.name(is_https), value))
            .http_only(true)
            .same_site(SameSite::Lax)
            .secure(is_https)
            .path("/")
            .max_age(CookieDuration::seconds(max_age))
            .build()
            .to_string()
    }

    pub fn read<'a>(self, config: &Config, headers: &'a HeaderMap) -> Option<&'a str> {
        extract_cookie(headers, self.name(is_https(config)))
    }

    /// The `Set-Cookie` value that stores `value` in the browser.
    pub fn set(self, config: &Config, value: &str) -> String {
        let max_age = match self {
            Self::WebSession => config.auth.sessions.absolute_ttl,
            Self::AuthTx => AUTH_TX_TTL,
            Self::InviteCsrf => INVITE_CSRF_TTL,
        };
        self.build(is_https(config), value, max_age)
    }

    /// The `Set-Cookie` value that removes the cookie.
    pub fn clear(self, config: &Config) -> String {
        self.build(is_https(config), "", Duration::ZERO)
    }
}

fn is_https(config: &Config) -> bool {
    config
        .server
        .public_base_url_trimmed()
        .starts_with("https://")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_cookie_builds_exact_security_attributes_for_http_and_https() {
        let https_set = AuthCookie::WebSession.build(true, "lc_ws_abc", Duration::from_secs(3600));
        assert_eq!(
            https_set,
            "__Host-lc_session=lc_ws_abc; HttpOnly; SameSite=Lax; Secure; Path=/; Max-Age=3600"
        );

        let http_set = AuthCookie::AuthTx.build(false, "lc_tx_xyz", Duration::from_secs(300));
        assert_eq!(
            http_set,
            "lc_tx=lc_tx_xyz; HttpOnly; SameSite=Lax; Path=/; Max-Age=300"
        );

        let http_clear = AuthCookie::AuthTx.build(false, "", Duration::ZERO);
        assert_eq!(
            http_clear,
            "lc_tx=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
        );

        let https_clear = AuthCookie::InviteCsrf.build(true, "", Duration::ZERO);
        assert_eq!(
            https_clear,
            "__Host-lc_invite_csrf=; HttpOnly; SameSite=Lax; Secure; Path=/; Max-Age=0"
        );
    }
}
