use std::time::Duration;

use axum::http::header::InvalidHeaderValue;
use axum::http::{HeaderMap, HeaderValue};
use cookie::time::Duration as CookieDuration;
use cookie::{Cookie, SameSite};
use myctx_identity::{AUTH_TX_TTL, SessionToken};

use crate::http_util::extract_cookie;
use crate::options::HttpOptions;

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

    pub fn read<'a>(self, options: &HttpOptions, headers: &'a HeaderMap) -> Option<&'a str> {
        extract_cookie(headers, self.name(is_https(options)))
    }

    /// The `Set-Cookie` header that stores `value` in the browser. Its `Debug` hides it, because each of these cookies
    /// is a secret.
    pub fn set(
        self,
        options: &HttpOptions,
        value: &str,
    ) -> Result<HeaderValue, InvalidHeaderValue> {
        let max_age = match self {
            Self::WebSession => options.session_absolute_ttl,
            Self::AuthTx => AUTH_TX_TTL,
            Self::InviteCsrf => INVITE_CSRF_TTL,
        };
        let mut header = HeaderValue::from_str(&self.build(is_https(options), value, max_age))?;
        header.set_sensitive(true);
        Ok(header)
    }

    /// The `Set-Cookie` value that removes the cookie.
    pub fn clear(self, options: &HttpOptions) -> String {
        self.build(is_https(options), "", Duration::ZERO)
    }
}

/// The session of this browser. `None` also if the cookie cannot be one of ours.
pub fn read_session_token(options: &HttpOptions, headers: &HeaderMap) -> Option<SessionToken> {
    AuthCookie::WebSession
        .read(options, headers)
        .and_then(SessionToken::from_cookie)
}

fn is_https(options: &HttpOptions) -> bool {
    options.public_base_url.starts_with("https://")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{test_oauth_options, test_options, test_provider};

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

    #[test]
    fn a_session_cookie_lasts_as_long_as_the_session() -> anyhow::Result<()> {
        let set = |cookie: AuthCookie, address: &str| {
            let provider = test_provider("rauthy", "https://id.example.com")?;
            let options = test_options(&test_oauth_options(address, vec![provider]));
            let header = cookie.set(&options, "abc")?;
            assert_eq!(format!("{header:?}"), "Sensitive");
            anyhow::Ok(header.to_str()?.to_owned())
        };
        assert_eq!(
            set(AuthCookie::WebSession, "https://ctx.example.com")?,
            "__Host-lc_session=abc; HttpOnly; SameSite=Lax; Secure; Path=/; Max-Age=90000"
        );
        assert_eq!(
            set(AuthCookie::WebSession, "http://localhost:8090")?,
            "lc_session=abc; HttpOnly; SameSite=Lax; Path=/; Max-Age=90000"
        );
        assert!(set(AuthCookie::InviteCsrf, "http://localhost:8090")?.ends_with("Max-Age=600"));
        Ok(())
    }
}
