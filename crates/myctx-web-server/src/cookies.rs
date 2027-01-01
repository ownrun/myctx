use std::time::Duration;

use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue};
use cookie::time::Duration as CookieDuration;
use cookie::{Cookie, SameSite};
use myctx_identity::{AUTH_TX_TTL, AuthTxToken, CsrfToken, SessionToken};
use myctx_secret::SecretText;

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

    fn read<'a>(self, options: &HttpOptions, headers: &'a HeaderMap) -> Option<&'a str> {
        extract_cookie(headers, self.name(is_https(options)))
    }

    /// Tells the browser to keep `value`. The functions below take only the type that belongs in the cookie.
    fn set(self, options: &HttpOptions, headers: &mut HeaderMap, value: &SecretText) {
        let max_age = match self {
            Self::WebSession => options.session_absolute_ttl,
            Self::AuthTx => AUTH_TX_TTL,
            Self::InviteCsrf => INVITE_CSRF_TTL,
        };
        self.append(options, headers, value.expose(), max_age);
    }

    /// Tells the browser to remove the cookie.
    pub fn clear(self, options: &HttpOptions, headers: &mut HeaderMap) {
        self.append(options, headers, "", Duration::ZERO);
    }

    fn append(
        self,
        options: &HttpOptions,
        headers: &mut HeaderMap,
        value: &str,
        max_age: Duration,
    ) {
        match HeaderValue::from_str(&self.build(is_https(options), value, max_age)) {
            Ok(mut cookie) => {
                // `Debug` of the headers then hides it, because each of these cookies is a secret.
                cookie.set_sensitive(true);
                headers.append(SET_COOKIE, cookie);
            }
            Err(error) => {
                tracing::error!(cookie = ?self, %error, "the cookie does not fit into a header")
            }
        }
    }
}

/// The session of this browser. `None` also if the cookie cannot be one of ours.
pub fn read_session_token(options: &HttpOptions, headers: &HeaderMap) -> Option<SessionToken> {
    AuthCookie::WebSession
        .read(options, headers)
        .and_then(SessionToken::from_cookie)
}

/// The sign-in that this browser has started. `None` also if the cookie cannot be one of ours.
pub fn read_auth_tx_token(options: &HttpOptions, headers: &HeaderMap) -> Option<AuthTxToken> {
    AuthCookie::AuthTx
        .read(options, headers)
        .and_then(AuthTxToken::from_cookie)
}

/// The token of the form on the invite page. `None` also if it is empty.
pub fn read_invite_csrf_token(options: &HttpOptions, headers: &HeaderMap) -> Option<CsrfToken> {
    AuthCookie::InviteCsrf
        .read(options, headers)
        .and_then(CsrfToken::from_request)
}

pub fn set_session_token(options: &HttpOptions, headers: &mut HeaderMap, token: &SessionToken) {
    AuthCookie::WebSession.set(options, headers, token.as_ref());
}

pub fn set_auth_tx_token(options: &HttpOptions, headers: &mut HeaderMap, token: &AuthTxToken) {
    AuthCookie::AuthTx.set(options, headers, token.as_ref());
}

pub fn set_invite_csrf_token(options: &HttpOptions, headers: &mut HeaderMap, token: &CsrfToken) {
    AuthCookie::InviteCsrf.set(options, headers, token.as_ref());
}

fn is_https(options: &HttpOptions) -> bool {
    options.public_base_url.starts_with("https://")
}

/// Extract a named cookie value from the HTTP `Cookie` request header.
fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|val| val.to_str().ok())
        .flat_map(Cookie::split_parse)
        .filter_map(Result::ok)
        .find(|cookie| cookie.name() == name)
        .and_then(|cookie| cookie.value_raw())
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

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
            let mut headers = HeaderMap::new();
            cookie.set(&options, &mut headers, &"abc".into());
            let header = headers.get(SET_COOKIE).context("no cookie")?;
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

    #[test]
    fn an_empty_cookie_of_the_invite_page_counts_as_missing() -> anyhow::Result<()> {
        let provider = test_provider("rauthy", "https://id.example.com")?;
        let options = test_options(&test_oauth_options("http://localhost:8090", vec![provider]));
        let read = |cookie| {
            let headers = HeaderMap::from_iter([(COOKIE, HeaderValue::from_static(cookie))]);
            read_invite_csrf_token(&options, &headers)
        };
        assert!(read("lc_invite_csrf=").is_none());
        assert_eq!(read("lc_invite_csrf=abc"), CsrfToken::from_request("abc"));
        Ok(())
    }

    #[test]
    fn a_cookie_that_does_not_fit_into_a_header_is_left_out() -> anyhow::Result<()> {
        let provider = test_provider("rauthy", "https://id.example.com")?;
        let options = test_options(&test_oauth_options("http://localhost:8090", vec![provider]));
        let mut headers = HeaderMap::new();
        AuthCookie::AuthTx.set(&options, &mut headers, &"two\nlines".into());
        assert!(headers.is_empty());
        Ok(())
    }

    #[test]
    fn extract_cookie_finds_named_cookie_across_headers() {
        let mut headers = HeaderMap::new();
        headers.append(COOKIE, HeaderValue::from_static("a=1; lc_tx=tok123"));
        headers.append(COOKIE, HeaderValue::from_static("lc_session=sess456"));
        assert_eq!(extract_cookie(&headers, "lc_tx"), Some("tok123"));
        assert_eq!(extract_cookie(&headers, "lc_session"), Some("sess456"));
        assert_eq!(extract_cookie(&headers, "missing"), None);
    }
}
