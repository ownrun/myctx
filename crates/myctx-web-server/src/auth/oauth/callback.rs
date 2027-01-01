//! Where a provider sends the browser after a sign-in, a new link or an invite.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use myctx_console_api::auth::ConsoleFlashError;
use myctx_database::auth::sign_ins::ReturnTo;
use myctx_identity::{CallbackError, CallbackQuery, CallbackRedirectError, complete_callback};

use crate::auth::oauth::SignInState;
use crate::auth::oauth::answers::error_html_response;
use crate::cookies::{AuthCookie, read_auth_tx_token, set_session_token};
use crate::error::HttpError as _;
use crate::http::redirect_see_other;

pub async fn oauth_callback(
    State(SignInState { options, oauth }): State<SignInState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let cookie = read_auth_tx_token(&options, &headers);
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let mut resp = match complete_callback(&oauth, cookie, user_agent, q).await {
        Ok(sign_in) => {
            let mut resp = redirect_see_other(sign_in.return_to.as_ref().expose());
            if let Some(token) = sign_in.session_token {
                set_session_token(&options, resp.headers_mut(), &token);
            }
            resp
        }
        Err(CallbackError::Redirect { return_to, error }) => {
            redirect_with_error(&return_to, callback_redirect_flash_code(error))
        }
        Err(CallbackError::Invalid(title, message)) => {
            error_html_response(StatusCode::BAD_REQUEST, title, &message)
        }
        Err(CallbackError::Denied(title, message)) => {
            error_html_response(StatusCode::FORBIDDEN, title, message)
        }
        Err(CallbackError::Failed(title, message)) => {
            error_html_response(StatusCode::INTERNAL_SERVER_ERROR, title, message)
        }
        Err(CallbackError::Account(title, err)) => {
            err.log_hidden_cause();
            error_html_response(err.status_code(), title, &err.to_string())
        }
    };
    AuthCookie::AuthTx.clear(&options, resp.headers_mut());
    resp
}

const fn callback_redirect_flash_code(error: CallbackRedirectError) -> ConsoleFlashError {
    match error {
        CallbackRedirectError::SignInCanceled => ConsoleFlashError::SignInCanceled,
        CallbackRedirectError::SignInFailed => ConsoleFlashError::SignInFailed,
        CallbackRedirectError::MissingAuthCode => ConsoleFlashError::MissingAuthCode,
        CallbackRedirectError::ProviderUnreachable => ConsoleFlashError::ProviderUnreachable,
        CallbackRedirectError::ProviderConfigError => ConsoleFlashError::ProviderConfigError,
        CallbackRedirectError::ProviderAuthError => ConsoleFlashError::ProviderAuthError,
        CallbackRedirectError::TokenExchangeFailed => ConsoleFlashError::TokenExchangeFailed,
        CallbackRedirectError::MissingIdToken => ConsoleFlashError::MissingIdToken,
        CallbackRedirectError::IdTokenInvalid => ConsoleFlashError::IdTokenInvalid,
        CallbackRedirectError::SignInInterrupted => ConsoleFlashError::SignInInterrupted,
        CallbackRedirectError::UserLookupFailed => ConsoleFlashError::UserLookupFailed,
        CallbackRedirectError::SessionCreateFailed => ConsoleFlashError::SessionCreateFailed,
    }
}

fn redirect_with_error(return_to: &ReturnTo, code: ConsoleFlashError) -> Response {
    let return_to = return_to.as_ref().expose();
    let (base, fragment) = match return_to.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (return_to, None),
    };
    let sep = if base.contains('?') { '&' } else { '?' };
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("err", code.as_str());
    let target = match fragment {
        Some(f) if !f.is_empty() => format!("{base}{sep}{}#{f}", ser.finish()),
        _ => format!("{base}{sep}{}", ser.finish()),
    };
    redirect_see_other(&target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_with_error_inserts_err_before_hash_fragment() {
        let resp = redirect_with_error(
            &ReturnTo::sanitize("/?question=01960000-0000-7000-8000-000000000001#records"),
            ConsoleFlashError::SignInCanceled,
        );
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok());
        assert_eq!(
            loc,
            Some("/?question=01960000-0000-7000-8000-000000000001&err=sign_in_canceled#records")
        );

        let resp_no_q = redirect_with_error(
            &ReturnTo::sanitize("/#records"),
            ConsoleFlashError::SignInFailed,
        );
        let loc_no_q = resp_no_q
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok());
        assert_eq!(loc_no_q, Some("/?err=sign_in_failed#records"));
    }

    #[test]
    fn callback_redirect_errors_map_to_known_flash_codes() {
        let pairs = [
            (
                CallbackRedirectError::SignInCanceled,
                ConsoleFlashError::SignInCanceled,
            ),
            (
                CallbackRedirectError::SignInFailed,
                ConsoleFlashError::SignInFailed,
            ),
            (
                CallbackRedirectError::MissingAuthCode,
                ConsoleFlashError::MissingAuthCode,
            ),
            (
                CallbackRedirectError::ProviderUnreachable,
                ConsoleFlashError::ProviderUnreachable,
            ),
            (
                CallbackRedirectError::ProviderConfigError,
                ConsoleFlashError::ProviderConfigError,
            ),
            (
                CallbackRedirectError::ProviderAuthError,
                ConsoleFlashError::ProviderAuthError,
            ),
            (
                CallbackRedirectError::TokenExchangeFailed,
                ConsoleFlashError::TokenExchangeFailed,
            ),
            (
                CallbackRedirectError::MissingIdToken,
                ConsoleFlashError::MissingIdToken,
            ),
            (
                CallbackRedirectError::IdTokenInvalid,
                ConsoleFlashError::IdTokenInvalid,
            ),
            (
                CallbackRedirectError::SignInInterrupted,
                ConsoleFlashError::SignInInterrupted,
            ),
            (
                CallbackRedirectError::UserLookupFailed,
                ConsoleFlashError::UserLookupFailed,
            ),
            (
                CallbackRedirectError::SessionCreateFailed,
                ConsoleFlashError::SessionCreateFailed,
            ),
        ];
        pairs.into_iter().for_each(|(err, expected)| {
            let mapped = callback_redirect_flash_code(err);
            assert_eq!(mapped, expected);
            assert_eq!(
                ConsoleFlashError::from_code(mapped.as_str()),
                Some(expected)
            );
        });
    }
}
