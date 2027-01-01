//! The steps of a sign-in that go through the provider.

use std::time::Duration;

use anyhow::{Context as _, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use myctx_secret::SecretText;
use nutype::nutype;
use reqwest::header;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use url::Url;
use zeroize::Zeroizing;

use crate::provider::Provider;
use crate::request::{apply_client_auth, build_request, read_bounded_json};
use crate::token::{IdToken, IdTokenClaims, VerifyError};

/// What the browser takes to the provider.
#[derive(Debug)]
pub struct AuthorizeRequest {
    /// Where the provider sends the browser afterwards.
    pub redirect_uri: String,
    /// The browser brings it back unchanged.
    pub state: SecretText,
    /// The ID token repeats it.
    pub nonce: SecretText,
    /// The provider gets only its hash now, and the verifier itself with the code (PKCE, RFC 7636).
    pub pkce_verifier: SecretText,
    /// A person who signed in there longer ago has to do it again.
    pub max_age: Option<Duration>,
}

/// What the browser brings back from the provider.
#[nutype(constructor(visibility = private), derive(Debug, AsRef, Deserialize))]
pub struct SignInCode(SecretText);

#[derive(Debug)]
pub struct CodeToRedeem {
    pub code: SignInCode,
    /// The rest is the same as in the [`AuthorizeRequest`] of this sign-in.
    pub redirect_uri: String,
    pub nonce: SecretText,
    pub pkce_verifier: SecretText,
}

/// Why a code gave no person.
#[derive(Debug, thiserror::Error)]
pub enum RedeemError {
    #[error("cannot reach the provider")]
    Unreachable(#[source] anyhow::Error),
    #[error("cannot use the address for tokens")]
    Address(#[source] anyhow::Error),
    #[error("cannot show the provider who we are")]
    ClientAuth(#[source] anyhow::Error),
    #[error("the provider did not take the code")]
    Refused(#[source] anyhow::Error),
    #[error("the provider sent no ID token")]
    NoIdToken,
    #[error("the ID token is wrong")]
    IdToken(#[source] VerifyError),
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    id_token: Option<IdToken>,
}

impl Provider {
    /// The page of the provider where a person signs in.
    pub async fn authorize_url(&self, request: &AuthorizeRequest) -> Result<Url> {
        let doc = self.discover().await?;
        let options = self.options();
        let mut url = Url::parse(&doc.authorization_endpoint)
            .context("invalid OIDC authorization_endpoint URL")?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("client_id", &options.client_id)
                .append_pair("redirect_uri", &request.redirect_uri)
                .append_pair("response_type", "code")
                .append_pair("scope", &options.scopes.join(" "))
                .append_pair("state", request.state.expose())
                .append_pair("nonce", request.nonce.expose())
                .append_pair("code_challenge", &pkce_challenge(&request.pkce_verifier))
                .append_pair("code_challenge_method", "S256");
            if let Some(max_age) = request.max_age {
                qp.append_pair("max_age", &max_age.as_secs().to_string());
            }
        }
        Ok(url)
    }

    /// Who signed in. The provider takes each code only once.
    pub async fn redeem_code(&self, request: CodeToRedeem) -> Result<IdTokenClaims, RedeemError> {
        let doc = self.discover().await.map_err(RedeemError::Unreachable)?;
        let token_req = build_request(
            self.http_client(),
            self.options(),
            reqwest::Method::POST,
            &doc.token_endpoint,
        )
        .map_err(RedeemError::Address)?;

        let (token_req, form_body) = {
            let mut form_ser = url::form_urlencoded::Serializer::new(String::new());
            form_ser
                .append_pair("grant_type", "authorization_code")
                .append_pair("code", request.code.as_ref().expose())
                .append_pair("redirect_uri", &request.redirect_uri)
                .append_pair("code_verifier", request.pkce_verifier.expose());
            let req = apply_client_auth(token_req, &mut form_ser, self.options())
                .map_err(RedeemError::ClientAuth)?;
            (req, Zeroizing::new(form_ser.finish()))
        };

        let resp = token_req
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form_body.as_bytes().to_vec())
            .send()
            .await
            .map_err(|err| RedeemError::Unreachable(err.into()))?;
        let body: TokenResponse = read_bounded_json(resp, "OIDC token response")
            .await
            .map_err(RedeemError::Refused)?;
        let id_token = body.id_token.ok_or(RedeemError::NoIdToken)?;
        self.verify_id_token(&id_token, &request.nonce)
            .await
            .map_err(RedeemError::IdToken)
    }

    /// Where the browser can also sign out at the provider. `None` if the provider does not offer it.
    pub async fn end_session_url(&self, return_to: &str) -> Result<Option<Url>> {
        let Some(end_session) = self.discover().await?.end_session_endpoint else {
            return Ok(None);
        };
        let mut url = Url::parse(&end_session).context("invalid OIDC end_session_endpoint URL")?;
        url.query_pairs_mut()
            .append_pair("client_id", &self.options().client_id)
            .append_pair("post_logout_redirect_uri", return_to);
        Ok(Some(url))
    }
}

/// The hash of the verifier that the provider gets first, for the method `S256`.
fn pkce_challenge(verifier: &SecretText) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose()))
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use jsonwebtoken::jwk::PublicKeyUse;
    use tokio::net::TcpListener;

    use super::*;
    use crate::test_support::{discovery, es256_jwk, not_found, options, serve, signed};

    #[test]
    fn the_challenge_of_a_verifier_is_the_one_in_rfc_7636() {
        assert_eq!(
            pkce_challenge(&"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into()),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn no_text_shows_the_code_or_the_token_of_the_provider() -> Result<()> {
        let response: TokenResponse =
            serde_json::from_value(serde_json::json!({"id_token": "secret"}))?;
        let code: SignInCode = serde_json::from_value("secret".into())?;
        let text = format!("{response:?} {code:?}");
        assert!(!text.contains("secret"), "{text}");
        Ok(())
    }

    #[tokio::test]
    async fn a_person_signs_in_and_out_at_the_provider() -> Result<()> {
        const CALLBACK: &str = "http://localhost:8090/oauth/callback";
        // The verifier and its challenge are those of RFC 7636.
        const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let issuer = format!("http://{}", listener.local_addr()?);
        let mut doc = discovery(&issuer);
        doc["end_session_endpoint"] = format!("{issuer}/oidc/logout").into();
        let now = Timestamp::now().as_second();
        let claims = serde_json::json!({
            "iss": issuer, "sub": "alice", "aud": "myctx", "exp": now + 300, "iat": now,
            "nonce": "nonce"
        });
        let answer = serde_json::json!({ "id_token": signed("key", &claims)? });
        let keys = serde_json::json!({ "keys": [es256_jwk("key", PublicKeyUse::Signature)?] });
        serve(listener, move |request| {
            let (doc, keys, answer) = (doc.to_string(), keys.to_string(), answer.to_string());
            async move {
                match request.as_str() {
                    "GET /.well-known/openid-configuration" => ("200 OK", doc),
                    "GET /oidc/certs" => ("200 OK", keys),
                    "POST /oidc/token grant_type=authorization_code&code=code&\
                     redirect_uri=http%3A%2F%2Flocalhost%3A8090%2Foauth%2Fcallback&\
                     code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk&\
                     client_id=myctx" => ("200 OK", answer),
                    _ => not_found(),
                }
            }
        });
        let provider = Provider::new(options(&issuer)?)?;

        let sign_in = AuthorizeRequest {
            redirect_uri: CALLBACK.into(),
            state: "state".into(),
            nonce: "nonce".into(),
            pkce_verifier: VERIFIER.into(),
            max_age: Some(Duration::from_secs(60)),
        };
        assert_eq!(
            provider.authorize_url(&sign_in).await?.as_str(),
            format!(
                "{issuer}/oidc/authorize?client_id=myctx\
                 &redirect_uri=http%3A%2F%2Flocalhost%3A8090%2Foauth%2Fcallback\
                 &response_type=code&scope=openid&state=state&nonce=nonce\
                 &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM\
                 &code_challenge_method=S256&max_age=60"
            )
        );

        let code = CodeToRedeem {
            code: serde_json::from_value("code".into())?,
            redirect_uri: CALLBACK.into(),
            nonce: "nonce".into(),
            pkce_verifier: VERIFIER.into(),
        };
        let person = provider.redeem_code(code).await?;
        assert_eq!(
            (person.sub.as_str(), person.key_id.as_str()),
            ("alice", "key")
        );

        let sign_out = provider.end_session_url("http://localhost:8090/").await?;
        assert_eq!(
            sign_out.context("no page for signing out")?.as_str(),
            format!(
                "{issuer}/oidc/logout?client_id=myctx\
                 &post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A8090%2F"
            )
        );
        Ok(())
    }

    async fn redeem(
        answer: Option<(&'static str, &'static str)>,
        token_endpoint: Option<&str>,
    ) -> Result<RedeemError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let issuer = format!("http://{}", listener.local_addr()?);
        let mut doc = discovery(&issuer);
        if let Some(endpoint) = token_endpoint {
            doc["token_endpoint"] = endpoint.into();
        }
        serve(listener, move |request| {
            let doc = doc.to_string();
            async move {
                match (request.as_str(), answer) {
                    ("GET /.well-known/openid-configuration", Some(_)) => ("200 OK", doc),
                    (post, Some((head, body))) if post.starts_with("POST /oidc/token ") => {
                        (head, body.to_owned())
                    }
                    _ => ("404 Not Found", String::new()),
                }
            }
        });
        let request = CodeToRedeem {
            code: serde_json::from_value("code".into())?,
            redirect_uri: "http://localhost:8090/oauth/callback".into(),
            nonce: "nonce".into(),
            pkce_verifier: "verifier".into(),
        };
        let result = Provider::new(options(&issuer)?)?.redeem_code(request).await;
        result.err().context("the code was redeemed")
    }

    #[tokio::test]
    async fn a_code_that_fails_says_at_which_step() -> Result<()> {
        assert!(matches!(
            redeem(None, None).await?,
            RedeemError::Unreachable(_)
        ));
        let nobody = redeem(Some(("200 OK", "{}")), Some("http://127.0.0.1:1/token")).await?;
        assert!(matches!(nobody, RedeemError::Unreachable(_)));
        let refused = redeem(Some(("400 Bad Request", "{}")), None).await?;
        assert!(matches!(refused, RedeemError::Refused(_)));
        let without = redeem(Some(("200 OK", "{}")), None).await?;
        assert!(matches!(without, RedeemError::NoIdToken));
        let wrong = redeem(Some(("200 OK", r#"{"id_token":"secret"}"#)), None).await?;
        assert!(matches!(
            wrong,
            RedeemError::IdToken(VerifyError::Invalid(_))
        ));
        assert!(!format!("{wrong:?}").contains("secret"));
        Ok(())
    }
}
