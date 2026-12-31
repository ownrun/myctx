//! Sign-ins that a browser started and the provider has not answered yet.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_caller::ServiceError;
use myctx_secret::SecretText;
use myctx_types::{AuthTransactionPurpose, AuthTxUuid, OidcProviderId, TokenHash, UserId};
use nutype::nutype;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::db::DbPools;
use crate::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};

const MAX_RETURN_TO_BYTES: usize = 1024;

/// The page of the console that a person sees after the sign-in. Its address can have the token of a draft.
#[nutype(constructor(visibility = private), derive(Debug, Clone, AsRef))]
pub struct ReturnTo(SecretText);

impl ReturnTo {
    /// The start page for everything that is not a path here, so that a link to us cannot lead to another site.
    pub fn sanitize(raw: &str) -> Self {
        let path = raw.trim();
        let is_ours = path.len() <= MAX_RETURN_TO_BYTES
            && path.starts_with('/')
            && !path.starts_with("//")
            && !path.starts_with("/\\")
            && !path.chars().any(char::is_control);
        Self::new(if is_ours { path } else { "/" }.into())
    }
}

/// The provider repeats it in the ID token, which shows that the token belongs to this sign-in.
#[nutype(constructor(visibility = private), derive(Debug, AsRef, PartialEq))]
pub struct SignInNonce(SecretText);

impl SignInNonce {
    pub fn generate() -> Self {
        Self::new(SecretText::generate())
    }

    pub fn is(&self, sent: &str) -> bool {
        *self == Self::new(sent.into())
    }
}

/// Shows the provider that whoever redeems the code also started the sign-in (PKCE, RFC 7636).
#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
pub struct PkceVerifier(SecretText);

impl PkceVerifier {
    pub fn generate() -> Self {
        Self::new(SecretText::generate())
    }
}

/// Durable OIDC PKCE / invite / link / reauth transaction stored in `mcp.auth_transactions`.
#[derive(Debug)]
pub struct StartedSignIn {
    pub purpose: AuthTransactionPurpose,
    pub provider_id: OidcProviderId,
    pub nonce: SignInNonce,
    pub pkce_verifier: PkceVerifier,
    pub return_to: ReturnTo,
    pub invite_token_hash: Option<TokenHash>,
    pub link_user_id: Option<UserId>,
    pub require_fresh_auth: bool,
    pub created_at: Timestamp,
}

impl StartedSignIn {
    fn from_row(row: PgRow) -> Result<Self, ServiceError> {
        let raw_purpose: String = row.get("purpose");
        let purpose = AuthTransactionPurpose::parse(&raw_purpose).ok_or_else(|| {
            ServiceError::Internal(anyhow::anyhow!(
                "invalid mcp.auth_transactions.purpose: {raw_purpose:?}"
            ))
        })?;
        Ok(Self {
            purpose,
            provider_id: row.validated("provider_id")?,
            nonce: SignInNonce::new(row.get::<String, _>("nonce").into()),
            pkce_verifier: PkceVerifier::new(row.get::<String, _>("pkce_verifier").into()),
            return_to: ReturnTo::sanitize(row.get("return_to")),
            invite_token_hash: row
                .try_get::<Option<[u8; 32]>, _>("invite_token_hash")
                .map_err(from_sqlx)?
                .map(TokenHash::from),
            link_user_id: row.opt_entity_uuid("link_user_id")?,
            require_fresh_auth: row.get("require_fresh_auth"),
            created_at: row.timestamp("created_at"),
        })
    }
}

/// Parameters for creating a new durable row in `mcp.auth_transactions`.
#[derive(Debug)]
pub struct NewSignIn {
    pub id: AuthTxUuid,
    pub tx_hash: TokenHash,
    pub purpose: AuthTransactionPurpose,
    pub provider_id: OidcProviderId,
    pub state_hash: TokenHash,
    pub nonce: SignInNonce,
    pub pkce_verifier: PkceVerifier,
    pub return_to: ReturnTo,
    pub invite_token_hash: Option<TokenHash>,
    pub link_user_id: Option<UserId>,
    pub require_fresh_auth: bool,
    pub expires_at: Timestamp,
}

pub async fn create_sign_in(pools: &DbPools, sign_in: &NewSignIn) -> Result<(), ServiceError> {
    sqlx::query(
        "INSERT INTO mcp.auth_transactions (
           id, tx_hash, purpose, provider_id, state_hash, nonce, pkce_verifier,
           return_to, invite_token_hash, link_user_id, require_fresh_auth, expires_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(sign_in.id.as_uuid())
    .bind(sign_in.tx_hash.to_bytes())
    .bind(sign_in.purpose.as_str())
    .bind(sign_in.provider_id.as_str())
    .bind(sign_in.state_hash.to_bytes())
    .bind(sign_in.nonce.as_ref().expose())
    .bind(sign_in.pkce_verifier.as_ref().expose())
    .bind(sign_in.return_to.as_ref().expose())
    .bind(sign_in.invite_token_hash.map(TokenHash::to_bytes))
    .bind(sign_in.link_user_id.map(UserId::into_uuid))
    .bind(sign_in.require_fresh_auth)
    .bind(sign_in.expires_at.to_sqlx())
    .execute(pools.system())
    .await
    .map_err(from_sqlx)?;

    Ok(())
}

/// Atomically consume a single-use unexpired OIDC transaction matching both `tx_hash` (browser
/// cookie) and `state_hash` (callback query parameter).
pub async fn consume_sign_in(
    pools: &DbPools,
    tx_hash: &TokenHash,
    state_hash: &TokenHash,
) -> Result<Option<StartedSignIn>, ServiceError> {
    let row = sqlx::query(
        "UPDATE mcp.auth_transactions
         SET consumed_at = now()
         WHERE tx_hash = $1
           AND state_hash = $2
           AND consumed_at IS NULL
           AND expires_at > now()
         RETURNING
           purpose, provider_id, nonce, pkce_verifier, return_to,
           invite_token_hash, link_user_id, require_fresh_auth, created_at",
    )
    .bind(tx_hash.to_bytes())
    .bind(state_hash.to_bytes())
    .fetch_optional(pools.system())
    .await
    .map_err(from_sqlx)?;

    row.map(StartedSignIn::from_row).transpose()
}

pub async fn prune_expired_sign_ins(pools: &DbPools) -> Result<u64, ServiceError> {
    let res = sqlx::query(
        "DELETE FROM mcp.auth_transactions
         WHERE expires_at <= now()
            OR (consumed_at IS NOT NULL AND consumed_at <= now() - interval '1 hour')",
    )
    .execute(pools.system())
    .await
    .map_err(from_sqlx)?;
    Ok(res.rows_affected())
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::page(" /?draft=secret ", "/?draft=secret")]
    #[case::empty("", "/")]
    #[case::other_site("https://example.com", "/")]
    #[case::other_host("//example.com", "/")]
    #[case::other_host_with_a_backslash("/\\example.com", "/")]
    #[case::line_break("/a\nb", "/")]
    fn a_person_returns_only_to_a_page_of_ours(#[case] raw: &str, #[case] page: &str) {
        let return_to = ReturnTo::sanitize(raw);
        assert_eq!(return_to.as_ref().expose(), page);
        assert_eq!(format!("{return_to:?}"), "ReturnTo([REDACTED])");
    }

    #[test]
    fn a_return_address_has_a_limit() {
        let longest = format!("/{}", "a".repeat(MAX_RETURN_TO_BYTES - 1));
        assert_eq!(ReturnTo::sanitize(&longest).as_ref().expose(), longest);
        let longer = format!("{longest}a");
        assert_eq!(ReturnTo::sanitize(&longer).as_ref().expose(), "/");
    }

    #[test]
    fn a_nonce_is_only_the_same_text() {
        let nonce = SignInNonce::new("abc".into());
        assert!(nonce.is("abc"));
        assert!(!nonce.is("abd"));
        assert!(!nonce.is(""));
    }
}
