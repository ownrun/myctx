//! Ties what a person allows an assistant to the exact access token of that assistant.

use hmac::{Hmac, KeyInit as _, Mac as _};
use myctx_secret::SecretKey;
use sha2::Sha256;

use crate::db::DbPools;

/// The same for each request with this token, and different for any other. Nobody can compute it without the key of this
/// server, which it reads each time, because a restored database has another one.
pub async fn approval_binding(pools: &DbPools, access_token: &str) -> anyhow::Result<String> {
    let bytes = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT key_bytes FROM mcp.approval_binding_key WHERE singleton",
    )
    .fetch_one(pools.system())
    .await?;
    SecretKey::<32>::try_from(bytes)?.expose_to(|key| {
        let mac = Hmac::<Sha256>::new_from_slice(key)?;
        let mac = mac.chain_update(access_token.as_bytes()).finalize();
        Ok(hex::encode(mac.into_bytes()))
    })
}
