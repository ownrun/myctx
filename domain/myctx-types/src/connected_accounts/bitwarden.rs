use myctx_secret::SecretText;
use nutype::nutype;
use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;

/// The settings of Bitwarden or Vaultwarden, without its login. They are saved as JSON, so the names of the fields must
/// stay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitwardenSettings {
    pub base_url: String,
}

/// The first half of the personal API key. Empty if a person changes a connection and keeps its saved key.
#[nutype(
    sanitize(with = |id: SecretText| id.expose().trim().into()),
    derive(Debug, Clone, AsRef, Deserialize)
)]
pub struct BitwardenClientId(SecretText);

/// The other half of the personal API key. Empty as for [`BitwardenClientId`].
#[nutype(
    sanitize(with = |secret: SecretText| secret.expose().trim().into()),
    derive(Debug, Clone, AsRef, Deserialize)
)]
pub struct BitwardenClientSecret(SecretText);

/// The personal API key, as a person enters it. The connector saves more with it. It is wiped.
#[derive(Debug, Clone, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct BitwardenLogin {
    pub email: String,
    // The console sends both to the server, and the server seals the login as JSON.
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    #[zeroize(skip)] // It wipes itself.
    pub client_id: BitwardenClientId,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    #[zeroize(skip)]
    pub client_secret: BitwardenClientSecret,
}
