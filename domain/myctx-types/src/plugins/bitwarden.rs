use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The settings of Bitwarden or Vaultwarden, without its login. They are saved as JSON, so the names of the fields must
/// stay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitwardenSettings {
    pub base_url: String,
}

/// The personal API key, as a person enters it. The plugin saves more with it. It has no `Debug`, and is wiped.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BitwardenLogin {
    pub email: String,
    pub client_id: String,
    pub client_secret: String,
}
