//! How do we connect to a server that a person entered?
//!
//! Never knows: Who asks, or why.
//!
//! Only to public addresses, and to private hosts that the administrator allowed. Over HTTP only to these hosts, and to
//! all others over HTTPS.
//!
//! It uses the network, but no files, and it does not log. No error shows the address that a name led to.

mod address;
mod connect;
mod host;
mod net;
mod resolve;

pub use address::{AddressError, ServerAddress};
pub use connect::{ConnectError, connect_tcp, http_client_builder};
pub use host::{Host, HostName, InvalidHost, Port, PortError};
pub use net::is_public_ip;
