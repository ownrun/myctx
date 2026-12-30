//! How do we connect to a server that a person entered?
//!
//! Never knows: Who asks, or why.
//!
//! Only to public addresses, and to private hosts that the administrator allowed.

mod connect;
mod host;
mod net;
mod resolve;

pub use connect::{ConnectError, connect_tcp, http_client_builder};
pub use host::{Host, HostName, InvalidHost, Port, PortError};
pub use net::is_public_ip;
