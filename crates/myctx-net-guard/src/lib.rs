//! How do we connect to a server that a person entered?
//!
//! Never knows: Who asks, or why.
//!
//! Keeps connections to hosts that a person entered out of our own network.

mod connect;
mod host;
mod net;
mod resolve;

pub use connect::{ConnectError, connect_tcp, http_client_builder};
pub use host::{Host, HostName, InvalidHost, Port, PortError};
pub use net::is_public_ip;
pub use resolve::ResolveError;
