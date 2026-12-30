//! How do we connect to a server that a person entered?
//!
//! Never knows: Who asks, or why.
//!
//! Only to public addresses, and to private hosts that the administrator allowed.
//!
//! It uses the network, but no files, and it does not log. No error shows the address that a name led to.

mod connect;
mod host;
mod net;
mod resolve;
mod server_url;

pub use connect::{ConnectError, connect_tcp, http_client_builder};
pub use host::{Host, HostName, InvalidHost, Port, PortError};
pub use net::is_public_ip;
pub use server_url::{InvalidServerUrl, ServerUrl};
