//! Is this host public, or a private one that is allowed?
//!
//! Never knows: Who asks, or why.
//!
//! Keeps connections to hosts that a person entered out of our own network.

mod host;
mod net;
mod resolve;

pub use host::{Host, HostName, InvalidHost, Port};
pub use net::is_non_public_ip;
pub use resolve::{ResolveError, resolve_public_host};
