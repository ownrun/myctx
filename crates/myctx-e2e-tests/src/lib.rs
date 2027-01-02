//! Can an assistant use the published image?
//!
//! Never knows: The Rust types and functions of the server.
//!
//! The tests reach the image in `MYCTX_IMAGE` over HTTP. The agent finds the sign-in service, registers,
//! signs a person in and calls the tools.

pub mod agent;
pub mod console;
pub mod key;
pub mod stack;
