//! Can an assistant use the published image?
//!
//! Tests of the image in `MYCTX_IMAGE`, used over MCP as an agent does.
//!
//! The agent finds the sign-in service, registers, signs a person in and calls the tools. This
//! crate must not depend on the crates of the server, so that the tests reach it only over HTTP.

pub mod agent;
pub mod console;
pub mod key;
pub mod stack;
