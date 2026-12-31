//! CRI v1 client. The generated protobuf types and the transport stay inside this module.

mod audit;
mod call;
pub(crate) mod client;
pub mod config;
mod connection;
mod container;
mod credentials;
mod details;
mod discovery;
mod error_map;
pub mod image;
mod image_ops;
mod inspect;
mod logs;
pub(crate) mod operation;
mod ownership;
mod redacted;
mod resources;
mod sandbox;
pub(crate) mod sanitize;
mod security;
mod transport;
mod trust;

#[cfg(test)]
mod contract_tests;
#[cfg(test)]
mod testing;

/// Generated CRI v1 protobuf and gRPC types.
#[allow(
    clippy::all,
    clippy::pedantic,
    dead_code,
    missing_debug_implementations,
    unreachable_pub
)]
pub(crate) mod proto {
    tonic::include_proto!("runtime.v1");
}

pub use config::{CRI_API_VERSION, DEFAULT_CRI_SOCKET, DEFAULT_LOG_ROOT, RuntimeConfig};
pub use operation::RuntimeOperation;
