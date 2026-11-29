#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod config;
mod identity;
mod node;
mod paths;
mod ping;
#[cfg(test)]
mod testing;

pub use config::NetOpts;
pub use identity::load_or_create_key;
pub use node::{dial, listen};
