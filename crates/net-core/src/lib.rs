//! The core of The Net: nodes that find and reach each other by public key.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![warn(missing_docs)]

mod config;
mod connection;
mod domain;
mod error;
mod event;
mod id;
mod identity;
mod node;
mod paths;
mod person;
mod ping;
mod root;

pub use config::{Discovery, LocalDirectory, NodeConfig, RelayAddr};
pub use connection::Connection;
pub use error::Error;
pub use event::{Events, NetEvent, Route};
pub use id::NodeId;
pub use identity::Identity;
pub use node::Node;
pub use person::{InceptionRecord, PersonId};
pub use root::{RootAlgorithm, RootKey, RootPublicKey, RootSignature};
