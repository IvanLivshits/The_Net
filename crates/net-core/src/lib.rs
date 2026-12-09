//! The core of The Net: nodes that find and reach each other by public key.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![warn(missing_docs)]

mod access;
mod backup;
mod bundle;
mod config;
mod connection;
mod device_cert;
mod device_proof;
mod domain;
mod error;
mod event;
mod fs;
mod hello;
mod id;
mod identity;
mod invite;
mod issued;
mod node;
mod own;
mod pair;
mod passphrase;
mod paths;
mod peer;
mod person;
mod phrase;
mod ping;
mod probe;
mod recovery;
mod registry;
mod revocation;
mod root;
mod root_store;
mod rotation;
mod sealed;
mod service;
mod shamir;
mod share;
mod sync;

pub use access::Access;
pub use backup::RootSlot;
pub use bundle::RotationBundle;
pub use config::{Discovery, LocalDirectory, NodeConfig, RelayAddr};
pub use connection::Connection;
pub use device_cert::{DeviceActions, DeviceCert, DeviceName, DeviceRole};
pub use device_proof::DeviceProof;
pub use error::Error;
pub use event::{ConnectionFailure, Direction, Events, NetEvent, Route};
pub use id::NodeId;
pub use identity::{DeviceReset, Identity};
pub use invite::Invite;
pub use issued::IssuedDevice;
pub use node::Node;
pub use pair::{Hosting, PairCode, PairFailure, PairRequest};
pub use passphrase::Passphrase;
pub use peer::Peer;
pub use person::{InceptionRecord, PersonId};
pub use phrase::RecoveryPhrase;
pub use probe::{Probe, ProbeStatus};
pub use revocation::RevocationList;
pub use root::{RootAlgorithm, RootKey, RootPublicKey, RootSignature};
pub use root_store::{RootStatus, RootStore, RotationReport};
pub use rotation::{KeyLog, RotationRecord};
