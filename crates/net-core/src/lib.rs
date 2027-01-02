//! The core of The Net: nodes that find and reach each other by public key.

#![deny(clippy::print_stdout, clippy::print_stderr, clippy::indexing_slicing)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]
#![warn(missing_docs)]

mod access;
mod assistant;
mod backup;
mod bundle;
mod call;
mod call_numbers;
mod config;
mod connection;
mod device_cert;
mod device_proof;
mod domain;
mod error;
mod event;
mod friend;
mod fs;
mod hello;
mod id;
mod identity;
mod invite;
mod issued;
mod locations;
mod model;
mod node;
#[cfg(test)]
mod off_tests;
mod open_dir;
mod own;
mod own_devices;
mod pair;
mod passphrase;
mod paths;
mod peer;
mod person;
mod phrase;
mod ping;
mod probe;
mod quorum;
mod recover;
#[cfg(test)]
mod recover_tests;
mod recovery;
mod registry;
mod relay;
mod revocation;
mod root;
mod root_store;
mod rotation;
mod running;
mod sealed;
mod service;
mod services;
mod shamir;
mod share;
#[cfg(test)]
mod short_input;
mod sound;
mod sync;

pub use access::{Access, FriendLevel};
pub use assistant::{
    AssistantAction, AssistantAnswer, Intent, NamedFriend, Rules, Unclear, Understand,
};
pub use backup::RootSlot;
pub use bundle::RotationBundle;
pub use call::{Call, CallEnd, CallRequest, CallSender, Calls, microphone::MicrophoneNotice};
pub use call_numbers::{CallNumbers, CallPath, CallSecond, CallTrouble, ShownNumbers};
pub use config::{Discovery, LocalDirectory, NodeConfig, RelayAddr};
pub use connection::Connection;
pub use device_cert::{DeviceActions, DeviceCert, DeviceName, DeviceRole};
pub use device_proof::DeviceProof;
pub use error::Error;
pub use event::{ConnectionFailure, Direction, Events, NetEvent, Route};
pub use friend::{Friend, FriendEntry, FriendName, FriendPing, FriendTrust};
pub use id::NodeId;
pub use identity::{DeviceReset, Identity};
pub use invite::Invite;
pub use issued::IssuedDevice;
pub use locations::{CaughtUp, Locations};
pub use model::{
    Machine, Model, ModelDownloads, ModelDownloadsNotice, ModelFit, ModelList, ModelNote,
    ModelProgress, TrialNumbers,
};
pub use node::Node;
pub use open_dir::OpenDirectory;
pub use pair::friend::{FriendHosting, FriendRequest};
pub use pair::{
    Hosting, PairCode, PairFailure, PairRequest, PairSide, RecoveryHosting, RecoveryRequest,
};
pub use passphrase::Passphrase;
pub use peer::Peer;
pub use person::{InceptionRecord, PersonId};
pub use phrase::RecoveryPhrase;
pub use probe::{Probe, ProbeStatus};
pub use quorum::{CollectedShares, QuorumState, ShareCall};
pub use recover::RecoveryKit;
pub use relay::{
    AddressRecord, AdmittedList, InvitePlaces, OwnRelayState, OwnRelays, RelayKey, RelayList,
    RelayLists, RelayPack, RelaySecret, SharedRelay,
    reach::{AddressSource, RelayListsStatus, RelayNote, RelayReach, RelayStatus, SharedStatus},
};
#[cfg(feature = "relay")]
pub use relay::{
    publish::PortMapping,
    server::{
        Admission, CLIENT_BURST_BYTES, CLIENT_BYTES_PER_SECOND, MAX_CLIENTS, MAX_GUESTS,
        RelayServer, RelayServerConfig, SHARED_CLIENT_BURST_BYTES, SHARED_CLIENT_BYTES_PER_SECOND,
    },
};
pub use revocation::RevocationList;
pub use root::{RootAlgorithm, RootKey, RootPublicKey, RootSignature};
pub use root_store::{
    AfterRevocation, BackupInfo, NamedDevice, RecoveryPlan, RecoveryStatus, RecoveryWarning,
    Restores, RootMode, RootStatus, RootStore, RotationReport, Severity, ShareHolder,
};
pub use rotation::{KeyLog, RotationRecord};
pub use services::{PublicServices, PublicServicesNotice};
pub use sound::{AppSounds, ChosenDevice, NoiseSuppression, SoundChoice, SoundFallback};
pub use sync::lend::{ShareRequest, ShareRequests};
