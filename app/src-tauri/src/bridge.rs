use std::path::Path;

use net_core::{
    DeviceProof, Error, Identity, Locations, NodeId, RecoveryStatus, RecoveryWarning, Restores,
    RootMode, RootStore, Severity,
};
use serde::Serialize;

const DAY: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum IdentityState {
    None,
    Present {
        person: String,
        node: Option<String>,
        name: Option<String>,
        protection: Option<Protection>,
    },
    Unreadable {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Protection {
    pub mode: &'static str,
    pub restores: &'static str,
    pub threshold: Option<u8>,
    pub rotations_left: u8,
    pub checked_days: Option<u64>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Warning {
    pub severity: &'static str,
    pub kind: &'static str,
    pub text: String,
}

pub fn read_identity(store: &RootStore, locations: &Locations, now: u64) -> IdentityState {
    let status = match store.status() {
        Ok(status) => status,
        Err(Error::NoRoot { .. }) => return IdentityState::None,
        Err(error) => return unreadable(&error),
    };
    let node = match node_key(&locations.key_file) {
        Ok(node) => node,
        Err(error) => return unreadable(&error),
    };
    IdentityState::Present {
        person: status.person_id().to_string(),
        node: node.map(|node| node.to_string()),
        name: node.and_then(|node| own_name(&locations.proof_file(), node)),
        protection: store
            .recovery_status(node, now)
            .ok()
            .map(|status| protection(&status, now)),
    }
}

fn node_key(key_file: &Path) -> Result<Option<NodeId>, Error> {
    if !key_file.exists() {
        return Ok(None);
    }
    Identity::load_or_create(key_file).map(|identity| Some(identity.id()))
}

fn own_name(proof_file: &Path, node: NodeId) -> Option<String> {
    let proof = DeviceProof::load(proof_file).ok()?;
    (proof.cert().node() == node).then(|| proof.cert().name().as_str().to_string())
}

fn unreadable(error: &Error) -> IdentityState {
    IdentityState::Unreadable {
        message: error.to_string(),
    }
}

fn protection(status: &RecoveryStatus, now: u64) -> Protection {
    let (restores, threshold) = match status.restores() {
        Restores::Phrase => ("phrase", None),
        Restores::Quorum { threshold } => ("quorum", Some(threshold)),
        Restores::StoredNextKey => ("stored", None),
        _ => ("other", None),
    };
    Protection {
        mode: match status.mode() {
            RootMode::Stored => "stored",
            RootMode::Phrase => "phrase",
            RootMode::Quorum => "quorum",
        },
        restores,
        threshold,
        rotations_left: status.rotations_left(),
        checked_days: status
            .phrase_checked_at()
            .map(|at| now.saturating_sub(at) / DAY),
        warnings: status.warnings().iter().map(warning).collect(),
    }
}

pub fn warning(warning: &RecoveryWarning) -> Warning {
    Warning {
        severity: match warning.severity() {
            Severity::Critical => "critical",
            Severity::Warning => "warning",
            Severity::Info => "info",
        },
        kind: match warning {
            RecoveryWarning::NotRestorable { .. } => "not_restorable",
            RecoveryWarning::NoRotationsLeft => "no_rotations_left",
            RecoveryWarning::ShareNotDelivered { .. } => "share_not_delivered",
            RecoveryWarning::NoShare { .. } => "no_share",
            RecoveryWarning::TooFewDevices { .. } => "too_few_devices",
            RecoveryWarning::RevokedHoldsShare { .. } => "revoked_holds_share",
            RecoveryWarning::FewRotationsLeft { .. } => "few_rotations_left",
            RecoveryWarning::NextKeyStored => "next_key_stored",
            RecoveryWarning::PhraseNeverChecked => "phrase_never_checked",
            RecoveryWarning::PhraseNotChecked { .. } => "phrase_not_checked",
            RecoveryWarning::DevicesAloneRestore { .. } => "devices_alone_restore",
            _ => "other",
        },
        text: warning.to_string(),
    }
}
