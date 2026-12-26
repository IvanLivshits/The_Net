use std::path::Path;

use net_core::{
    DeviceProof, Error, Identity, Locations, NodeId, PublicServices, RecoveryStatus,
    RecoveryWarning, Restores, RootMode, RootStore, Severity,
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
        role: Option<String>,
        root: bool,
        proved: bool,
        devices: Vec<Device>,
        protection: Option<Box<Protection>>,
        after_removal: Option<String>,
    },
    Unreadable {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Device {
    pub node: String,
    pub name: String,
    pub role: String,
    pub own: bool,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Notice {
    pub operator: &'static str,
    pub sees: &'static [&'static str],
    pub cannot_see: &'static [&'static str],
    pub without: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Services {
    pub choice: &'static str,
    pub line: &'static str,
    pub notice: Notice,
    pub shared: Option<&'static str>,
    pub uses_shared: bool,
}

pub fn services_of(choice: Option<PublicServices>) -> Services {
    let notice = PublicServices::notice();
    Services {
        choice: match choice {
            Some(PublicServices::On) => "on",
            Some(PublicServices::Off) => "off",
            None => "unset",
        },
        line: PublicServices::explain(choice),
        notice: Notice {
            operator: notice.operator,
            sees: notice.sees,
            cannot_see: notice.cannot_see,
            without: notice.without,
        },
        shared: None,
        uses_shared: false,
    }
}

pub fn read_identity(store: &RootStore, locations: &Locations, now: u64) -> IdentityState {
    let node = match node_key(&locations.key_file) {
        Ok(node) => node,
        Err(error) => return unreadable(&error),
    };
    let proof = match node.map(|node| own_proof(&locations.proof_file(), node)) {
        Some(Err(error)) => return unreadable(&error),
        Some(Ok(proof)) => proof,
        None => None,
    };
    let status = match store.status() {
        Ok(status) => status,
        Err(Error::NoRoot { .. }) => return joined(node, proof),
        Err(error) => return unreadable(&error),
    };
    let cert = proof.as_ref().map(DeviceProof::cert);
    if let Some(found) = cert.map(|cert| cert.person_id())
        && found != *status.person_id()
    {
        return unreadable(&Error::ProofOfAnotherPerson {
            expected: *status.person_id(),
            found,
        });
    }
    IdentityState::Present {
        person: status.person_id().to_string(),
        node: node.map(|node| node.to_string()),
        name: cert.map(|cert| cert.name().as_str().to_string()),
        role: cert.map(|cert| cert.role().to_string()),
        root: true,
        proved: proof.is_some(),
        devices: devices(store, node).unwrap_or_default(),
        protection: store
            .recovery_status(node, now)
            .ok()
            .map(|status| Box::new(protection(&status, now))),
        after_removal: store
            .after_revocation()
            .ok()
            .flatten()
            .map(|advice| advice.to_string()),
    }
}

fn joined(node: Option<NodeId>, proof: Option<DeviceProof>) -> IdentityState {
    let (Some(node), Some(proof)) = (node, proof) else {
        return IdentityState::None;
    };
    let cert = proof.cert();
    IdentityState::Present {
        person: cert.person_id().to_string(),
        node: Some(node.to_string()),
        name: Some(cert.name().as_str().to_string()),
        role: Some(cert.role().to_string()),
        root: false,
        proved: true,
        devices: Vec::new(),
        protection: None,
        after_removal: None,
    }
}

fn node_key(key_file: &Path) -> Result<Option<NodeId>, Error> {
    if !key_file.exists() {
        return Ok(None);
    }
    Identity::load_or_create(key_file).map(|identity| Some(identity.id()))
}

fn own_proof(proof_file: &Path, node: NodeId) -> Result<Option<DeviceProof>, Error> {
    let proof = match DeviceProof::load(proof_file) {
        Ok(proof) => proof,
        Err(Error::ProofMissing { .. }) => return Ok(None),
        Err(error) => return Err(error),
    };
    let found = proof.cert().node();
    if found != node {
        return Err(Error::ProofForAnotherDevice {
            expected: node,
            found,
        });
    }
    proof.verify()?;
    Ok(Some(proof))
}

fn devices(store: &RootStore, own: Option<NodeId>) -> Result<Vec<Device>, Error> {
    let revoked = store.revocation_list()?;
    let mut devices: Vec<Device> = store
        .devices()?
        .iter()
        .filter(|device| {
            revoked
                .as_ref()
                .is_none_or(|list| !list.contains(&device.node()))
        })
        .map(|device| Device {
            node: device.node().to_string(),
            name: device.name().as_str().to_string(),
            role: device.role().to_string(),
            own: Some(device.node()) == own,
        })
        .collect();
    devices.sort_by_key(|device| !device.own);
    Ok(devices)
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
