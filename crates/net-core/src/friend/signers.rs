use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

use super::book::{NOT_STORED, broken};
use crate::{
    device_cert::{DeviceCert, DeviceRole},
    error::Result,
    fs,
    id::NodeId,
    rotation::KeyLog,
};

pub(crate) const MAX_CERT: usize = 8 * 1024;

const EXTENSION: &str = "signer";

pub(crate) const NOT_A_SIGNER: &str =
    "the certificate is not a certificate of a device of this person with the full role";

type Outcome<T> = std::result::Result<T, &'static str>;

/// The certificates of the own devices that signed an entry of a friend, each held one
/// time. An entry names its signer by the key of the node.
#[derive(Debug, Default)]
pub(crate) struct Signers {
    certs: Mutex<HashMap<NodeId, DeviceCert>>,
}

pub(super) fn files_with(dir: &Path, extension: &str) -> std::result::Result<Vec<PathBuf>, String> {
    let listed = match std::fs::read_dir(dir) {
        Ok(listed) => listed,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(source.to_string()),
    };
    let mut paths = Vec::new();
    for file in listed {
        let path = file.map_err(|source| source.to_string())?.path();
        if path.extension().is_some_and(|found| found == extension) {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

fn file_of(dir: &Path, node: NodeId) -> PathBuf {
    dir.join(format!("{node}.{EXTENSION}"))
}

fn signs(cert: &DeviceCert, own: &KeyLog) -> bool {
    *cert.role() == DeviceRole::Full
        && own
            .prefix(cert.root_seq())
            .is_some_and(|issued_under| cert.verify(&issued_under).is_ok())
}

/// A file that the node did not take when it started, and why.
pub(crate) type Skipped = (PathBuf, String);

impl Signers {
    pub(super) fn load(dir: &Path, own: &KeyLog, skipped: &mut Vec<Skipped>) -> Result<Self> {
        let mut certs = HashMap::new();
        for path in files_with(dir, EXTENSION).map_err(|reason| broken(dir, reason))? {
            let read = || {
                let limit = u64::try_from(MAX_CERT).unwrap_or(u64::MAX);
                let bytes = fs::read_limited(&path, limit).map_err(|source| source.to_string())?;
                let cert = DeviceCert::from_canonical_bytes(&bytes)
                    .map_err(|source| source.to_string())?;
                match signs(&cert, own) && file_of(dir, cert.node()) == path {
                    true => Ok(cert),
                    false => Err(NOT_A_SIGNER.to_string()),
                }
            };
            match read() {
                Ok(cert) => {
                    certs.insert(cert.node(), cert);
                }
                Err(reason) => skipped.push((path, reason)),
            }
        }
        Ok(Self {
            certs: Mutex::new(certs),
        })
    }

    fn certs(&self) -> MutexGuard<'_, HashMap<NodeId, DeviceCert>> {
        self.certs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn holds(&self, node: &NodeId) -> bool {
        self.certs().contains_key(node)
    }

    pub(super) fn of(&self, nodes: &[NodeId]) -> Vec<DeviceCert> {
        let certs = self.certs();
        let mut found: Vec<&DeviceCert> = Vec::new();
        for node in nodes {
            if let Some(cert) = certs.get(node)
                && !found.iter().any(|held| held.node() == *node)
            {
                found.push(cert);
            }
        }
        found.into_iter().cloned().collect()
    }

    pub(super) fn learn(&self, cert: DeviceCert, own: &KeyLog, dir: Option<&Path>) -> Outcome<()> {
        if self.certs().contains_key(&cert.node()) {
            return Ok(());
        }
        if !signs(&cert, own) {
            return Err(NOT_A_SIGNER);
        }
        if let Some(dir) = dir {
            let path = file_of(dir, cert.node());
            fs::create_private_dir(dir)
                .and_then(|()| fs::stage(&path, &cert.to_canonical_bytes()))
                .and_then(|tmp| fs::promote(&tmp, &path))
                .map_err(|_| NOT_STORED)?;
        }
        self.certs().insert(cert.node(), cert);
        Ok(())
    }
}
