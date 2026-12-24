use std::{
    path::PathBuf,
    sync::{Mutex, MutexGuard, PoisonError},
};

use crate::{fs, id::NodeId};

/// How many devices of its own person a node remembers.
pub(crate) const MAX_DEVICES: usize = 64;

const VERSION: u8 = 0x01;
const ENTRY: usize = 32 + 8;
const MAX_BYTES: u64 = (1 + 2 + MAX_DEVICES * ENTRY) as u64;
const WRITE_AGAIN_AFTER: u64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Met {
    pub(crate) node: NodeId,
    pub(crate) seen: u64,
}

/// The devices of its own person that a node met in a hello: their keys and when. The
/// file is not signed. It only says which nodes to dial, and a hello checks each of them.
#[derive(Debug, Default)]
pub(crate) struct OwnDevices {
    path: Option<PathBuf>,
    held: Mutex<Vec<Met>>,
    writing: Mutex<()>,
}

pub(crate) fn to_bytes(devices: &[Met]) -> Vec<u8> {
    let mut sorted = devices.to_vec();
    sorted.sort_by_key(|met| *met.node.as_bytes());
    sorted.truncate(MAX_DEVICES);
    let count = u16::try_from(sorted.len()).unwrap_or(u16::MAX);
    let mut bytes = vec![VERSION];
    bytes.extend_from_slice(&count.to_be_bytes());
    for met in sorted {
        bytes.extend_from_slice(met.node.as_bytes());
        bytes.extend_from_slice(&met.seen.to_be_bytes());
    }
    bytes
}

pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Vec<Met>> {
    let (version, rest) = bytes.split_first()?;
    let (count, mut rest) = rest.split_first_chunk::<2>()?;
    let count = usize::from(u16::from_be_bytes(*count));
    if *version != VERSION || count > MAX_DEVICES {
        return None;
    }
    let mut devices: Vec<Met> = Vec::with_capacity(count);
    for _ in 0..count {
        let (node, after) = rest.split_first_chunk::<32>()?;
        let (seen, after) = after.split_first_chunk::<8>()?;
        rest = after;
        if devices
            .last()
            .is_some_and(|last| last.node.as_bytes() >= node)
        {
            return None;
        }
        devices.push(Met {
            node: NodeId::from_bytes(node)?,
            seen: u64::from_be_bytes(*seen),
        });
    }
    rest.is_empty().then_some(devices)
}

impl OwnDevices {
    /// Reads the file. A file that is missing or not well formed gives no device: the
    /// file is only a memory of whom to dial, and the next hello writes it again.
    pub(crate) fn load(path: Option<PathBuf>, revoked: impl Fn(&NodeId) -> bool) -> Self {
        let read = path
            .as_ref()
            .and_then(|path| fs::read_limited(path, MAX_BYTES).ok())
            .and_then(|bytes| from_bytes(&bytes))
            .unwrap_or_default();
        let held = read.into_iter().filter(|met| !revoked(&met.node)).collect();
        Self {
            path,
            held: Mutex::new(held),
            writing: Mutex::default(),
        }
    }

    fn held(&self) -> MutexGuard<'_, Vec<Met>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn remembers(&self) -> bool {
        self.path.is_some()
    }

    pub(crate) fn nodes(&self) -> Vec<NodeId> {
        self.held().iter().map(|met| met.node).collect()
    }

    /// Notes a hello with a device of the own person. Tells if the file must be written.
    pub(crate) fn met(&self, node: NodeId, now: u64) -> bool {
        if self.path.is_none() {
            return false;
        }
        let mut held = self.held();
        if let Some(met) = held.iter_mut().find(|met| met.node == node) {
            let stale = now.saturating_sub(met.seen) >= WRITE_AGAIN_AFTER;
            if stale {
                met.seen = now;
            }
            return stale;
        }
        held.push(Met { node, seen: now });
        held.sort_by(|a, b| {
            b.seen
                .cmp(&a.seen)
                .then_with(|| a.node.as_bytes().cmp(b.node.as_bytes()))
        });
        held.truncate(MAX_DEVICES);
        true
    }

    /// Drops the devices that `gone` names. Tells if the file must be written.
    pub(crate) fn forget(&self, gone: impl Fn(&NodeId) -> bool) -> bool {
        let mut held = self.held();
        let before = held.len();
        held.retain(|met| !gone(&met.node));
        self.path.is_some() && held.len() != before
    }

    pub(crate) fn store(&self) -> std::io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let bytes = to_bytes(&self.held());
        let tmp = fs::stage(path, &bytes)?;
        fs::promote(&tmp, path)
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::{MAX_DEVICES, Met, OwnDevices, from_bytes, to_bytes};
    use crate::{fs::testing::TempDir, id::NodeId, short_input::each_proper_prefix_is_refused};

    const GOLDEN: &str = concat!(
        "010002",
        "43a72e714401762df66b68c26dfbdf2682aaec9f2474eca4613e424a0fbafd3c0000000000000007",
        "66be7e332c7a453332bd9d0a7f7db055f5c5ef1a06ada66d98b39fb6810c473a0000000000000009",
    );

    fn node(seed: u8) -> NodeId {
        NodeId::new(SecretKey::from_bytes(&[seed; 32]).public())
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn two() -> Vec<Met> {
        vec![
            Met {
                node: node(11),
                seen: 9,
            },
            Met {
                node: node(10),
                seen: 7,
            },
        ]
    }

    #[test]
    fn the_bytes_of_the_file_of_own_devices_are_pinned() {
        let bytes = to_bytes(&two());

        assert_eq!(hex(&bytes), GOLDEN);
        assert_eq!(to_bytes(&[]), [1, 0, 0]);
        let mut back = from_bytes(&bytes).unwrap();
        back.sort_by_key(|met| met.seen);
        assert_eq!(back, [two()[1], two()[0]]);
    }

    #[test]
    fn each_proper_prefix_of_the_file_and_a_file_that_is_not_well_formed_are_refused() {
        let bytes = to_bytes(&two());
        let mut unsorted = bytes.clone();
        unsorted[3..43].copy_from_slice(&bytes[43..83]);
        let mut too_many = bytes.clone();
        too_many[1..3].copy_from_slice(&65u16.to_be_bytes());

        each_proper_prefix_is_refused(&bytes, |prefix| from_bytes(prefix).is_none());
        for wrong in [unsorted, too_many, [bytes.clone(), vec![0]].concat()] {
            assert_eq!(from_bytes(&wrong), None);
        }
        assert_eq!(from_bytes(&[2, 0, 0]), None);
    }

    #[test]
    fn a_device_that_was_met_comes_back_from_the_file_and_a_revoked_one_does_not() {
        let dir = TempDir::new("own-devices");
        let devices = OwnDevices::load(Some(dir.file("node.devices")), |_| false);

        assert!(devices.met(node(10), 100));
        assert!(devices.met(node(11), 100));
        assert!(!devices.met(node(10), 200));
        assert!(devices.met(node(10), 100 + 3600));
        devices.store().unwrap();

        let again = OwnDevices::load(Some(dir.file("node.devices")), |_| false);
        let without = OwnDevices::load(Some(dir.file("node.devices")), |gone| *gone == node(11));
        assert_eq!(again.nodes().len(), 2);
        assert_eq!(without.nodes(), [node(10)]);
        assert!(again.forget(|gone| *gone == node(10)));
        assert!(!again.forget(|gone| *gone == node(10)));
        assert_eq!(again.nodes(), [node(11)]);
    }

    #[test]
    fn of_65_devices_the_64_that_were_met_last_are_kept() {
        let dir = TempDir::new("own-devices-full");
        let devices = OwnDevices::load(Some(dir.file("node.devices")), |_| false);

        for seed in 0..=64u8 {
            devices.met(node(seed), 1000 + u64::from(seed));
        }

        assert_eq!(devices.nodes().len(), MAX_DEVICES);
        assert!(!devices.nodes().contains(&node(0)));
        assert!(devices.nodes().contains(&node(64)));
    }

    #[test]
    fn a_node_without_the_file_remembers_no_device_and_a_damaged_file_gives_none() {
        let dir = TempDir::new("own-devices-off");
        std::fs::write(dir.file("node.devices"), [9, 9, 9]).unwrap();
        let off = OwnDevices::load(None, |_| false);
        let damaged = OwnDevices::load(Some(dir.file("node.devices")), |_| false);

        assert!(!off.met(node(10), 100));
        assert!(off.nodes().is_empty());
        assert!(!off.remembers());
        assert!(damaged.nodes().is_empty());
        assert!(damaged.remembers());
    }
}
