use std::path::Path;

use super::{ADMITTED, ADMITTED_NEXT, RootStore};
use crate::{
    backup::RootSlot,
    error::{Error, Result},
    fs::{promote, remove_if_present, stage},
    id::NodeId,
    passphrase::Passphrase,
    relay::{AdmittedList, RelayPack, admitted::sorted, guests::now},
    root::RootKey,
    rotation::KeyLog,
};

fn put(path: &Path, list: &AdmittedList) -> Result<()> {
    let written = stage(path, &list.to_canonical_bytes()).and_then(|tmp| promote(&tmp, path));
    written.map_err(|source| Error::WriteFile {
        path: path.to_path_buf(),
        source,
    })
}

impl RootStore {
    /// The admitted list that the store holds: the node keys that the relays of the
    /// person serve. `None` if the person has no relay, or if the stored list is not of
    /// the current root key.
    ///
    /// The store signs a new list when a device is issued or revoked and when the relay
    /// list changes, with the root key that this change already reads. After a rotation of
    /// the root key, [`RootStore::relay_pack`] signs it again.
    pub fn admitted_list(&self) -> Result<Option<AdmittedList>> {
        self.status()?;
        let log = self.load_log()?;
        Ok(self.held_admitted(&log, ADMITTED))
    }

    fn held_admitted(&self, log: &KeyLog, name: &str) -> Option<AdmittedList> {
        let list = AdmittedList::load(&self.dir.join(name)).ok()??;
        list.verify(log).is_ok().then_some(list)
    }

    fn last_version(&self) -> u64 {
        let version = |name: &str| {
            AdmittedList::load(&self.dir.join(name))
                .ok()
                .flatten()
                .map_or(0, |list| list.version())
        };
        version(ADMITTED).max(version(ADMITTED_NEXT))
    }

    fn served(&self, log: &KeyLog) -> Result<Option<Vec<NodeId>>> {
        if self
            .read_relays(log)?
            .is_none_or(|list| list.keys().is_empty())
        {
            return Ok(None);
        }
        let revoked = self.read_list(log)?;
        let nodes = self
            .read_devices()?
            .iter()
            .map(|device| device.node())
            .filter(|node| revoked.as_ref().is_none_or(|list| !list.contains(node)))
            .collect();
        Ok(Some(sorted(nodes)))
    }

    fn sign_admitted(
        &self,
        root: &RootKey,
        log: &KeyLog,
        nodes: Vec<NodeId>,
    ) -> Result<AdmittedList> {
        let version = self
            .last_version()
            .checked_add(1)
            .ok_or(Error::InvalidAdmittedList("the list version is too high"))?;
        AdmittedList::sign(root, log, version, now(), nodes)
    }

    pub(super) fn keep_admitted(&self, root: &RootKey, log: &KeyLog) {
        let _ = self.refresh_admitted(root, log);
    }

    fn refresh_admitted(&self, root: &RootKey, log: &KeyLog) -> Result<Option<AdmittedList>> {
        let Some(nodes) = self.served(log)? else {
            return Ok(None);
        };
        if let Some(held) = self.held_admitted(log, ADMITTED)
            && held.nodes() == nodes
        {
            return Ok(Some(held));
        }
        let list = self.sign_admitted(root, log, nodes)?;
        put(&self.dir.join(ADMITTED), &list)?;
        let _ = remove_if_present(&self.dir.join(ADMITTED_NEXT));
        Ok(Some(list))
    }

    pub(super) fn stage_admitted(&self, root: &RootKey, log: &KeyLog, joining: NodeId) {
        let staged = || -> Result<()> {
            let Some(mut nodes) = self.served(log)? else {
                return Ok(());
            };
            nodes.push(joining);
            let list = self.sign_admitted(root, log, nodes)?;
            put(&self.dir.join(ADMITTED_NEXT), &list)
        };
        let _ = staged();
    }

    pub(super) fn promote_admitted(&self, log: &KeyLog) {
        let promoted = || -> Result<()> {
            let Some(nodes) = self.served(log)? else {
                return Ok(());
            };
            let Some(staged) = self.held_admitted(log, ADMITTED_NEXT) else {
                return Ok(());
            };
            let newer = self
                .held_admitted(log, ADMITTED)
                .is_none_or(|held| staged.is_newer_than(&held));
            if staged.nodes() == nodes && newer {
                put(&self.dir.join(ADMITTED), &staged)?;
            }
            let _ = remove_if_present(&self.dir.join(ADMITTED_NEXT));
            Ok(())
        };
        let _ = promoted();
    }

    /// Makes the pack for a relay on a machine without the root keys: the key log, the
    /// relay list, the admitted list and the revocation list.
    ///
    /// The admitted list holds each device of the registry that is not revoked. If the
    /// stored list already holds exactly these devices, no root key is read and
    /// `passphrase` is not needed. Otherwise the current root key signs a new list with a
    /// higher version, and the store keeps it. A person without a relay gives
    /// [`Error::NoRelayListed`].
    pub fn relay_pack(&self, passphrase: Option<&Passphrase>) -> Result<RelayPack> {
        self.status()?;
        let log = self.load_log()?;
        let relays = self
            .read_relays(&log)?
            .filter(|list| !list.keys().is_empty())
            .ok_or(Error::NoRelayListed)?;
        let nodes = self.served(&log)?.ok_or(Error::NoRelayListed)?;
        let admitted = match self.held_admitted(&log, ADMITTED) {
            Some(held) if held.nodes() == nodes => held,
            _ => {
                let root = self.load_checked(RootSlot::Current, passphrase, &log)?;
                self.refresh_admitted(&root, &log)?
                    .ok_or(Error::NoRelayListed)?
            }
        };
        let revoked = self.read_list(&log)?;
        Ok(RelayPack {
            made_at: now(),
            log,
            relays,
            admitted,
            revoked,
        })
    }

    pub(crate) fn held_relay_pack(&self) -> Result<Option<RelayPack>> {
        let log = self.load_log()?;
        let relays = self
            .read_relays(&log)?
            .filter(|list| !list.keys().is_empty());
        let (Some(relays), Some(nodes)) = (relays, self.served(&log)?) else {
            return Ok(None);
        };
        let Some(admitted) = self
            .held_admitted(&log, ADMITTED)
            .filter(|held| held.nodes() == nodes)
        else {
            return Ok(None);
        };
        let revoked = self.read_list(&log)?;
        Ok(Some(RelayPack {
            made_at: now(),
            log,
            relays,
            admitted,
            revoked,
        }))
    }

    /// Whether [`RootStore::relay_pack`] must read the root key now, and so needs the
    /// passphrase: the stored admitted list does not hold exactly the devices that the
    /// relays serve.
    pub fn relay_pack_needs_key(&self) -> Result<bool> {
        self.status()?;
        let log = self.load_log()?;
        let Some(nodes) = self.served(&log)? else {
            return Ok(false);
        };
        Ok(self
            .held_admitted(&log, ADMITTED)
            .is_none_or(|held| held.nodes() != nodes))
    }
}
