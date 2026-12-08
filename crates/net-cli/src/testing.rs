use std::{
    fs::{create_dir_all, remove_dir_all, write},
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

use net_core::{DeviceProof, DeviceRole, NodeId, RootStore};

pub const OLD_PERSON: &str = "tnp_iwsoe3nyr37ijlzp24m6ctayr4w76vnuvm47g7jxkeimpec6sagq";

static NEXT: AtomicUsize = AtomicUsize::new(0);

pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "net-cli-unit-{}-{}-{name}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = remove_dir_all(&dir);
        create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = remove_dir_all(&self.0);
    }
}

pub fn plain_store(dir: &TempDir) -> RootStore {
    let hex = |text: &str| -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
            .collect()
    };
    write(
        dir.file("current.key"),
        hex(&format!("0101{}", "01".repeat(32))),
    )
    .unwrap();
    write(
        dir.file("inception.record"),
        hex(
            "010021018a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c\
             01fc42064cb84c9d0e7cd27498ce700ab521c1e4156d5ab8381cfa60169e04e59f",
        ),
    )
    .unwrap();
    RootStore::new(&dir.file(""))
}

pub const PASSPHRASE: &str = "correct horse battery";

pub fn store_with_next(dir: &TempDir) -> RootStore {
    let store = plain_store(dir);
    let mut next = vec![0x01, 0x01];
    next.extend_from_slice(&[2u8; 32]);
    write(dir.file("next.key"), next).unwrap();
    store
}

pub fn rotated(store: &RootStore, own: NodeId) -> net_core::RotationReport {
    let passphrase = net_core::Passphrase::new(PASSPHRASE.to_string());
    store.rotate(own, 1_770_000_000, &passphrase).unwrap()
}

pub fn proof_for(node: NodeId, name: &str, role: DeviceRole) -> DeviceProof {
    let dir = TempDir::new("root");
    plain_store(&dir)
        .issue_device(node, role, name.parse().unwrap(), 1_765_000_000, None)
        .unwrap()
}
