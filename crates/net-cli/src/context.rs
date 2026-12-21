use std::path::{Path, PathBuf};

use anyhow::Result;
use net_core::{Identity, OpenDirectory, RelayAddr};

use crate::cli::{default_key_file, default_root_dir};

#[derive(Clone)]
pub(crate) struct NodeArgs {
    pub(crate) root_dir: PathBuf,
    pub(crate) key_file: PathBuf,
    pub(crate) relay: Option<RelayAddr>,
    pub(crate) port: Option<u16>,
}

pub(crate) fn node_args(
    root_dir: Option<PathBuf>,
    key: Option<PathBuf>,
    relay: Option<RelayAddr>,
    port: Option<u16>,
) -> NodeArgs {
    NodeArgs {
        root_dir: root_dir.unwrap_or_else(default_root_dir),
        key_file: key_file(key),
        relay,
        port,
    }
}

pub(crate) fn secret_dirs(key: Option<PathBuf>, root_dir: Option<PathBuf>) -> Vec<PathBuf> {
    let key = key_file(key);
    let key_dir = match key.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let root = root_dir.unwrap_or_else(default_root_dir);
    if root == key_dir {
        vec![key_dir]
    } else {
        vec![key_dir, root]
    }
}

pub(crate) fn open_directories(dirs: &[PathBuf]) -> Vec<OpenDirectory> {
    dirs.iter()
        .filter_map(|dir| OpenDirectory::check(dir))
        .collect()
}

pub(crate) fn key_file(key_file: Option<PathBuf>) -> PathBuf {
    key_file.unwrap_or_else(default_key_file)
}

pub(crate) fn load_identity(key_file: &Path) -> Result<Identity> {
    let is_new = !key_file.exists();
    let identity = Identity::load_or_create(key_file)?;
    if is_new {
        eprintln!("New node key created at {}", key_file.display());
    }
    Ok(identity)
}
