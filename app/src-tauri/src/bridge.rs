use std::path::Path;

use net_core::{Error, Identity, Locations, NodeId, RootStore};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum IdentityState {
    None,
    Present {
        person: String,
        node: Option<String>,
    },
    Unreadable {
        message: String,
    },
}

pub fn read_identity(locations: &Locations) -> IdentityState {
    let status = match RootStore::new(&locations.root_dir).status() {
        Ok(status) => status,
        Err(Error::NoRoot { .. }) => return IdentityState::None,
        Err(error) => return unreadable(&error),
    };
    match node_key(&locations.key_file) {
        Ok(node) => IdentityState::Present {
            person: status.person_id().to_string(),
            node: node.map(|node| node.to_string()),
        },
        Err(error) => unreadable(&error),
    }
}

fn node_key(key_file: &Path) -> Result<Option<NodeId>, Error> {
    if !key_file.exists() {
        return Ok(None);
    }
    Identity::load_or_create(key_file).map(|identity| Some(identity.id()))
}

fn unreadable(error: &Error) -> IdentityState {
    IdentityState::Unreadable {
        message: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
        time::{SystemTime, UNIX_EPOCH},
    };

    use net_core::{Identity, Locations, Passphrase, PersonId, RootStore};

    use super::{IdentityState, read_identity};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir =
                std::env::temp_dir().join(format!("net-app-{name}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn locations(&self) -> Locations {
            Locations {
                key_file: self.0.join("node.key"),
                root_dir: self.0.join("root"),
            }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn plant(root_dir: &Path) -> PersonId {
        RootStore::new(root_dir)
            .init(&Passphrase::new("a long passphrase".into()))
            .unwrap()
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_machine_without_an_identity_has_none_and_gets_no_file() {
        let dir = TempDir::new("absent");

        assert_eq!(read_identity(&dir.locations()), IdentityState::None);
        assert!(names(&dir.0).is_empty());
    }

    #[test]
    fn a_node_key_alone_is_not_an_identity() {
        let dir = TempDir::new("node-only");
        Identity::load_or_create(&dir.locations().key_file).unwrap();

        assert_eq!(read_identity(&dir.locations()), IdentityState::None);
    }

    #[test]
    fn an_identity_gives_its_person_and_the_key_of_this_node() {
        let dir = TempDir::new("present");
        let locations = dir.locations();
        let person = plant(&locations.root_dir);
        let node = Identity::load_or_create(&locations.key_file).unwrap().id();

        assert_eq!(
            read_identity(&locations),
            IdentityState::Present {
                person: person.to_string(),
                node: Some(node.to_string()),
            }
        );
    }

    #[test]
    fn an_identity_without_a_node_key_has_no_node_and_gets_no_key() {
        let dir = TempDir::new("no-node");
        let locations = dir.locations();
        let person = plant(&locations.root_dir);

        assert_eq!(
            read_identity(&locations),
            IdentityState::Present {
                person: person.to_string(),
                node: None,
            }
        );
        assert_eq!(names(&dir.0), ["root"]);
    }

    #[test]
    fn a_damaged_root_directory_is_unreadable_and_not_absent() {
        let dir = TempDir::new("damaged-root");
        let locations = dir.locations();
        plant(&locations.root_dir);
        fs::remove_file(locations.root_dir.join("current.key")).unwrap();

        let IdentityState::Unreadable { message } = read_identity(&locations) else {
            panic!("a root directory without its current key was read");
        };
        assert!(message.contains("root"), "{message}");
    }

    #[test]
    fn a_damaged_node_key_is_unreadable() {
        let dir = TempDir::new("damaged-node");
        let locations = dir.locations();
        plant(&locations.root_dir);
        fs::write(&locations.key_file, b"short").unwrap();

        let IdentityState::Unreadable { message } = read_identity(&locations) else {
            panic!("a node key of 5 bytes was read");
        };
        assert!(message.contains("node.key"), "{message}");
    }

    #[test]
    fn the_states_cross_the_bridge_as_tagged_objects() {
        let json = |state: IdentityState| serde_json::to_string(&state).unwrap();

        assert_eq!(json(IdentityState::None), r#"{"state":"none"}"#);
        assert_eq!(
            json(IdentityState::Present {
                person: "tnp_a".into(),
                node: None,
            }),
            r#"{"state":"present","person":"tnp_a","node":null}"#
        );
        assert_eq!(
            json(IdentityState::Unreadable {
                message: "broken".into(),
            }),
            r#"{"state":"unreadable","message":"broken"}"#
        );
    }
}
