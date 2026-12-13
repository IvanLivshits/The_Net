use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use crate::{
    bundle::RotationBundle, device_proof::DeviceProof, error::Error, fs::remove_if_present,
    id::NodeId, person::PersonId, revocation::RevocationList,
};

pub(crate) const NO_PROOF: &str = "this node has no device proof";
pub(crate) const PROOF_NOT_VALID: &str = "the proof is not a valid proof of this node";
pub(crate) const PROOF_NOT_NEWER: &str = "the proof is not newer than the proof of this node";
pub(crate) const PROOF_NOT_STORED: &str = "the new proof could not be stored in its file";
pub(crate) const OTHER_LOG: &str = "the bundle holds another key log than this node";
pub(crate) const BUNDLE_NOT_STORED: &str = "the bundle could not be stored in its file";
pub(crate) const NOT_CHECKED: &str = "the proof or the bundle could not be checked";

type Outcome<T> = Result<T, &'static str>;

#[derive(Debug, Default)]
pub(crate) struct Files {
    pub(crate) proof: Option<PathBuf>,
    pub(crate) bundle: Option<PathBuf>,
    pub(crate) revoked: Option<PathBuf>,
    pub(crate) share: Option<PathBuf>,
    pub(crate) pending: Option<PathBuf>,
    pub(crate) registry: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    Peer,
    File,
}

#[derive(Debug)]
pub(crate) struct Own {
    node: NodeId,
    person: Option<PersonId>,
    files: Files,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    proof: Option<Arc<DeviceProof>>,
    bundle: Option<Arc<RotationBundle>>,
}

impl Own {
    pub(crate) fn new(
        node: NodeId,
        proof: Option<DeviceProof>,
        bundle: Option<RotationBundle>,
        files: Files,
    ) -> Self {
        let bundle = bundle.filter(|bundle| {
            proof
                .as_ref()
                .is_some_and(|proof| proof.log() == bundle.log())
        });
        Self {
            node,
            person: proof.as_ref().map(|proof| proof.cert().person_id()),
            files,
            state: Mutex::new(State {
                proof: proof.map(Arc::new),
                bundle: bundle.map(Arc::new),
            }),
        }
    }

    pub(crate) fn node(&self) -> NodeId {
        self.node
    }

    pub(crate) fn person(&self) -> Option<PersonId> {
        self.person
    }

    pub(crate) fn files(&self) -> &Files {
        &self.files
    }

    pub(crate) fn proof(&self) -> Option<Arc<DeviceProof>> {
        self.state().proof.clone()
    }

    pub(crate) fn bundle(&self) -> Option<Arc<RotationBundle>> {
        self.state().bundle.clone()
    }

    pub(crate) async fn adopt(
        self: &Arc<Self>,
        proof: DeviceProof,
        origin: Origin,
    ) -> Outcome<bool> {
        let own = self.clone();
        tokio::task::spawn_blocking(move || own.adopt_now(proof, origin))
            .await
            .map_err(|_| NOT_CHECKED)?
    }

    pub(crate) async fn keep(
        self: &Arc<Self>,
        bundle: RotationBundle,
        origin: Origin,
    ) -> Outcome<bool> {
        let own = self.clone();
        tokio::task::spawn_blocking(move || own.keep_now(bundle, origin))
            .await
            .map_err(|_| NOT_CHECKED)?
    }

    fn adopt_now(&self, proof: DeviceProof, origin: Origin) -> Outcome<bool> {
        let current = self.proof().ok_or(NO_PROOF)?;
        proof.belongs_to(&self.node).map_err(|_| PROOF_NOT_VALID)?;
        if proof.log() == current.log() {
            return Ok(false);
        }
        if !proof.log().is_longer_than(current.log()) {
            return Err(PROOF_NOT_NEWER);
        }

        if origin == Origin::Peer {
            if let Some(path) = &self.files.proof {
                proof
                    .update(path, &self.node)
                    .map_err(|_| PROOF_NOT_STORED)?;
            }
            if let Some(path) = &self.files.revoked {
                drop_outdated(path, &proof);
            }
        }

        let mut state = self.state();
        let newer = state
            .proof
            .as_ref()
            .is_some_and(|held| proof.log().is_longer_than(held.log()));
        if newer {
            state.proof = Some(Arc::new(proof));
            state.bundle = None;
        }
        Ok(newer)
    }

    fn keep_now(&self, bundle: RotationBundle, origin: Origin) -> Outcome<bool> {
        let current = self.proof().ok_or(NO_PROOF)?;
        if current.log().is_longer_than(bundle.log()) {
            return Ok(false);
        }
        if current.log() != bundle.log() {
            return Err(OTHER_LOG);
        }
        if self.bundle().is_some() {
            return Ok(false);
        }

        if origin == Origin::Peer
            && let Some(path) = &self.files.bundle
        {
            bundle.store(path).map_err(|_| BUNDLE_NOT_STORED)?;
        }

        let mut state = self.state();
        let fits = state
            .proof
            .as_ref()
            .is_some_and(|held| held.log() == bundle.log());
        if fits {
            state.bundle = Some(Arc::new(bundle));
        }
        Ok(fits)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn drop_outdated(path: &Path, proof: &DeviceProof) {
    let outdated = match RevocationList::load(path) {
        Ok(list) => list.verify(proof.log()).is_err(),
        Err(Error::RevocationListMissing { .. }) => false,
        Err(_) => true,
    };
    if outdated {
        let _ = remove_if_present(path);
    }
}

#[cfg(test)]
mod tests {
    use std::{fs::write, sync::Arc};

    use super::{
        BUNDLE_NOT_STORED, Files, NO_PROOF, OTHER_LOG, Origin, Own, PROOF_NOT_NEWER,
        PROOF_NOT_STORED, PROOF_NOT_VALID,
    };
    use crate::{
        bundle::RotationBundle,
        device_proof::{
            DeviceProof,
            testing::{ROTATED, bundle_with, list_with, proof_of, proof_with},
        },
        fs::testing::TempDir,
        id::NodeId,
        revocation::{RevocationList, testing::node},
    };

    const ALICE: u8 = 1;
    const FORK: u8 = 101;
    const SECOND: u8 = 102;

    fn own() -> NodeId {
        node(7)
    }

    fn at(branch: &[u8]) -> DeviceProof {
        proof_with(ALICE, branch, own())
    }

    fn bundle(branch: &[u8]) -> RotationBundle {
        bundle_with(ALICE, branch, &[own(), node(8)])
    }

    fn plain(branch: &[u8]) -> Own {
        Own::new(own(), Some(at(branch)), None, Files::default())
    }

    fn on_disk(dir: &TempDir, branch: &[u8]) -> Own {
        let files = Files {
            proof: Some(dir.file("node.proof")),
            bundle: Some(dir.file("node.bundle")),
            revoked: Some(dir.file("node.revoked")),
            ..Files::default()
        };
        at(branch).save(&dir.file("node.proof")).unwrap();
        Own::new(own(), Some(at(branch)), None, files)
    }

    #[test]
    fn a_holder_shows_what_it_was_made_with() {
        let files = Files {
            proof: Some("proof".into()),
            ..Files::default()
        };
        let with = Own::new(own(), Some(at(&[ROTATED])), Some(bundle(&[ROTATED])), files);
        let without = Own::new(own(), None, Some(bundle(&[ROTATED])), Files::default());

        assert_eq!(with.node(), own());
        assert_eq!(with.person(), Some(at(&[]).log().person_id()));
        assert_eq!(with.proof().as_deref(), Some(&at(&[ROTATED])));
        assert_eq!(with.bundle().as_deref(), Some(&bundle(&[ROTATED])));
        assert_eq!(with.files().proof, Some("proof".into()));
        assert_eq!(without.person(), None);
        assert_eq!(without.proof(), None);
        assert_eq!(without.bundle(), None);
    }

    #[test]
    fn a_holder_keeps_a_bundle_only_of_the_key_log_of_its_proof() {
        for (proof, kept) in [(&[][..], false), (&[ROTATED], true), (&[FORK], false)] {
            let own = Own::new(
                own(),
                Some(at(proof)),
                Some(bundle(&[ROTATED])),
                Files::default(),
            );

            assert_eq!(own.bundle().is_some(), kept, "{proof:?}");
        }
    }

    #[test]
    fn a_proof_with_a_longer_log_replaces_the_proof_and_drops_the_bundle() {
        let own = Own::new(
            own(),
            Some(at(&[ROTATED])),
            Some(bundle(&[ROTATED])),
            Files::default(),
        );

        assert_eq!(own.adopt_now(at(&[ROTATED]), Origin::Peer), Ok(false));
        assert!(own.bundle().is_some());
        assert_eq!(
            own.adopt_now(at(&[ROTATED, SECOND]), Origin::Peer),
            Ok(true)
        );

        assert_eq!(own.proof().as_deref(), Some(&at(&[ROTATED, SECOND])));
        assert_eq!(own.bundle(), None);
    }

    #[test]
    fn a_proof_that_is_not_newer_or_not_of_this_node_is_refused() {
        let own = plain(&[ROTATED]);
        let mut bytes = at(&[ROTATED, SECOND]).to_canonical_bytes();
        *bytes.last_mut().unwrap() ^= 0x01;
        let forged = DeviceProof::from_canonical_bytes(&bytes).unwrap();

        for (proof, reason) in [
            (at(&[]), PROOF_NOT_NEWER),
            (at(&[FORK]), PROOF_NOT_NEWER),
            (at(&[FORK, SECOND]), PROOF_NOT_NEWER),
            (proof_of(5, self::own()), PROOF_NOT_NEWER),
            (
                proof_with(ALICE, &[ROTATED, SECOND], node(8)),
                PROOF_NOT_VALID,
            ),
            (forged, PROOF_NOT_VALID),
        ] {
            assert_eq!(own.adopt_now(proof, Origin::Peer), Err(reason));
            assert_eq!(own.adopt_now(at(&[]), Origin::File), Err(PROOF_NOT_NEWER));
        }
        assert_eq!(own.proof().as_deref(), Some(&at(&[ROTATED])));
        assert_eq!(
            Own::new(self::own(), None, None, Files::default())
                .adopt_now(at(&[ROTATED]), Origin::Peer),
            Err(NO_PROOF)
        );
    }

    #[test]
    fn a_proof_from_a_peer_is_stored_and_an_outdated_list_is_removed() {
        for (name, list, stays) in [
            (
                "own-list-old",
                Some(list_with(ALICE, &[], 1, &[node(9)])),
                false,
            ),
            (
                "own-list-new",
                Some(list_with(ALICE, &[ROTATED], 2, &[node(9)])),
                true,
            ),
            ("own-list-none", None, false),
        ] {
            let dir = TempDir::new(name);
            let own = on_disk(&dir, &[]);
            if let Some(list) = &list {
                list.store(&dir.file("node.revoked")).unwrap();
            }

            assert_eq!(own.adopt_now(at(&[ROTATED]), Origin::Peer), Ok(true));

            assert_eq!(
                DeviceProof::load(&dir.file("node.proof")).unwrap(),
                at(&[ROTATED])
            );
            assert_eq!(dir.file("node.revoked").exists(), stays, "{name}");
        }
    }

    #[test]
    fn a_list_file_that_is_broken_is_removed_with_the_outdated_list() {
        let dir = TempDir::new("own-list-broken");
        let own = on_disk(&dir, &[]);
        write(dir.file("node.revoked"), b"not a list").unwrap();

        assert_eq!(own.adopt_now(at(&[ROTATED]), Origin::Peer), Ok(true));

        assert!(!dir.file("node.revoked").exists());
    }

    #[test]
    fn a_proof_from_the_file_changes_no_file() {
        let dir = TempDir::new("own-from-file");
        let own = on_disk(&dir, &[]);
        let list = list_with(ALICE, &[], 1, &[node(9)]);
        list.store(&dir.file("node.revoked")).unwrap();

        assert_eq!(own.adopt_now(at(&[ROTATED]), Origin::File), Ok(true));

        assert_eq!(own.proof().as_deref(), Some(&at(&[ROTATED])));
        assert_eq!(DeviceProof::load(&dir.file("node.proof")).unwrap(), at(&[]));
        assert_eq!(
            RevocationList::load(&dir.file("node.revoked")).unwrap(),
            list
        );
    }

    #[test]
    fn a_proof_that_cannot_be_stored_is_not_taken() {
        let dir = TempDir::new("own-not-stored");
        let own = on_disk(&dir, &[]);
        let list = list_with(ALICE, &[], 1, &[node(9)]);
        list.store(&dir.file("node.revoked")).unwrap();
        std::fs::remove_file(dir.file("node.proof")).unwrap();

        assert_eq!(
            own.adopt_now(at(&[ROTATED]), Origin::Peer),
            Err(PROOF_NOT_STORED)
        );

        assert_eq!(own.proof().as_deref(), Some(&at(&[])));
        assert!(dir.file("node.revoked").exists());
    }

    #[test]
    fn a_bundle_of_the_key_log_of_the_proof_is_kept_one_time() {
        let dir = TempDir::new("own-bundle");
        let own = on_disk(&dir, &[ROTATED]);

        assert_eq!(own.keep_now(bundle(&[ROTATED]), Origin::Peer), Ok(true));
        assert_eq!(own.keep_now(bundle(&[ROTATED]), Origin::Peer), Ok(false));

        assert_eq!(own.bundle().as_deref(), Some(&bundle(&[ROTATED])));
        assert_eq!(
            RotationBundle::load(&dir.file("node.bundle")).unwrap(),
            Some(bundle(&[ROTATED]))
        );
    }

    #[test]
    fn a_bundle_from_the_file_is_kept_and_not_written() {
        let dir = TempDir::new("own-bundle-file");
        let own = on_disk(&dir, &[ROTATED]);

        assert_eq!(own.keep_now(bundle(&[ROTATED]), Origin::File), Ok(true));

        assert!(own.bundle().is_some());
        assert!(!dir.file("node.bundle").exists());
    }

    #[test]
    fn a_bundle_of_another_key_log_is_refused_and_an_older_one_is_passed_over() {
        let own = plain(&[ROTATED, SECOND]);

        assert_eq!(own.keep_now(bundle(&[ROTATED]), Origin::Peer), Ok(false));
        assert_eq!(own.keep_now(bundle(&[]), Origin::Peer), Ok(false));
        for other in [&[FORK][..], &[FORK, SECOND], &[ROTATED, SECOND, 103]] {
            assert_eq!(
                own.keep_now(bundle(other), Origin::Peer),
                Err(OTHER_LOG),
                "{other:?}"
            );
        }
        assert_eq!(
            own.keep_now(bundle_with(5, &[ROTATED, SECOND], &[]), Origin::Peer),
            Err(OTHER_LOG)
        );
        assert_eq!(own.bundle(), None);
        assert_eq!(
            Own::new(self::own(), None, None, Files::default())
                .keep_now(bundle(&[ROTATED]), Origin::Peer),
            Err(NO_PROOF)
        );
    }

    #[test]
    fn a_bundle_that_cannot_be_stored_is_not_kept() {
        let dir = TempDir::new("own-bundle-not-stored");
        let files = Files {
            bundle: Some(dir.file("absent").join("node.bundle")),
            ..Files::default()
        };
        let own = Own::new(own(), Some(at(&[ROTATED])), None, files);

        assert_eq!(
            own.keep_now(bundle(&[ROTATED]), Origin::Peer),
            Err(BUNDLE_NOT_STORED)
        );
        assert_eq!(own.bundle(), None);
    }

    #[tokio::test]
    async fn the_async_forms_do_the_same_work() {
        let own = Arc::new(plain(&[]));

        assert_eq!(own.adopt(at(&[ROTATED]), Origin::Peer).await, Ok(true));
        assert_eq!(own.keep(bundle(&[ROTATED]), Origin::Peer).await, Ok(true));
        assert_eq!(own.adopt(at(&[]), Origin::Peer).await, Err(PROOF_NOT_NEWER));
        assert_eq!(
            own.keep(bundle(&[FORK]), Origin::Peer).await,
            Err(OTHER_LOG)
        );

        assert_eq!(own.proof().as_deref(), Some(&at(&[ROTATED])));
        assert_eq!(own.bundle().as_deref(), Some(&bundle(&[ROTATED])));
    }
}
