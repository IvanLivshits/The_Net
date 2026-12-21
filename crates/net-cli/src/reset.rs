use std::{
    io::{BufRead, IsTerminal, stdin},
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow, bail};
use net_core::{
    DeviceProof, DeviceReset, Error, NodeId, Passphrase, PersonId, RevocationList, RootStore,
};

use crate::{
    cli::default_root_dir,
    context::{ask_failed, refuse},
    pair::{confirmed, unlocked},
    passphrase::unlock,
    phrase::root_store,
    proof::{beside, proof_path},
};

pub const NEEDS_TERMINAL: &str = "a reset needs your answer, and standard input is not a terminal. \
     Nothing was changed. Use `--yes` to reset without the question.";
pub const NOT_CONFIRMED: &str = "Nothing was changed.";
pub const HOLDS_ROOT_KEYS: &str = "This machine holds root keys. Giving it away would hand them over. \
     First move them to another device (`net root export`, then `net root import` there) \
     and remove the root directory. Nothing was changed.";
pub const ROOT_KEYS_STAY: &str = "The root keys stay on this machine.";
pub const REVOKE_QUESTION: &str = "Revoke the old key now? [y/N] ";

const CONFIRMATION: &str = "reset";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    Person(PersonId),
    NoProof,
    Unreadable,
}

pub fn owner(proof: &Path) -> Owner {
    match DeviceProof::load(proof) {
        Ok(proof) => Owner::Person(proof.cert().person_id()),
        Err(Error::ProofMissing { .. }) => Owner::NoProof,
        Err(_) => Owner::Unreadable,
    }
}

pub fn no_key(key: &Path) -> String {
    format!(
        "{} does not exist: this device has no node key, so there is nothing to reset.",
        key.display()
    )
}

pub fn question(owner: Owner) -> String {
    let what = match owner {
        Owner::Person(person) => {
            format!("This device forgets that it belongs to {person} and gets a new key.")
        }
        Owner::NoProof => "This device has no proof. It gets a new key.".to_string(),
        Owner::Unreadable => {
            "The proof of this device cannot be read. This device forgets it and gets a new key."
                .to_string()
        }
    };
    format!("{what}\nType \"{CONFIRMATION}\" to continue: ")
}

pub fn read_line(mut input: impl BufRead) -> Option<String> {
    let mut line = String::new();
    match input.read_line(&mut line) {
        Ok(read) if read > 0 => Some(line),
        _ => None,
    }
}

pub fn permitted(
    yes: bool,
    terminal: bool,
    ask: impl FnOnce() -> Option<String>,
) -> Result<(), &'static str> {
    typed(CONFIRMATION, NEEDS_TERMINAL, yes, terminal, ask)
}

pub fn typed(
    word: &str,
    needs_terminal: &'static str,
    yes: bool,
    terminal: bool,
    ask: impl FnOnce() -> Option<String>,
) -> Result<(), &'static str> {
    if yes {
        return Ok(());
    }
    if !terminal {
        return Err(needs_terminal);
    }
    match ask() {
        Some(line) if line.trim() == word => Ok(()),
        _ => Err(NOT_CONFIRMED),
    }
}

pub fn report(reset: &DeviceReset) -> String {
    let old = match reset.old_node() {
        Some(old) => old.to_string(),
        None => "unknown (the key file held no key)".to_string(),
    };
    format!("old key : {old}\nnew key : {}", reset.new_node())
}

pub fn forgot(owner: Owner) -> String {
    match owner {
        Owner::Person(person) => format!("This device no longer belongs to {person}."),
        Owner::NoProof => "This device had no proof.".to_string(),
        Owner::Unreadable => "This device had a proof that could not be read.".to_string(),
    }
}

pub struct Files<'a> {
    pub key: &'a Path,
    pub proof: &'a Path,
    pub root: &'a Path,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Moved {
    pub owner: Owner,
    pub reset: DeviceReset,
}

pub fn reset_for_join(
    files: &Files<'_>,
    ready: impl FnOnce() -> Result<()>,
    yes: bool,
    terminal: bool,
    ask: impl FnOnce(Owner) -> Option<String>,
) -> Result<Option<Moved>> {
    if files.root.try_exists()? {
        bail!(HOLDS_ROOT_KEYS);
    }
    ready()?;
    if !files.proof.try_exists()? {
        return Ok(None);
    }
    let owner = owner(files.proof);
    permitted(yes, terminal, || ask(owner)).map_err(|refusal| anyhow!(refusal))?;
    let reset = beside(files.key).reset_device()?;
    Ok(Some(Moved { owner, reset }))
}

pub fn previous_owner_hint(moved: &Moved) -> Option<String> {
    moved.reset.old_node().map(|old| {
        format!(
            "The previous owner now revokes the old key of this device, \
             on the machine that holds their root keys:\n  net device revoke {old}"
        )
    })
}

pub fn join_failed(reason: &anyhow::Error, moved: &Moved) -> String {
    let mut text = format!(
        "{reason:#}\nThis device is reset: it has a new key and no proof. \
         To try again, get a new invite and run:\n  net pair join <new invite>"
    );
    if let Some(hint) = previous_owner_hint(moved) {
        text.push('\n');
        text.push_str(&hint);
    }
    text
}

#[derive(Debug, PartialEq, Eq)]
pub enum OldKey {
    Revoked(RevocationList),
    NotRevoked { here: bool },
    Nothing,
}

pub fn offers_to_revoke(terminal: bool, yes: bool) -> bool {
    terminal && !yes
}

pub struct Asking<R, P> {
    pub interactive: bool,
    pub revoke: R,
    pub passphrase: P,
}

pub fn settle_old_key(
    store: &RootStore,
    owner: Owner,
    reset: &DeviceReset,
    asking: Asking<impl FnOnce() -> bool, impl FnOnce(&RootStore) -> Result<Option<Passphrase>>>,
) -> Result<OldKey> {
    let (Some(old), Owner::Person(person)) = (reset.old_node(), owner) else {
        return Ok(OldKey::Nothing);
    };
    let here = store
        .status()
        .is_ok_and(|status| *status.person_id() == person);
    if !(here && asking.interactive && (asking.revoke)()) {
        return Ok(OldKey::NotRevoked { here });
    }

    let passphrase = (asking.passphrase)(store)?;
    let list = store.revoke(old, reset.new_node(), passphrase.as_ref())?;
    Ok(OldKey::Revoked(list))
}

pub fn revoke_hint(old: NodeId, here: bool) -> String {
    let place = if here {
        "this machine holds your root keys. Revoke the old key here"
    } else {
        "revoke its old key on your root machine"
    };
    format!("If this device was yours, {place}:\n  net device revoke {old}")
}

pub fn revoked_here(old: NodeId, list: &RevocationList) -> String {
    format!(
        "The old key {} is revoked (list version {}).\n\
         This machine has no proof now. `net pair invite` issues a new one, \
         and then stores the list next to the new key.",
        old.short(),
        list.version()
    )
}

pub fn revoke_failed(old: NodeId, error: &anyhow::Error) -> String {
    format!(
        "The device is reset, but the old key is not revoked: {error:#}\n{}",
        revoke_hint(old, true)
    )
}

pub(crate) async fn device_reset(
    root_dir: Option<PathBuf>,
    key_file: PathBuf,
    yes: bool,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    tokio::task::spawn_blocking(move || reset_device(&dir, &key_file, yes)).await?
}

pub(crate) fn reset_device(dir: &Path, key_file: &Path, yes: bool) -> Result<()> {
    if !key_file.try_exists()? {
        bail!(no_key(key_file));
    }
    let proof_file = proof_path(key_file);
    let owner = owner(&proof_file);
    let terminal = stdin().is_terminal();
    permitted(yes, terminal, || {
        eprint!("{}", question(owner));
        read_line(stdin().lock())
    })
    .map_err(|refusal| anyhow!(refusal))?;

    let reset = beside(key_file).reset_device().map_err(refuse)?;
    println!("{}", report(&reset));
    eprintln!("{}", forgot(owner));
    if dir.try_exists()? {
        eprintln!("{ROOT_KEYS_STAY}");
    }

    let asking = Asking {
        interactive: offers_to_revoke(terminal, yes),
        revoke: || {
            eprint!("{REVOKE_QUESTION}");
            read_line(stdin().lock()).is_some_and(|line| confirmed(&line))
        },
        passphrase: |store: &RootStore| unlocked(store, || unlock().map_err(ask_failed)),
    };
    let settled = settle_old_key(&root_store(dir), owner, &reset, asking);
    match (settled, reset.old_node()) {
        (Ok(OldKey::Revoked(list)), Some(old)) => eprintln!("{}", revoked_here(old, &list)),
        (Ok(OldKey::NotRevoked { here }), Some(old)) => eprintln!("{}", revoke_hint(old, here)),
        (Err(error), Some(old)) => {
            let error = match error.downcast::<Error>() {
                Ok(error) => refuse(error),
                Err(error) => error,
            };
            bail!(revoke_failed(old, &error));
        }
        (Err(error), None) => return Err(error),
        (Ok(_), _) => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use anyhow::anyhow;
    use net_core::{DeviceRole, Identity, RootStore};

    use super::{
        Asking, Files, HOLDS_ROOT_KEYS, Moved, NEEDS_TERMINAL, NOT_CONFIRMED, OldKey, Owner,
        ROOT_KEYS_STAY, forgot, join_failed, no_key, offers_to_revoke, owner, permitted,
        previous_owner_hint, question, read_line, report, reset_for_join, revoke_failed,
        revoke_hint, revoked_here, settle_old_key,
    };
    use crate::{
        proof::{proof_path, revoked_path},
        testing::{OLD_PERSON, TempDir, plain_store},
    };

    fn asked(yes: bool, terminal: bool, typed: Option<&str>) -> (Result<(), &'static str>, bool) {
        let mut asked = false;
        let result = permitted(yes, terminal, || {
            asked = true;
            typed.map(str::to_string)
        });
        (result, asked)
    }

    #[test]
    fn only_the_word_reset_continues() {
        for typed in ["reset", "reset\n", "  reset \r\n"] {
            assert_eq!(asked(false, true, Some(typed)), (Ok(()), true), "{typed:?}");
        }
        for typed in [
            "",
            "\n",
            "y",
            "yes",
            "Reset",
            "RESET",
            "reset now",
            "re set",
        ] {
            assert_eq!(
                asked(false, true, Some(typed)),
                (Err(NOT_CONFIRMED), true),
                "{typed:?}"
            );
        }
        assert_eq!(asked(false, true, None), (Err(NOT_CONFIRMED), true));
    }

    #[test]
    fn yes_skips_the_question_and_no_terminal_refuses_without_it() {
        assert_eq!(asked(true, true, None), (Ok(()), false));
        assert_eq!(asked(true, false, None), (Ok(()), false));
        assert_eq!(
            asked(false, false, Some("reset")),
            (Err(NEEDS_TERMINAL), false)
        );
        assert!(NEEDS_TERMINAL.contains("`--yes`"));
        assert_eq!(NOT_CONFIRMED, "Nothing was changed.");
    }

    #[test]
    fn a_line_is_read_up_to_its_end_and_the_end_of_input_is_no_line() {
        assert_eq!(
            read_line(Cursor::new("reset\nmore\n")).as_deref(),
            Some("reset\n")
        );
        assert_eq!(read_line(Cursor::new("reset")).as_deref(), Some("reset"));
        assert_eq!(read_line(Cursor::new("\n")).as_deref(), Some("\n"));
        assert_eq!(read_line(Cursor::new("")), None);
    }

    #[test]
    fn the_question_names_the_person_or_says_that_there_is_no_proof() {
        let person = OLD_PERSON.parse().unwrap();

        assert_eq!(
            question(Owner::Person(person)),
            format!(
                "This device forgets that it belongs to {OLD_PERSON} and gets a new key.\n\
                 Type \"reset\" to continue: "
            )
        );
        assert_eq!(
            question(Owner::NoProof),
            "This device has no proof. It gets a new key.\nType \"reset\" to continue: "
        );
        assert_eq!(
            question(Owner::Unreadable),
            "The proof of this device cannot be read. This device forgets it and gets a new key.\n\
             Type \"reset\" to continue: "
        );
        assert_eq!(
            forgot(Owner::Person(person)),
            format!("This device no longer belongs to {OLD_PERSON}.")
        );
        assert_eq!(forgot(Owner::NoProof), "This device had no proof.");
        assert_eq!(
            forgot(Owner::Unreadable),
            "This device had a proof that could not be read."
        );
    }

    struct Machine {
        dir: TempDir,
        store: RootStore,
    }

    impl Machine {
        fn new() -> Self {
            let dir = TempDir::new("reset");
            std::fs::create_dir_all(dir.file("root")).unwrap();
            let root = TempDir::new("reset-root");
            plain_store(&root);
            for name in ["current.key", "inception.record"] {
                std::fs::copy(root.file(name), dir.file("root").join(name)).unwrap();
            }
            let store = RootStore::new(&dir.file("root"));
            Self { dir, store }
        }

        fn key(&self) -> std::path::PathBuf {
            self.dir.file("node.key")
        }

        fn pair(&self) -> net_core::NodeId {
            let identity = Identity::load_or_create(&self.key()).unwrap();
            let proof = self
                .store
                .issue_device(
                    identity.id(),
                    DeviceRole::Full,
                    "desktop".parse().unwrap(),
                    1_765_000_000,
                    None,
                )
                .unwrap();
            proof
                .install(&proof_path(&self.key()), &identity.id())
                .unwrap();
            identity.id()
        }

        fn reset(&self) -> (Owner, net_core::DeviceReset) {
            let owner = owner(&proof_path(&self.key()));
            let reset = Identity::reset(
                &self.key(),
                &proof_path(&self.key()),
                &revoked_path(&self.key()),
            )
            .unwrap();
            (owner, reset)
        }
    }

    fn asking(
        interactive: bool,
        revoke: bool,
    ) -> Asking<
        impl FnOnce() -> bool,
        impl FnOnce(&RootStore) -> anyhow::Result<Option<net_core::Passphrase>>,
    > {
        Asking {
            interactive,
            revoke: move || revoke,
            passphrase: |_: &RootStore| Ok(None),
        }
    }

    impl Machine {
        fn device() -> Self {
            let machine = Self::new();
            std::fs::rename(machine.dir.file("root"), machine.dir.file("issuer")).unwrap();
            Self {
                store: RootStore::new(&machine.dir.file("issuer")),
                dir: machine.dir,
            }
        }

        fn join(
            &self,
            yes: bool,
            terminal: bool,
            typed: Option<&str>,
        ) -> (anyhow::Result<Option<Moved>>, Option<Owner>) {
            let (key, proof, root) = (self.key(), proof_path(&self.key()), self.dir.file("root"));
            let files = Files {
                key: &key,
                proof: &proof,
                root: &root,
            };
            let mut asked = None;
            let result = reset_for_join(
                &files,
                || Ok(()),
                yes,
                terminal,
                |owner| {
                    asked = Some(owner);
                    typed.map(str::to_string)
                },
            );
            (result, asked)
        }

        fn join_that_is_not_ready(&self) -> (anyhow::Result<Option<Moved>>, bool) {
            let (key, proof, root) = (self.key(), proof_path(&self.key()), self.dir.file("root"));
            let files = Files {
                key: &key,
                proof: &proof,
                root: &root,
            };
            let mut asked = false;
            let not_ready = || Err(anyhow::anyhow!("not ready"));
            let result = reset_for_join(&files, not_ready, true, true, |_| {
                asked = true;
                Some("reset\n".to_string())
            });
            (result, asked)
        }

        fn id(&self) -> net_core::NodeId {
            Identity::load_or_create(&self.key()).unwrap().id()
        }
    }

    #[test]
    fn a_join_with_reset_asks_and_then_resets_a_device_that_has_a_proof() {
        let person = Owner::Person(OLD_PERSON.parse().unwrap());
        for (yes, terminal, typed, asks) in [
            (false, true, Some("reset\n"), true),
            (true, true, None, false),
            (true, false, None, false),
        ] {
            let machine = Machine::device();
            let old = machine.pair();
            std::fs::write(revoked_path(&machine.key()), b"a list").unwrap();

            let (result, asked) = machine.join(yes, terminal, typed);

            let moved = result.unwrap().unwrap();
            assert_eq!(asked, asks.then_some(person));
            assert_eq!(moved.owner, person);
            assert_eq!(moved.reset.old_node(), Some(old));
            assert_eq!(moved.reset.new_node(), machine.id());
            assert_ne!(machine.id(), old);
            assert!(!proof_path(&machine.key()).exists());
            assert!(!revoked_path(&machine.key()).exists());
        }
    }

    #[test]
    fn a_join_with_reset_that_cannot_go_on_asks_nothing_and_changes_nothing() {
        let machine = Machine::device();
        let old = machine.pair();

        let (result, asked) = machine.join_that_is_not_ready();

        assert_eq!(result.unwrap_err().to_string(), "not ready");
        assert!(!asked);
        assert_eq!(machine.id(), old);
        assert!(proof_path(&machine.key()).exists());
    }

    #[test]
    fn a_join_with_reset_that_is_not_confirmed_changes_nothing() {
        for (terminal, typed, refusal, asks) in [
            (true, Some("yes\n"), NOT_CONFIRMED, true),
            (true, None, NOT_CONFIRMED, true),
            (false, Some("reset\n"), NEEDS_TERMINAL, false),
        ] {
            let machine = Machine::device();
            let old = machine.pair();

            let (result, asked) = machine.join(false, terminal, typed);

            assert_eq!(result.unwrap_err().to_string(), refusal);
            assert_eq!(asked.is_some(), asks);
            assert_eq!(machine.id(), old);
            assert!(proof_path(&machine.key()).exists());
        }
    }

    #[test]
    fn a_join_with_reset_on_a_device_without_a_proof_asks_nothing_and_keeps_the_key() {
        let machine = Machine::device();
        let old = machine.id();

        let (result, asked) = machine.join(false, false, None);

        assert_eq!(result.unwrap(), None);
        assert_eq!(asked, None);
        assert_eq!(machine.id(), old);
    }

    #[test]
    fn a_join_with_reset_takes_a_proof_that_cannot_be_read() {
        let machine = Machine::device();
        let old = machine.id();
        std::fs::write(proof_path(&machine.key()), b"broken").unwrap();

        let (result, asked) = machine.join(false, true, Some("reset"));

        let moved = result.unwrap().unwrap();
        assert_eq!(asked, Some(Owner::Unreadable));
        assert_eq!(moved.owner, Owner::Unreadable);
        assert_eq!(moved.reset.old_node(), Some(old));
        assert!(!proof_path(&machine.key()).exists());
    }

    #[test]
    fn a_join_with_reset_refuses_a_machine_that_holds_root_keys() {
        for paired in [true, false] {
            let machine = Machine::new();
            let old = if paired { machine.pair() } else { machine.id() };

            let (result, asked) = machine.join(true, true, Some("reset"));

            assert_eq!(result.unwrap_err().to_string(), HOLDS_ROOT_KEYS);
            assert_eq!(asked, None);
            assert_eq!(machine.id(), old);
            assert_eq!(proof_path(&machine.key()).exists(), paired);
        }
        assert_eq!(
            HOLDS_ROOT_KEYS,
            "This machine holds root keys. Giving it away would hand them over. \
             First move them to another device (`net root export`, then `net root import` there) \
             and remove the root directory. Nothing was changed."
        );
        assert_eq!(ROOT_KEYS_STAY, "The root keys stay on this machine.");
    }

    #[test]
    fn the_texts_after_a_join_with_reset_name_the_old_key_and_the_next_command() {
        let machine = Machine::device();
        let old = machine.pair();
        let (result, _) = machine.join(true, false, None);
        let moved = result.unwrap().unwrap();
        let hint = format!(
            "The previous owner now revokes the old key of this device, \
             on the machine that holds their root keys:\n  net device revoke {old}"
        );

        assert_eq!(previous_owner_hint(&moved), Some(hint.clone()));
        assert_eq!(
            join_failed(&anyhow!("The digits did not match."), &moved),
            format!(
                "The digits did not match.\n\
                 This device is reset: it has a new key and no proof. \
                 To try again, get a new invite and run:\n  net pair join <new invite>\n{hint}"
            )
        );

        std::fs::write(machine.key(), b"broken").unwrap();
        std::fs::write(proof_path(&machine.key()), b"broken").unwrap();
        let (result, _) = machine.join(true, false, None);
        let unknown = result.unwrap().unwrap();
        assert_eq!(previous_owner_hint(&unknown), None);
        assert_eq!(
            join_failed(&anyhow!("No answer."), &unknown),
            "No answer.\nThis device is reset: it has a new key and no proof. \
             To try again, get a new invite and run:\n  net pair join <new invite>"
        );
    }

    #[test]
    fn the_revocation_is_offered_only_in_a_terminal_and_without_yes() {
        assert!(offers_to_revoke(true, false));
        assert!(!offers_to_revoke(true, true));
        assert!(!offers_to_revoke(false, false));
        assert!(!offers_to_revoke(false, true));
    }

    #[test]
    fn the_owner_is_the_person_of_the_proof_that_is_stored() {
        let machine = Machine::new();
        assert_eq!(owner(&proof_path(&machine.key())), Owner::NoProof);

        machine.pair();
        assert_eq!(
            owner(&proof_path(&machine.key())),
            Owner::Person(OLD_PERSON.parse().unwrap())
        );

        std::fs::write(proof_path(&machine.key()), b"broken").unwrap();
        assert_eq!(owner(&proof_path(&machine.key())), Owner::Unreadable);
    }

    #[test]
    fn the_root_machine_revokes_its_old_key_when_the_person_says_yes() {
        let machine = Machine::new();
        let old = machine.pair();
        let before = std::fs::read(machine.dir.file("root").join("current.key")).unwrap();
        let (owner, reset) = machine.reset();

        let settled = settle_old_key(&machine.store, owner, &reset, asking(true, true)).unwrap();

        let OldKey::Revoked(list) = settled else {
            panic!("{settled:?}");
        };
        assert_eq!(reset.old_node(), Some(old));
        assert_eq!(list.nodes(), [old]);
        assert_eq!(machine.store.revocation_list().unwrap(), Some(list));
        assert!(!revoked_path(&machine.key()).exists());
        assert!(!proof_path(&machine.key()).exists());
        assert_eq!(
            std::fs::read(machine.dir.file("root").join("current.key")).unwrap(),
            before
        );
        assert_eq!(machine.store.devices().unwrap().len(), 1);
    }

    #[test]
    fn the_old_key_is_not_revoked_without_a_yes_or_without_a_terminal() {
        for (interactive, revoke) in [(true, false), (false, true), (false, false)] {
            let machine = Machine::new();
            machine.pair();
            let (owner, reset) = machine.reset();

            let settled =
                settle_old_key(&machine.store, owner, &reset, asking(interactive, revoke)).unwrap();

            assert_eq!(settled, OldKey::NotRevoked { here: true });
            assert_eq!(machine.store.revocation_list().unwrap(), None);
        }
    }

    #[test]
    fn a_machine_without_the_root_keys_of_the_person_is_not_asked() {
        let machine = Machine::new();
        machine.pair();
        let (owner, reset) = machine.reset();
        let empty = TempDir::new("reset-no-root");
        let elsewhere = RootStore::new(&empty.file("root"));
        let never = Asking {
            interactive: true,
            revoke: || panic!("the question was asked"),
            passphrase: |_: &RootStore| panic!("the passphrase was asked"),
        };

        let settled = settle_old_key(&elsewhere, owner, &reset, never).unwrap();

        assert_eq!(settled, OldKey::NotRevoked { here: false });
    }

    #[test]
    fn a_device_without_a_proof_or_without_an_old_key_has_nothing_to_revoke() {
        let machine = Machine::new();
        Identity::load_or_create(&machine.key()).unwrap();
        let (owner, reset) = machine.reset();
        assert_eq!(owner, Owner::NoProof);

        let plain = settle_old_key(&machine.store, owner, &reset, asking(true, true)).unwrap();

        assert_eq!(plain, OldKey::Nothing);
        assert_eq!(machine.store.revocation_list().unwrap(), None);

        machine.pair();
        let person = Owner::Person(OLD_PERSON.parse().unwrap());
        std::fs::write(machine.key(), b"broken").unwrap();
        let (_, reset) = machine.reset();
        assert_eq!(reset.old_node(), None);
        let unknown = settle_old_key(&machine.store, person, &reset, asking(true, true)).unwrap();
        assert_eq!(unknown, OldKey::Nothing);
    }

    #[test]
    fn a_revocation_that_fails_is_reported_and_the_reset_stays() {
        let machine = Machine::new();
        let old = machine.pair();
        let (owner, reset) = machine.reset();
        let failing = Asking {
            interactive: true,
            revoke: || true,
            passphrase: |_: &RootStore| Err(anyhow!("wrong passphrase.")),
        };

        let error = settle_old_key(&machine.store, owner, &reset, failing).unwrap_err();

        assert_eq!(
            revoke_failed(old, &error),
            format!(
                "The device is reset, but the old key is not revoked: wrong passphrase.\n\
                 If this device was yours, this machine holds your root keys. Revoke the old key here:\n  \
                 net device revoke {old}"
            )
        );
        assert_eq!(machine.store.revocation_list().unwrap(), None);
        assert_eq!(
            Identity::load_or_create(&machine.key()).unwrap().id(),
            reset.new_node()
        );
    }

    #[test]
    fn the_texts_after_a_reset_name_the_keys_and_the_command() {
        let machine = Machine::new();
        let old = machine.pair();
        let (owner, reset) = machine.reset();

        assert_eq!(
            report(&reset),
            format!("old key : {old}\nnew key : {}", reset.new_node())
        );
        assert_eq!(
            revoke_hint(old, false),
            format!(
                "If this device was yours, revoke its old key on your root machine:\n  \
                 net device revoke {old}"
            )
        );
        let OldKey::Revoked(list) =
            settle_old_key(&machine.store, owner, &reset, asking(true, true)).unwrap()
        else {
            panic!("the old key was not revoked");
        };
        assert_eq!(
            revoked_here(old, &list),
            format!(
                "The old key {} is revoked (list version 1).\n\
                 This machine has no proof now. `net pair invite` issues a new one, \
                 and then stores the list next to the new key.",
                old.short()
            )
        );
        assert_eq!(
            no_key(&machine.dir.file("absent.key")),
            format!(
                "{} does not exist: this device has no node key, so there is nothing to reset.",
                machine.dir.file("absent.key").display()
            )
        );

        std::fs::write(machine.key(), b"broken").unwrap();
        let (_, broken) = machine.reset();
        assert_eq!(
            report(&broken),
            format!(
                "old key : unknown (the key file held no key)\nnew key : {}",
                broken.new_node()
            )
        );
    }
}
