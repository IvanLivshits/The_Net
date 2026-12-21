use std::{
    io::{IsTerminal, stdin},
    path::Path,
};

use anyhow::{Result, anyhow, bail};
use net_core::{
    DeviceCert, DeviceProof, Error, NodeId, RootMode, RootStore, RotationBundle, RotationReport,
};

use crate::{
    ask_failed,
    context::load_identity,
    devices::seeded_notice,
    output::proof_text,
    passphrase::{choose, unlock},
    phrase::{refuse_phrase, root_store},
    proof::{
        beside, drop_outdated_list, installed, proof_path, refresh_own, refuse_proof, seed_bundle,
        seed_list,
    },
    quorum::typed_phrase,
    refuse,
    reset::{read_line, typed},
    rotate,
};

pub const EXPLANATION: &str = "Your devices get new certificates. Until they catch up,\n\
     devices that miss this rotation are not accepted by this machine.";
pub const NEEDS_TERMINAL: &str = "a rotation needs your answer, and standard input is not a terminal. \
     Nothing was changed. Use `--yes` to rotate without the question.";
pub const PLAIN_KEYS: &str = "The root keys of this identity are not encrypted. The rotation encrypts them: choose a passphrase.";
pub const NO_BUNDLE: &str =
    "no rotation was made on this machine, so there is no new proof. See `net root rotate`.";
pub const PICKED_UP: &str =
    "A `net listen` that runs on this machine takes the new proof by itself in a few seconds.";
pub const LIST_REMOVED: &str = "The revocation list of this device was signed by the old root key and was removed.\n\
     The device takes the new list from another device of the person.";

const CONFIRMATION: &str = "rotate";
const UNNAMED: &str = "(no name)";

pub fn question() -> String {
    format!("{EXPLANATION}\nType \"{CONFIRMATION}\" to continue: ")
}

pub fn permitted(
    yes: bool,
    terminal: bool,
    ask: impl FnOnce() -> Option<String>,
) -> Result<(), &'static str> {
    typed(CONFIRMATION, NEEDS_TERMINAL, yes, terminal, ask)
}

pub fn no_next(dir: &Path) -> String {
    format!(
        "the next key is not on this device ({}), and a rotation needs it. Nothing was changed.\n\
         Bring `next.key` back from your backup with `net root import` in an empty directory.",
        dir.display()
    )
}

pub fn rotation_refusal(error: &Error) -> Option<String> {
    match error {
        Error::RotationInProgress { path } => Some(format!(
            "a rotation of the root key runs now ({} is locked). Nothing was changed. Try again when it ends.",
            path.display()
        )),
        Error::KeyLogFull => Some(
            "the key log holds 16 rotations and can hold no more. Nothing was changed.".to_string(),
        ),
        Error::InvalidBundleFile { path, reason } => Some(format!(
            "{} is not a valid rotation bundle: {reason}. Nothing was changed.",
            path.display()
        )),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnProof {
    Replaced,
    NoCertificate,
    NoProof,
}

fn shown(cert: &DeviceCert) -> &str {
    match cert.name().as_str() {
        "" => UNNAMED,
        name => name,
    }
}

fn certificates(count: usize) -> String {
    match count {
        1 => "1 device got a new certificate".to_string(),
        count => format!("{count} devices got a new certificate"),
    }
}

pub fn report_text(report: &RotationReport) -> String {
    format!(
        "Rotated to root key number {}. {}.",
        report.root_seq(),
        certificates(report.reissued())
    )
}

pub fn own_text(own: OwnProof, proof: &Path) -> String {
    match own {
        OwnProof::Replaced => format!(
            "The new proof of this machine is stored in {}\n{PICKED_UP}",
            proof.display()
        ),
        OwnProof::NoCertificate => "This machine is not in the registry, so it got no new certificate. \
             Its node keeps the old proof and does not accept the devices with a new one.\n\
             Run `net device reset` and then `net pair invite`: the invite command gives this machine a new proof."
            .to_string(),
        OwnProof::NoProof => "This machine has no device proof, so there was none to replace.".to_string(),
    }
}

pub const KEEP_NEXT: &str =
    "Make a new backup and keep it off this device: `net root export --out <FILE>`.";
pub const NEXT_IN_QUORUM: &str =
    "The next root key is not on this machine: your recovery phrase and your devices restore it.";

pub const NEXT_IN_PHRASE: &str =
    "The next root key is not on this machine: your recovery phrase gives it.";

pub fn next_steps(bundle: &RotationBundle, own: NodeId, mode: RootMode) -> String {
    let others: Vec<&DeviceCert> = bundle
        .certs()
        .iter()
        .filter(|cert| cert.node() != own)
        .collect();
    let mut text = format!(
        "A device that got its proof before the registry existed has no new certificate. Pair it again.\n{}",
        match mode {
            RootMode::Stored => KEEP_NEXT,
            RootMode::Phrase => NEXT_IN_PHRASE,
            RootMode::Quorum => NEXT_IN_QUORUM,
        }
    );
    if others.is_empty() {
        return text;
    }

    text.push_str(
        "\n\nThe other devices take their new proofs by themselves: the next time one of them\n\
         connects to this machine, or to a device that already has its new proof.\n\
         Run `net listen` here, or `net devices` to reach the devices that are online now.\n\
         To bring a device its new proof by hand: `net root bundle --for <NAME>`.\n\
         Devices with a new proof:",
    );
    for cert in others {
        text.push_str(&format!("\n  {}  {}", cert.node().short(), shown(cert)));
    }
    text
}

#[derive(Debug, PartialEq, Eq)]
pub enum NoDevice {
    Unknown(String),
    Ambiguous(String, Vec<NodeId>),
}

pub fn pick(wanted: &str, bundle: &RotationBundle) -> Result<NodeId, NoDevice> {
    let certs = bundle.certs();
    if let Ok(node) = wanted.parse::<NodeId>()
        && certs.iter().any(|cert| cert.node() == node)
    {
        return Ok(node);
    }
    let named: Vec<NodeId> = certs
        .iter()
        .filter(|cert| cert.name().as_str() == wanted)
        .map(|cert| cert.node())
        .collect();
    match named.as_slice() {
        [node] => Ok(*node),
        [] => Err(NoDevice::Unknown(wanted.to_string())),
        _ => Err(NoDevice::Ambiguous(wanted.to_string(), named)),
    }
}

pub fn no_device(reason: &NoDevice) -> String {
    match reason {
        NoDevice::Unknown(wanted) => format!(
            "the last rotation made no certificate for `{wanted}`. \
             A device that is revoked or that is not in the registry gets none. See `net devices`."
        ),
        NoDevice::Ambiguous(wanted, nodes) => {
            let mut text = format!(
                "{} devices have the name `{wanted}`. Give the full key of one:",
                nodes.len()
            );
            for node in nodes {
                text.push_str(&format!("\n  {node}"));
            }
            text
        }
    }
}

pub fn bundle_notice(proof: &DeviceProof, out: Option<&Path>) -> String {
    let hint = match out {
        Some(path) => format!(
            "Proof written to {}\n\
             Copy this file to the device and run `net device install --from-file <FILE>` there. It is public, not a secret.",
            path.display()
        ),
        None => "Copy the line that starts with `tnd_` to the device and run `net device install -` there. It is public, not a secret.\n\
                 The line is long. To get a file, use `--out <FILE>`."
            .to_string(),
    };
    format!("{}\n{hint}", proof_text(proof))
}

pub fn replaced_notice(proof: &DeviceProof, path: &Path, list_removed: bool) -> String {
    let mut text = format!(
        "{}\nThe proof in {} was replaced: it follows a rotation of the root key (number {}).",
        proof_text(proof),
        path.display(),
        proof.log().root_seq()
    );
    if list_removed {
        text.push('\n');
        text.push_str(LIST_REMOVED);
    }
    text.push('\n');
    text.push_str(PICKED_UP);
    text
}

pub fn caught_up(path: &Path) -> String {
    format!(
        "The root key was rotated. The new proof of this machine is now in {}",
        path.display()
    )
}

pub fn not_caught_up(error: &anyhow::Error) -> String {
    format!(
        "warning: the root directory could not be checked for a new proof of this machine: {error:#}"
    )
}

pub(crate) fn rotate(
    dir: &Path,
    key_file: &Path,
    issued_at: u64,
    yes: bool,
    mode: RootMode,
) -> Result<()> {
    let store = root_store(dir);
    let status = store.status().map_err(refuse)?;
    if mode == RootMode::Stored && !status.next_on_device() {
        bail!(no_next(dir));
    }
    rotate::permitted(yes, stdin().is_terminal(), || {
        eprint!("{}", rotate::question());
        read_line(stdin().lock())
    })
    .map_err(|refusal| anyhow!(refusal))?;

    let passphrase = if status.encrypted() {
        unlock().map_err(ask_failed)?
    } else {
        eprintln!("{PLAIN_KEYS}");
        choose().map_err(ask_failed)?
    };
    let own = load_identity(key_file)?.id();
    let report = match mode {
        RootMode::Phrase => {
            let phrase = typed_phrase()?;
            store
                .phrase_rotate(own, issued_at, &passphrase, &phrase)
                .map_err(refuse_phrase)?
        }
        _ => store
            .rotate(own, issued_at, &passphrase)
            .map_err(|error| match error {
                Error::NextNotOnDevice { dir } => anyhow!(no_next(&dir)),
                error => refuse(error),
            })?,
    };
    after_rotation(&store, key_file, own, &report)
}

pub(crate) fn after_rotation(
    store: &RootStore,
    key_file: &Path,
    own: NodeId,
    report: &RotationReport,
) -> Result<()> {
    println!("{}", report_text(report));

    let path = std::path::absolute(proof_path(key_file))?;
    let replaced = refresh_own(store, key_file, own).map_err(refuse_proof)?;
    let own_proof = match (replaced, installed(&path, Some(own))?) {
        (true, _) => OwnProof::Replaced,
        (false, Some(_)) => OwnProof::NoCertificate,
        (false, None) => OwnProof::NoProof,
    };
    if replaced {
        drop_outdated_list(key_file, &DeviceProof::load(&path).map_err(refuse_proof)?)?;
        if let Some(list) = seed_list(store, key_file, own)? {
            eprintln!("{}", seeded_notice(&list));
        }
        seed_bundle(store, key_file, own).map_err(refuse)?;
        beside(key_file).seed_relays(store, own).map_err(refuse)?;
    }
    eprintln!("{}", own_text(own_proof, &path));
    if let Some(bundle) = store.rotation_bundle().map_err(refuse)? {
        let mode = store.mode().map_err(refuse)?;
        eprintln!("{}", next_steps(&bundle, own, mode));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use net_core::{
        DeviceActions, DeviceRole, Error, Identity, NodeId, RootMode, RootStore, RotationBundle,
    };

    use super::{
        EXPLANATION, LIST_REMOVED, NEEDS_TERMINAL, NoDevice, OwnProof, PICKED_UP, bundle_notice,
        caught_up, next_steps, no_device, no_next, not_caught_up, own_text, permitted, pick,
        question, replaced_notice, report_text, rotation_refusal,
    };
    use crate::{
        reset::NOT_CONFIRMED,
        testing::{TempDir, rotated, store_with_next},
    };

    struct Rotated {
        _dir: TempDir,
        store: RootStore,
        own: NodeId,
        phone: NodeId,
        twins: [NodeId; 2],
    }

    fn issue(store: &RootStore, role: DeviceRole, name: &str) -> NodeId {
        let node = Identity::generate().id();
        store
            .issue_device(node, role, name.parse().unwrap(), 1_765_000_000, None)
            .unwrap();
        node
    }

    fn rotated_store(devices: bool) -> Rotated {
        let dir = TempDir::new("rotate-texts");
        let store = store_with_next(&dir);
        let own = issue(&store, DeviceRole::Full, "desk");
        let (phone, twins) = if devices {
            (
                issue(&store, DeviceRole::Limited(DeviceActions::none()), "phone"),
                [
                    issue(&store, DeviceRole::Full, "tablet"),
                    issue(&store, DeviceRole::Full, "tablet"),
                ],
            )
        } else {
            (own, [own, own])
        };
        Rotated {
            _dir: dir,
            store,
            own,
            phone,
            twins,
        }
    }

    fn bundle(machine: &Rotated) -> RotationBundle {
        machine.store.rotation_bundle().unwrap().unwrap()
    }

    #[test]
    fn the_question_explains_the_rotation_in_two_lines_and_asks_for_the_word() {
        assert_eq!(
            EXPLANATION,
            "Your devices get new certificates. Until they catch up,\n\
             devices that miss this rotation are not accepted by this machine."
        );
        assert_eq!(
            question(),
            format!("{EXPLANATION}\nType \"rotate\" to continue: ")
        );
    }

    #[test]
    fn only_the_word_rotate_or_yes_continues_and_no_terminal_refuses() {
        let asked = |yes, terminal, typed: Option<&str>| {
            let mut asked = false;
            let result = permitted(yes, terminal, || {
                asked = true;
                typed.map(str::to_string)
            });
            (result, asked)
        };

        assert_eq!(asked(false, true, Some("rotate\n")), (Ok(()), true));
        assert_eq!(asked(false, true, Some("  rotate  \n")), (Ok(()), true));
        for typed in [
            Some("reset\n"),
            Some("y\n"),
            Some("\n"),
            Some("Rotate\n"),
            None,
        ] {
            assert_eq!(asked(false, true, typed), (Err(NOT_CONFIRMED), true));
        }
        assert_eq!(asked(true, true, None), (Ok(()), false));
        assert_eq!(asked(true, false, None), (Ok(()), false));
        assert_eq!(
            asked(false, false, Some("rotate\n")),
            (Err(NEEDS_TERMINAL), false)
        );
        assert_eq!(
            NEEDS_TERMINAL,
            "a rotation needs your answer, and standard input is not a terminal. \
             Nothing was changed. Use `--yes` to rotate without the question."
        );
    }

    #[test]
    fn the_report_names_the_number_of_the_key_and_counts_the_certificates() {
        let machine = rotated_store(true);
        let report = rotated(&machine.store, machine.own);
        assert_eq!(
            report_text(&report),
            "Rotated to root key number 1. 4 devices got a new certificate."
        );

        let alone = rotated_store(false);
        rotated(&alone.store, alone.own);
        let report = rotated(&alone.store, alone.own);
        assert_eq!(
            report_text(&report),
            "Rotated to root key number 2. 1 device got a new certificate."
        );
    }

    #[test]
    fn the_text_about_the_own_proof_says_what_happened_to_it() {
        let path = Path::new("/h/node.proof");

        assert_eq!(
            own_text(OwnProof::Replaced, path),
            "The new proof of this machine is stored in /h/node.proof\n\
             A `net listen` that runs on this machine takes the new proof by itself in a few seconds."
        );
        assert_eq!(
            own_text(OwnProof::NoCertificate, path),
            "This machine is not in the registry, so it got no new certificate. \
             Its node keeps the old proof and does not accept the devices with a new one.\n\
             Run `net device reset` and then `net pair invite`: the invite command gives this machine a new proof."
        );
        assert_eq!(
            own_text(OwnProof::NoProof, path),
            "This machine has no device proof, so there was none to replace."
        );
    }

    #[test]
    fn the_next_steps_list_the_other_devices_and_say_how_they_catch_up() {
        let machine = rotated_store(true);
        rotated(&machine.store, machine.own);

        let text = next_steps(&bundle(&machine), machine.own, RootMode::Stored);

        assert_eq!(
            text,
            format!(
                "A device that got its proof before the registry existed has no new certificate. Pair it again.\n\
                 Make a new backup and keep it off this device: `net root export --out <FILE>`.\n\
                 \n\
                 The other devices take their new proofs by themselves: the next time one of them\n\
                 connects to this machine, or to a device that already has its new proof.\n\
                 Run `net listen` here, or `net devices` to reach the devices that are online now.\n\
                 To bring a device its new proof by hand: `net root bundle --for <NAME>`.\n\
                 Devices with a new proof:\n\
                 \x20 {}  phone\n\
                 \x20 {}  tablet\n\
                 \x20 {}  tablet",
                machine.phone.short(),
                machine.twins[0].short(),
                machine.twins[1].short()
            )
        );
    }

    #[test]
    fn the_next_steps_without_other_devices_name_no_command_for_them() {
        let machine = rotated_store(false);
        rotated(&machine.store, machine.own);

        assert_eq!(
            next_steps(&bundle(&machine), machine.own, RootMode::Stored),
            "A device that got its proof before the registry existed has no new certificate. Pair it again.\n\
             Make a new backup and keep it off this device: `net root export --out <FILE>`."
        );
        assert_eq!(
            next_steps(&bundle(&machine), machine.own, RootMode::Quorum),
            "A device that got its proof before the registry existed has no new certificate. Pair it again.\n\
             The next root key is not on this machine: your recovery phrase and your devices restore it."
        );
        let other = Identity::generate().id();
        assert!(
            next_steps(&bundle(&machine), other, RootMode::Phrase).ends_with(&format!(
                "Devices with a new proof:\n  {}  desk",
                machine.own.short()
            ))
        );
    }

    #[test]
    fn a_device_is_picked_by_its_name_or_by_its_full_key() {
        let machine = rotated_store(true);
        rotated(&machine.store, machine.own);
        let bundle = bundle(&machine);

        assert_eq!(pick("phone", &bundle), Ok(machine.phone));
        assert_eq!(pick("desk", &bundle), Ok(machine.own));
        assert_eq!(
            pick(&machine.twins[1].to_string(), &bundle),
            Ok(machine.twins[1])
        );
        assert_eq!(
            pick("tablet", &bundle),
            Err(NoDevice::Ambiguous(
                "tablet".to_string(),
                machine.twins.to_vec()
            ))
        );
        assert_eq!(
            pick("Phone", &bundle),
            Err(NoDevice::Unknown("Phone".to_string()))
        );
        let stranger = Identity::generate().id().to_string();
        assert_eq!(
            pick(&stranger, &bundle),
            Err(NoDevice::Unknown(stranger.clone()))
        );
        assert_eq!(
            pick(&machine.phone.short(), &bundle),
            Err(NoDevice::Unknown(machine.phone.short()))
        );
    }

    #[test]
    fn a_device_that_is_not_picked_is_explained() {
        let nodes = [Identity::generate().id(), Identity::generate().id()];

        assert_eq!(
            no_device(&NoDevice::Unknown("phone".to_string())),
            "the last rotation made no certificate for `phone`. \
             A device that is revoked or that is not in the registry gets none. See `net devices`."
        );
        assert_eq!(
            no_device(&NoDevice::Ambiguous("tablet".to_string(), nodes.to_vec())),
            format!(
                "2 devices have the name `tablet`. Give the full key of one:\n  {}\n  {}",
                nodes[0], nodes[1]
            )
        );
    }

    #[test]
    fn the_notices_about_a_new_proof_describe_it_and_say_what_to_do() {
        let machine = rotated_store(true);
        rotated(&machine.store, machine.own);
        let proof = bundle(&machine).proof_for(machine.phone).unwrap();
        let described = format!(
            "person : {}\ndevice : {}\nrole   : limited\nname   : phone",
            proof.cert().person_id(),
            machine.phone.short()
        );

        assert_eq!(
            bundle_notice(&proof, Some(Path::new("/tmp/phone.proof"))),
            format!(
                "{described}\nProof written to /tmp/phone.proof\n\
                 Copy this file to the device and run `net device install --from-file <FILE>` there. It is public, not a secret."
            )
        );
        assert_eq!(
            bundle_notice(&proof, None),
            format!(
                "{described}\nCopy the line that starts with `tnd_` to the device and run `net device install -` there. It is public, not a secret.\n\
                 The line is long. To get a file, use `--out <FILE>`."
            )
        );
        let replaced = format!(
            "{described}\nThe proof in /h/node.proof was replaced: it follows a rotation of the root key (number 1)."
        );
        assert_eq!(
            replaced_notice(&proof, Path::new("/h/node.proof"), false),
            format!("{replaced}\n{PICKED_UP}")
        );
        assert_eq!(
            replaced_notice(&proof, Path::new("/h/node.proof"), true),
            format!("{replaced}\n{LIST_REMOVED}\n{PICKED_UP}")
        );
        assert_eq!(
            LIST_REMOVED,
            "The revocation list of this device was signed by the old root key and was removed.\n\
             The device takes the new list from another device of the person."
        );
    }

    #[test]
    fn the_refusals_of_a_rotation_are_plain_texts() {
        assert_eq!(
            no_next(Path::new("/h/root")),
            "the next key is not on this device (/h/root), and a rotation needs it. Nothing was changed.\n\
             Bring `next.key` back from your backup with `net root import` in an empty directory."
        );
        assert_eq!(
            rotation_refusal(&Error::RotationInProgress {
                path: "/h/root/rotation.lock".into()
            })
            .unwrap(),
            "a rotation of the root key runs now (/h/root/rotation.lock is locked). Nothing was changed. Try again when it ends."
        );
        assert_eq!(
            rotation_refusal(&Error::KeyLogFull).unwrap(),
            "the key log holds 16 rotations and can hold no more. Nothing was changed."
        );
        assert_eq!(
            rotation_refusal(&Error::InvalidBundleFile {
                path: "/h/root/rotation.bundle".into(),
                reason: "the bytes end too early"
            })
            .unwrap(),
            "/h/root/rotation.bundle is not a valid rotation bundle: the bytes end too early. Nothing was changed."
        );
        assert_eq!(rotation_refusal(&Error::WrongPassphrase), None);
    }

    #[test]
    fn catching_up_is_reported_in_one_line() {
        assert_eq!(
            caught_up(Path::new("/h/node.proof")),
            "The root key was rotated. The new proof of this machine is now in /h/node.proof"
        );
        assert_eq!(
            not_caught_up(&anyhow::anyhow!("the file is broken")),
            "warning: the root directory could not be checked for a new proof of this machine: the file is broken"
        );
    }
}
