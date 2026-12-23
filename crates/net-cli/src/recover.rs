use std::{
    fmt::Display,
    io::{IsTerminal, stdin},
    path::Path,
    time::SystemTime,
};

use anyhow::{Result, anyhow, bail};
use net_core::{
    DeviceName, Error, Invite, IssuedDevice, NetEvent, Node, NodeId, PairFailure, RecoveryKit,
    RootMode, RotationReport,
};
use zeroize::Zeroizing;

use crate::{
    clock::seconds_since_epoch,
    context::{
        NodeArgs, ask_failed, bind_for, load_identity, own_files, refuse, refuse_pair, vacant,
    },
    devices::grid,
    output::relay_addresses_not_kept,
    pair::{self, ROOT_FALLBACK, confirmed, deadline, host_name, stdin_lines},
    pair_output::{CLOCK, spaced},
    passphrase::choose,
    phrase::root_store,
    proof::{beside, installed, proof_path, refuse_proof, require_reach},
    quorum::typed_phrase,
    relay::announce,
    reset::read_line,
    rotate::NO_BUNDLE,
};

pub const WAITING: &str = "Waiting for the new machine. Stop with Ctrl-C.";
pub const QUESTION: &str = "Do the 6 digits match the new machine? It gets the key log, \
                            the list of your devices and the recovery share of this device. [y/N] ";
pub const HELPED: &str = "This device gave its help. Finish the recovery on the new machine.";
pub const NOT_HELPED: &str = "Nothing was given.";
pub const NO_OUTCOME: &str = "the node did not report the result of the help.";
pub const TOO_LATE: &str = "\nThe invite ended before you answered.";
pub const KEEP_NEEDS_TERMINAL: &str = "the recovery asks which devices stay yours, and standard input is not a terminal. \
     Run it in a terminal, or pass --keep-all to keep every device of the list. Nothing was written.";
pub const HAS_PROOF: &str = "This machine already has a device proof, so it does not recover an identity. \
     See the proof with `net device show`. Nothing was written.";
pub const DROP_QUESTION: &str = "Drop the machine that you lost and every device that you do not hold any more.\n\
     A dropped device is revoked. A device that is missing here pairs again later.\n\
     Devices to drop, by name or id, separated by commas [Enter: none]: ";
pub const NOT_CONFIRMED: &str = "Not confirmed. Nothing was written.";
pub const AFTER: &str = "This machine now holds the root key and is a device of yours.\n\
     Run `net listen` here: each device takes its new certificate when it meets this machine \
     or a device that already has it.\n\
     The machine that you lost holds an old root key: your devices refuse it after they take the new certificates.";

pub fn help_hint(root_seq: u32) -> String {
    format!(
        "On the new machine run: net root recover <invite>\n\
         The invite is a secret for one use and 10 minutes.\n\
         This device knows root key number {root_seq}. If another device of yours shows a higher number, \
         use that device: help from the device that you used most recently."
    )
}

pub fn request_text(peer: NodeId, code: impl Display) -> String {
    format!(
        "\nA machine asks for help with a recovery of your identity:\n\
         machine : {}\n\
         digits  : {}",
        peer.short(),
        spaced(code)
    )
}

pub fn code_notice(helper: NodeId, code: impl Display) -> String {
    format!(
        "Check that the device {} shows: {}\n\
         Then approve this machine there. Waiting.",
        helper.short(),
        spaced(code)
    )
}

pub fn kit_line(kit: &RecoveryKit) -> String {
    let share = if kit.has_share() {
        "with its recovery share"
    } else {
        "no recovery share"
    };
    format!(
        "{} helped: root key number {}, {share}.",
        kit.helper().short(),
        kit.root_seq()
    )
}

pub fn help_refusal(reason: PairFailure) -> String {
    match reason {
        PairFailure::WrongSecret => {
            "Someone used a wrong invite. The invite is cancelled; run net device help-recover again."
                .to_string()
        }
        PairFailure::BadRequest => {
            "The invite was used for something else than a recovery. The invite is cancelled."
                .to_string()
        }
        PairFailure::Expired => "No machine used the invite in 10 minutes.".to_string(),
        PairFailure::Rejected => NOT_HELPED.to_string(),
        PairFailure::AlreadyHosting => {
            "This device already hosts an invite. Use that one, or stop it first.".to_string()
        }
        PairFailure::NoOwnProof => {
            "This device has no device proof, so it cannot help with a recovery.".to_string()
        }
        other => format!("{NOT_HELPED} {other}."),
    }
}

pub fn ask_refusal(error: &Error) -> Option<String> {
    let text = match error {
        Error::PairRefused(PairFailure::WrongSecret) => {
            "The device did not accept the invite: its secret is wrong. That invite is now cancelled. \
             Run `net device help-recover` on the device again."
        }
        Error::PairRefused(PairFailure::BadRequest) => {
            "This invite is not for a recovery, and it is now cancelled. \
             `net device help-recover` on a device of yours prints the invite that is needed."
        }
        Error::PairRefused(PairFailure::Rejected) => {
            "The person on the device did not approve this machine."
        }
        Error::PairRefused(PairFailure::Ended) => {
            "The invite ended before the person on the device answered."
        }
        Error::PairRefused(PairFailure::NoInvite) | Error::PairFailed(PairFailure::NotWaiting) => {
            "The device does not wait for a recovery. The invite was used, is cancelled or is \
             older than 10 minutes. Run `net device help-recover` on the device again."
        }
        Error::PairFailed(PairFailure::NoConnection) => {
            "The device cannot be reached. Check that `net device help-recover` still runs there \
             and that both machines are online."
        }
        Error::PairFailed(PairFailure::HasProof) => HAS_PROOF,
        Error::InviteChecksum => {
            "an invite has a mistyped character. Check it against the device that printed it."
        }
        Error::InvalidInvite => {
            "this is not an invite. An invite starts with `tni_`; \
             `net device help-recover` on a device of yours prints it."
        }
        _ => return None,
    };
    Some(format!("{text}\nNothing was written."))
}

pub fn recover_refusal(error: &Error) -> Option<String> {
    match error {
        Error::RecoveryWithoutShare => Some(
            "the recovery phrase does not give the next root key. Nothing was written.\n\
             There are two possible causes:\n\
             - the phrase is wrong;\n\
             - the identity is in quorum mode, and the device that helped holds no recovery share. \
             Then run `net device help-recover` on another device of yours and use its invite."
                .to_string(),
        ),
        Error::RecoveryMismatch | Error::SharesDoNotCombine(_) => Some(
            "the recovery phrase and the shares of the devices do not give the next root key. \
             Nothing was written."
                .to_string(),
        ),
        Error::TooFewShares { have, need } => Some(format!(
            "{have} of the {need} devices that are needed gave their share. Nothing was written.\n\
             Run `net device help-recover` on each of {need} devices of yours \
             and give all the invites to one `net root recover`."
        )),
        Error::InvalidRecovery(reason) => Some(format!(
            "the recovery is not possible: {reason}. Nothing was written."
        )),
        Error::KeyLogFull => Some(
            "the key log of this identity is full, so its root key cannot rotate. Nothing was written."
                .to_string(),
        ),
        _ => ask_refusal(error),
    }
}

pub fn candidates_table(candidates: &[IssuedDevice]) -> String {
    let head = ["NAME", "ID", "ROLE"].map(str::to_string).to_vec();
    let rows = candidates.iter().map(|device| {
        vec![
            device.name().to_string(),
            device.node().short(),
            device.role().to_string(),
        ]
    });
    format!(
        "These devices can stay yours:\n{}",
        grid(std::iter::once(head).chain(rows).collect())
    )
}

pub struct Candidate {
    pub name: String,
    pub node: NodeId,
}

pub fn candidates(devices: &[IssuedDevice]) -> Vec<Candidate> {
    devices
        .iter()
        .map(|device| Candidate {
            name: device.name().to_string(),
            node: device.node(),
        })
        .collect()
}

pub fn kept(candidates: &[Candidate], line: &str) -> Result<Vec<NodeId>, String> {
    let mut dropped = Vec::new();
    for wanted in line
        .split(',')
        .map(str::trim)
        .filter(|text| !text.is_empty())
    {
        let by_id: Vec<NodeId> = candidates
            .iter()
            .filter(|candidate| candidate.node.short() == wanted)
            .map(|candidate| candidate.node)
            .collect();
        let found = if by_id.is_empty() {
            candidates
                .iter()
                .filter(|candidate| candidate.name == wanted)
                .map(|candidate| candidate.node)
                .collect()
        } else {
            by_id
        };
        match found[..] {
            [node] => dropped.push(node),
            [] => {
                return Err(format!(
                    "no device of the list is \"{wanted}\". Nothing was written."
                ));
            }
            _ => {
                return Err(format!(
                    "more than one device of the list has the name \"{wanted}\": use the id. \
                     Nothing was written."
                ));
            }
        }
    }
    Ok(candidates
        .iter()
        .map(|candidate| candidate.node)
        .filter(|node| !dropped.contains(node))
        .collect())
}

pub fn confirm_question(keep: usize, dropped: usize) -> String {
    format!("Recover the identity, keep {keep} devices and revoke {dropped}? [y/N] ")
}

pub fn recovered_notice(
    report: &RotationReport,
    before: RootMode,
    after: RootMode,
    dir: &Path,
) -> String {
    let mode = match (before, after) {
        (RootMode::Quorum, RootMode::Quorum) => {
            "The identity stays in quorum mode with the same phrase. \
             `net listen` gives each device its new recovery share."
        }
        (RootMode::Quorum, _) => {
            "Too few devices stay for a quorum: the identity is now in phrase mode with the same phrase. \
             `net root quorum start` moves it back when you have more devices."
        }
        _ => "The identity stays in phrase mode with the same phrase.",
    };
    format!(
        "Identity recovered into {}.\n\
         root key number : {}\n\
         certificates    : {}\n\
         {mode}\n{AFTER}",
        dir.display(),
        report.root_seq(),
        report.reissued()
    )
}

pub(crate) async fn help_recover(node: &Node) -> Result<&'static str> {
    let mut events = node.events();
    let until = deadline(tokio::time::Instant::now());
    node.own_relay_ready().await;
    let mut hosting = node.host_recovery().map_err(|error| match error {
        Error::PairFailed(reason) => anyhow!(help_refusal(reason)),
        other => other.into(),
    })?;
    if hosting.invite().is_local_only() {
        eprintln!("{}", Invite::LOCAL_ONLY);
    }
    announce(node, hosting.invite()).await?;
    println!("{}", *hosting.invite().to_text());
    eprintln!(
        "{}
{}",
        help_hint(hosting.root_seq()),
        WAITING
    );

    let mut lines = stdin_lines();
    let request = hosting
        .request()
        .await
        .map_err(|reason| anyhow!(help_refusal(reason)))?;
    let peer = request.peer();
    if stdin().is_terminal() {
        while lines.try_recv().is_ok() {}
    }
    eprintln!("{}", request_text(peer, request.code()));
    eprint!("{}", QUESTION);
    match tokio::time::timeout_at(until, lines.recv()).await {
        Ok(Some(line)) if confirmed(&line) => request.approve(),
        Ok(_) => request.reject(),
        Err(_) => {
            eprintln!("{}", TOO_LATE);
            request.reject();
        }
    }
    loop {
        let waiting = tokio::time::timeout(pair::OUTCOME_TIMEOUT, events.next());
        match waiting.await {
            Ok(Some(NetEvent::RecoveryHelped { peer: helped })) if helped == peer => {
                return Ok(HELPED);
            }
            Ok(Some(NetEvent::PairFailed {
                peer: failed,
                reason,
            })) if failed == peer => bail!(help_refusal(reason)),
            Ok(Some(_)) => {}
            _ => bail!(NO_OUTCOME),
        }
    }
}

pub(crate) fn refuse_recover(error: Error) -> anyhow::Error {
    match recover_refusal(&error) {
        Some(text) => anyhow!(text),
        None => refuse_pair(error),
    }
}

pub(crate) async fn root_recover(
    args: NodeArgs,
    texts: Vec<Zeroizing<String>>,
    name: Option<DeviceName>,
    keep_all: bool,
) -> Result<()> {
    let dir = std::path::absolute(&args.root_dir)?;
    let path = std::path::absolute(proof_path(&args.key_file))?;
    let key = args.key_file.clone();
    let (root, target) = (dir.clone(), path.clone());
    let (invites, name) = tokio::task::spawn_blocking(move || {
        if !keep_all && !stdin().is_terminal() {
            bail!(KEEP_NEEDS_TERMINAL);
        }
        vacant(&root_store(&root), &root)?;
        let invites = texts
            .iter()
            .map(|text| Invite::parse(text).map_err(refuse_recover))
            .collect::<Result<Vec<Invite>>>()?;
        if !key.try_exists()? {
            require_reach(&key, &invites)?;
        }
        let identity = load_identity(&key)?;
        if installed(&target, Some(identity.id()))?.is_some() {
            bail!(HAS_PROOF);
        }
        require_reach(&key, &invites)?;
        let name = match name {
            Some(name) => name,
            None => host_name(ROOT_FALLBACK)?,
        };
        Ok((invites, name))
    })
    .await??;

    let node = bind_for(args.clone(), &invites).await?;
    let own = node.id();
    let mut kits = Vec::with_capacity(invites.len());
    for invite in &invites {
        let helper = invite.root();
        let asked = node
            .recover(invite, |code| {
                eprintln!("{}", code_notice(helper, code));
            })
            .await;
        match asked {
            Ok(kit) => {
                eprintln!("{}", kit_line(&kit));
                kits.push(kit);
            }
            Err(error) => {
                node.close().await;
                return Err(refuse_recover(error));
            }
        }
    }
    node.close().await;
    drop(invites);

    let issued_at = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let key = args.key_file;
    tokio::task::spawn_blocking(move || {
        recover_here(&dir, &key, &path, own, kits, name, keep_all, issued_at)
    })
    .await?
}

#[expect(
    clippy::too_many_arguments,
    reason = "the whole input of one recovery on a new machine: three paths, the node key, the kits, the name, the choice to keep all devices and the time"
)]
pub(crate) fn recover_here(
    dir: &Path,
    key_file: &Path,
    path: &Path,
    own: NodeId,
    kits: Vec<RecoveryKit>,
    name: DeviceName,
    keep_all: bool,
    issued_at: u64,
) -> Result<()> {
    let store = root_store(dir);
    let phrase = typed_phrase()?;
    let plan = store
        .recovery_plan(kits, own, &phrase)
        .map_err(refuse_recover)?;
    drop(phrase);

    eprintln!("{}", candidates_table(plan.candidates()));
    let found = candidates(plan.candidates());
    let keep = if keep_all {
        found.iter().map(|candidate| candidate.node).collect()
    } else {
        eprint!("{DROP_QUESTION}");
        let line = read_line(stdin().lock()).unwrap_or_default();
        let keep = kept(&found, &line).map_err(|refusal| anyhow!(refusal))?;
        eprint!("{}", confirm_question(keep.len(), found.len() - keep.len()));
        if !read_line(stdin().lock()).is_some_and(|line| confirmed(&line)) {
            bail!(NOT_CONFIRMED);
        }
        keep
    };

    let passphrase = choose().map_err(ask_failed)?;
    let before = plan.mode();
    let records = plan.address_records().to_vec();
    let report = store
        .recover(plan, &keep, name, issued_at, &passphrase)
        .map_err(refuse_recover)?;

    let bundle = store.rotation_bundle().map_err(refuse)?;
    let proof = bundle
        .and_then(|bundle| bundle.proof_for(own))
        .ok_or_else(|| anyhow!(NO_BUNDLE))?;
    proof.install(path, &own).map_err(refuse_proof)?;
    own_files(dir, key_file, own);
    if let Err(error) = beside(key_file).keep_records(&records) {
        eprintln!("{}", relay_addresses_not_kept(&error));
    }
    let after = store.mode().map_err(refuse)?;
    eprintln!("{}", recovered_notice(&report, before, after, dir));
    Ok(())
}

#[cfg(test)]
mod tests {
    use net_core::{Error, Identity, NodeId, PairFailure};

    use super::{
        Candidate, HAS_PROOF, ask_refusal, code_notice, help_hint, help_refusal, kept,
        recover_refusal, request_text,
    };
    use crate::testing::TempDir;

    fn nodes(count: usize) -> Vec<NodeId> {
        let dir = TempDir::new("recover");
        (0..count)
            .map(|place| {
                Identity::load_or_create(&dir.file(&format!("{place}.key")))
                    .unwrap()
                    .id()
            })
            .collect()
    }

    fn list(names: &[&str]) -> Vec<Candidate> {
        nodes(names.len())
            .into_iter()
            .zip(names)
            .map(|(node, name)| Candidate {
                name: name.to_string(),
                node,
            })
            .collect()
    }

    #[test]
    fn an_empty_answer_keeps_every_device() {
        let devices = list(&["desk", "phone"]);
        let all: Vec<NodeId> = devices.iter().map(|device| device.node).collect();

        assert_eq!(kept(&devices, "").unwrap(), all);
        assert_eq!(kept(&devices, "  \n").unwrap(), all);
        assert_eq!(kept(&devices, " , ,").unwrap(), all);
    }

    #[test]
    fn devices_are_dropped_by_name_or_by_id() {
        let devices = list(&["desk", "phone", "tablet"]);
        let id = devices[2].node.short();

        assert_eq!(
            kept(&devices, "desk\n").unwrap(),
            [devices[1].node, devices[2].node]
        );
        assert_eq!(
            kept(&devices, &format!(" phone , {id} ")).unwrap(),
            [devices[0].node]
        );
        assert_eq!(kept(&devices, "desk,desk,phone,tablet").unwrap(), []);
    }

    #[test]
    fn an_unknown_or_ambiguous_name_drops_nothing() {
        let devices = list(&["phone", "phone", "desk"]);

        assert!(kept(&devices, "laptop").unwrap_err().contains("\"laptop\""));
        assert!(kept(&devices, "desk, laptop").is_err());
        assert!(kept(&devices, "Desk").is_err());
        assert!(kept(&devices, "phone").unwrap_err().contains("use the id"));
        let first = devices[0].node.short();
        assert_eq!(
            kept(&devices, &first).unwrap(),
            [devices[1].node, devices[2].node]
        );
    }

    #[test]
    fn the_error_without_a_share_names_both_causes() {
        let text = recover_refusal(&Error::RecoveryWithoutShare).unwrap();

        assert!(text.contains("the phrase is wrong"));
        assert!(text.contains("quorum mode"));
        assert!(text.contains("another device"));
        assert!(text.contains("Nothing was written."));
    }

    #[test]
    fn every_refusal_says_that_nothing_was_written() {
        let errors = [
            Error::RecoveryMismatch,
            Error::TooFewShares { have: 1, need: 2 },
            Error::InvalidRecovery("two helpers hold key logs that conflict"),
            Error::KeyLogFull,
            Error::PairRefused(PairFailure::WrongSecret),
            Error::PairRefused(PairFailure::BadRequest),
            Error::PairRefused(PairFailure::Rejected),
            Error::PairRefused(PairFailure::Ended),
            Error::PairRefused(PairFailure::NoInvite),
            Error::PairFailed(PairFailure::NotWaiting),
            Error::PairFailed(PairFailure::NoConnection),
            Error::PairFailed(PairFailure::HasProof),
            Error::InviteChecksum,
            Error::InvalidInvite,
        ];
        for error in errors {
            let text = recover_refusal(&error).unwrap();
            assert!(text.contains("Nothing was written."), "{text}");
        }
        let few = recover_refusal(&Error::TooFewShares { have: 1, need: 2 }).unwrap();
        assert!(few.starts_with("1 of the 2 devices"));
        let conflict = recover_refusal(&Error::InvalidRecovery("the logs conflict")).unwrap();
        assert!(conflict.contains("the logs conflict"));
        assert!(
            ask_refusal(&Error::PairFailed(PairFailure::HasProof))
                .unwrap()
                .starts_with(HAS_PROOF)
        );
        assert!(recover_refusal(&Error::NotCurrentRoot).is_none());
    }

    #[test]
    fn the_helper_shows_its_root_key_number_and_the_digits() {
        let node = nodes(1)[0];

        assert!(help_hint(7).contains("root key number 7"));
        assert!(help_hint(7).contains("most recently"));
        let request = request_text(node, "012345");
        assert!(request.contains(&node.short()) && request.contains("012 345"));
        let notice = code_notice(node, "012345");
        assert!(notice.contains(&node.short()) && notice.contains("012 345"));
    }

    #[test]
    fn each_reason_of_the_helper_has_its_text() {
        let texts: Vec<String> = [
            PairFailure::WrongSecret,
            PairFailure::BadRequest,
            PairFailure::Expired,
            PairFailure::Rejected,
            PairFailure::AlreadyHosting,
            PairFailure::NoOwnProof,
            PairFailure::Closed,
        ]
        .map(help_refusal)
        .to_vec();

        for (place, text) in texts.iter().enumerate() {
            assert!(!texts[..place].contains(text), "{text}");
        }
        assert!(texts[0].contains("cancelled") && texts[1].contains("cancelled"));
    }
}
