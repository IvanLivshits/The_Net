use std::{
    io::{BufRead, IsTerminal, stdin},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime},
};

use anyhow::{Result, anyhow, bail};
use net_core::{
    DeviceName, DeviceProof, DeviceRole, Error, Events, Hosting, Invite, NetEvent, Node, NodeId,
    OwnRelays, PairFailure, Passphrase, RootStore,
};
use tokio::{
    sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    time::Instant,
};
use zeroize::Zeroizing;

use crate::{
    announce, ask_failed, bind, bind_for,
    cli::default_root_dir,
    clock::{issue_time, seconds_since_epoch},
    context::{NodeArgs, load_identity},
    devices::seeded_notice,
    output::install_notice,
    own_files,
    pair_output::{
        BAD_NAME, CLOCK, HAS_PROOF_HERE, INVITE_HINT, NO_OUTCOME, TOO_LATE, WAITING, code_notice,
        host_refusal, match_question, other_person, pair_refusal, paired_notice, rename_question,
        request_text, self_notice,
    },
    passphrase::unlock,
    phrase::root_store,
    proof::{
        installed, proof_path, read_text, refuse_file, refuse_proof, require_reach,
        require_services, seed_list,
    },
    qr::Matrix,
    refuse, relay,
    reset::{
        Files, Moved, forgot, join_failed, previous_owner_hint, question, read_line, report,
        reset_for_join,
    },
};

pub const LIFETIME: Duration = Duration::from_secs(600);
pub const OUTCOME_TIMEOUT: Duration = Duration::from_secs(30);
pub const ROOT_FALLBACK: &str = "root machine";
pub const NEW_FALLBACK: &str = "new device";

const MAX_NAME: usize = 64;

pub fn clean_name(text: &str) -> Option<DeviceName> {
    let line = text.lines().find(|line| !line.trim().is_empty())?;
    let kept: String = line.chars().filter(|char| !char.is_control()).collect();
    let trimmed = kept.trim();
    let mut end = trimmed.len().min(MAX_NAME);
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let name = trimmed[..end].trim_end();
    if name.is_empty() {
        return None;
    }
    name.parse().ok()
}

pub fn host_name(fallback: &str) -> Result<DeviceName> {
    name_from(
        &[
            || std::fs::read_to_string("/etc/hostname").ok(),
            || command_output(Command::new("hostname")),
            || std::env::var("COMPUTERNAME").ok(),
            || std::env::var("HOSTNAME").ok(),
        ],
        fallback,
    )
}

fn name_from(sources: &[fn() -> Option<String>], fallback: &str) -> Result<DeviceName> {
    let found = sources
        .iter()
        .find_map(|source| source().as_deref().and_then(clean_name));
    match found {
        Some(name) => Ok(name),
        None => Ok(fallback.parse()?),
    }
}

fn command_output(mut command: Command) -> Option<String> {
    let output = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Approve,
    Reject,
    Rename(DeviceName),
    BadName,
}

pub fn parse_answer(line: &str) -> Answer {
    let text = line.trim();
    if confirmed(text) {
        return Answer::Approve;
    }
    if text.is_empty() || text.eq_ignore_ascii_case("n") || text.eq_ignore_ascii_case("no") {
        return Answer::Reject;
    }
    match text.parse() {
        Ok(name) => Answer::Rename(name),
        Err(_) => Answer::BadName,
    }
}

pub fn confirmed(line: &str) -> bool {
    let text = line.trim();
    text.eq_ignore_ascii_case("y") || text.eq_ignore_ascii_case("yes")
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Approve(DeviceName),
    Reject,
    BadName,
}

pub enum Question<'a> {
    Match(&'a DeviceName),
    Rename(&'a DeviceName),
}

pub async fn decide(
    proposed: &DeviceName,
    lines: &mut UnboundedReceiver<String>,
    mut ask: impl FnMut(Question<'_>),
) -> Decision {
    ask(Question::Match(proposed));
    let Some(line) = lines.recv().await else {
        return Decision::Reject;
    };
    match parse_answer(&line) {
        Answer::Approve => Decision::Approve(proposed.clone()),
        Answer::Reject => Decision::Reject,
        Answer::BadName => Decision::BadName,
        Answer::Rename(name) => {
            ask(Question::Rename(&name));
            match lines.recv().await {
                Some(line) if confirmed(&line) => Decision::Approve(name),
                _ => Decision::Reject,
            }
        }
    }
}

pub fn stdin_lines() -> UnboundedReceiver<String> {
    let (sender, receiver) = unbounded_channel();
    std::thread::spawn(move || forward(std::io::stdin().lock(), &sender));
    receiver
}

fn forward(input: impl BufRead, sender: &UnboundedSender<String>) {
    for line in input.lines() {
        let Ok(line) = line else {
            return;
        };
        if sender.send(line).is_err() {
            return;
        }
    }
}

pub fn unlocked(
    store: &RootStore,
    ask: impl FnOnce() -> Result<Passphrase>,
) -> Result<Option<Passphrase>> {
    match store.load_current(None) {
        Ok(_) => Ok(None),
        Err(Error::PassphraseRequired) => {
            let passphrase = ask()?;
            store.load_current(Some(&passphrase)).map_err(refuse)?;
            Ok(Some(passphrase))
        }
        Err(error) => Err(refuse(error)),
    }
}

pub struct Own<'a> {
    pub store: &'a RootStore,
    pub dir: &'a Path,
    pub node: NodeId,
    pub path: &'a Path,
    pub issued_at: u64,
    pub passphrase: Option<&'a Passphrase>,
}

pub fn own_proof(
    own: &Own<'_>,
    name: impl FnOnce() -> Result<DeviceName>,
) -> Result<Option<DeviceProof>> {
    let name = if own.path.try_exists()? {
        DeviceName::try_from(String::new())?
    } else {
        name()?
    };
    own.store
        .own_device(own.node, own.path, name, own.issued_at, own.passphrase)
        .map_err(|error| match error {
            Error::ProofOfAnotherPerson { expected, found } => {
                anyhow!(other_person(found, expected, own.dir))
            }
            Error::ProofForAnotherDevice { .. }
            | Error::InvalidDeviceProof(_)
            | Error::BadSignature
            | Error::CertPersonMismatch { .. }
            | Error::UnknownRootSeq(_) => refuse_file(own.path, error),
            Error::WriteFile { .. } => refuse_proof(error),
            error => refuse(error),
        })
}

pub struct Console<'a, S> {
    pub lines: &'a mut UnboundedReceiver<String>,
    pub discard_early: bool,
    pub say: S,
}

pub async fn host(
    mut hosting: Hosting,
    mut events: Events,
    deadline: Instant,
    mut console: Console<'_, impl FnMut(&str)>,
) -> Result<DeviceName> {
    let request = hosting
        .request()
        .await
        .map_err(|reason| anyhow!(host_refusal(reason)))?;
    let peer = request.peer();
    if console.discard_early {
        while console.lines.try_recv().is_ok() {}
    }
    (console.say)(&format!(
        "{}\n",
        request_text(peer, request.name(), request.code())
    ));

    let deciding = decide(request.name(), console.lines, |question| {
        (console.say)(&match question {
            Question::Match(name) => match_question(name),
            Question::Rename(name) => rename_question(name),
        });
    });
    let decision = tokio::time::timeout_at(deadline, deciding).await;
    match decision {
        Ok(Decision::Approve(name)) => request.approve(name),
        Ok(Decision::Reject) => request.reject(),
        Ok(Decision::BadName) => {
            (console.say)(&format!("{BAD_NAME}\n"));
            request.reject();
        }
        Err(_) => {
            (console.say)(&format!("{TOO_LATE}\n"));
            request.reject();
        }
    }
    outcome(&mut events, peer).await
}

async fn outcome(events: &mut Events, peer: NodeId) -> Result<DeviceName> {
    loop {
        let Ok(Some(event)) = tokio::time::timeout(OUTCOME_TIMEOUT, events.next()).await else {
            bail!(NO_OUTCOME);
        };
        match verdict(event, peer) {
            Some(Ok(name)) => return Ok(name),
            Some(Err(reason)) => bail!(host_refusal(reason)),
            None => {}
        }
    }
}

fn verdict(event: NetEvent, peer: NodeId) -> Option<Result<DeviceName, PairFailure>> {
    match event {
        NetEvent::Paired { peer: device, name } if device == peer => Some(Ok(name)),
        NetEvent::PairFailed {
            peer: device,
            reason,
        } if device == peer => Some(Err(reason)),
        _ => None,
    }
}

pub fn issuer(
    store: RootStore,
    passphrase: Option<Passphrase>,
    started: u64,
    clock: impl Fn() -> SystemTime + Send + Sync + 'static,
) -> impl Fn(NodeId, DeviceRole, DeviceName) -> Result<DeviceProof, Error> + Send + Sync + 'static {
    move |device, role, name| {
        let issued_at = issue_time(clock(), started);
        store.sign_device(device, role, name, issued_at, passphrase.as_ref())
    }
}

pub fn recorder(
    store: RootStore,
) -> impl Fn(&DeviceProof) -> Result<(), Error> + Send + Sync + 'static {
    move |proof| store.record_device(proof).map(drop)
}

pub fn not_revoked(
    store: RootStore,
) -> impl Fn(NodeId) -> Result<(), Error> + Send + Sync + 'static {
    move |device| store.admits(device)
}

pub fn deadline(from: Instant) -> Instant {
    from + LIFETIME
}

pub(crate) async fn pair_invite(
    root_dir: Option<PathBuf>,
    args: NodeArgs,
    role: DeviceRole,
    qr: Option<bool>,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let issued_at = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let (root, key) = (dir.clone(), args.key_file.clone());
    let passphrase =
        tokio::task::spawn_blocking(move || prepare_root(&root, &key, issued_at)).await??;

    let node = bind(args).await?;
    let issuer = issuer(root_store(&dir), passphrase, issued_at, SystemTime::now);
    let hosted = Hosted {
        role,
        admit: not_revoked(root_store(&dir)),
        issuer,
        record: recorder(root_store(&dir)),
    };
    let result = invite(&node, hosted, qr).await;
    node.close().await;
    eprintln!("{}", paired_notice(&result?));
    Ok(())
}

pub(crate) fn prepare_root(
    dir: &Path,
    key_file: &Path,
    issued_at: u64,
) -> Result<Option<Passphrase>> {
    let store = root_store(dir);
    store.status().map_err(refuse)?;
    require_services(key_file)?;
    let passphrase = unlocked(&store, || unlock().map_err(ask_failed))?;
    let identity = load_identity(key_file)?;
    own_files(dir, key_file, identity.id());
    let path = std::path::absolute(proof_path(key_file))?;

    let own = Own {
        store: &store,
        dir,
        node: identity.id(),
        path: &path,
        issued_at,
        passphrase: passphrase.as_ref(),
    };
    if let Some(proof) = own_proof(&own, || host_name(ROOT_FALLBACK))? {
        eprintln!("{}", self_notice(&proof));
    }
    if let Some(list) = seed_list(&store, key_file, identity.id())? {
        eprintln!("{}", seeded_notice(&list));
    }
    Ok(passphrase)
}

pub(crate) struct Hosted<A, I, R> {
    role: DeviceRole,
    admit: A,
    issuer: I,
    record: R,
}

pub(crate) async fn invite(
    node: &Node,
    hosted: Hosted<
        impl Fn(NodeId) -> Result<(), Error> + Send + Sync + 'static,
        impl Fn(NodeId, DeviceRole, DeviceName) -> Result<DeviceProof, Error> + Send + Sync + 'static,
        impl Fn(&DeviceProof) -> Result<(), Error> + Send + Sync + 'static,
    >,
    qr: Option<bool>,
) -> Result<DeviceName> {
    let events = node.events();
    let until = deadline(tokio::time::Instant::now());
    node.own_relay_ready().await;
    let hosting = node
        .host_invite(hosted.role, hosted.admit, hosted.issuer, hosted.record)
        .map_err(refuse_pair)?;
    if hosting.invite().is_local_only() {
        eprintln!("{}", Invite::LOCAL_ONLY);
    }
    announce(node, hosting.invite()).await?;
    let text = hosting.invite().to_text();
    let code = match qr {
        Some(invert) => Zeroizing::new(Matrix::of(&text)?.draw(invert)),
        None => Zeroizing::new(String::new()),
    };
    println!("{}", *text);
    eprint!("{}", *code);
    eprintln!("{INVITE_HINT}\n{WAITING}");

    let mut lines = stdin_lines();
    let console = Console {
        lines: &mut lines,
        discard_early: stdin().is_terminal(),
        say: |text: &str| eprint!("{text}"),
    };
    host(hosting, events, until, console).await
}

pub(crate) async fn pair_join(
    args: NodeArgs,
    text: Zeroizing<String>,
    name: Option<DeviceName>,
    reset: Option<ResetFirst>,
) -> Result<()> {
    let path = std::path::absolute(proof_path(&args.key_file))?;
    let (key, target) = (args.key_file.clone(), path.clone());
    let (invite, name, moved) =
        tokio::task::spawn_blocking(move || join_inputs(&key, &target, text, name, reset))
            .await??;

    let joined = join_and_install(args, &invite, name).await;
    match (joined, moved) {
        (Ok(proof), moved) => {
            eprintln!("{}", install_notice(&proof, &path));
            if let Some(hint) = moved.as_ref().and_then(previous_owner_hint) {
                eprintln!("{hint}");
            }
            Ok(())
        }
        (Err(error), Some(moved)) => bail!(join_failed(&error, &moved)),
        (Err(error), None) => Err(error),
    }
}

pub(crate) async fn join_and_install(
    args: NodeArgs,
    invite: &Invite,
    name: DeviceName,
) -> Result<DeviceProof> {
    let node = bind_for(args, std::slice::from_ref(invite)).await?;
    let mut events = node.events();
    let joined = node
        .join(invite, name, |code| eprintln!("{}", code_notice(code)))
        .await;
    if joined.is_ok() && without_relay_list(&mut events).await {
        eprintln!("{}\n{}", OwnRelays::NOT_TAKEN, relay::HOW_TO_BRING);
    }
    node.close().await;
    joined.map_err(|error| match pair_refusal(&error) {
        Some(text) => anyhow!(text),
        None => refuse_proof(error),
    })
}

pub(crate) async fn without_relay_list(events: &mut Events) -> bool {
    let mut found = false;
    while let Ok(Some(event)) = tokio::time::timeout(Duration::ZERO, events.next()).await {
        found |= matches!(event, NetEvent::RelayListNotTaken { .. });
    }
    found
}

pub(crate) struct ResetFirst {
    pub(crate) yes: bool,
    pub(crate) root: PathBuf,
}

pub(crate) fn join_inputs(
    key_file: &Path,
    path: &Path,
    text: Zeroizing<String>,
    name: Option<DeviceName>,
    reset: Option<ResetFirst>,
) -> Result<(Invite, DeviceName, Option<Moved>)> {
    let text = if *text == "-" {
        Zeroizing::new(read_text(stdin().lock())?)
    } else {
        text
    };
    let invite = Invite::parse(&text).map_err(refuse_pair)?;
    let invites = std::slice::from_ref(&invite);

    if !key_file.try_exists()? {
        require_reach(key_file, invites)?;
    }
    let identity = load_identity(key_file)?;
    let moved = match reset {
        Some(ResetFirst { yes, root }) => {
            let files = Files {
                key: key_file,
                proof: path,
                root: &root,
            };
            let ready = || require_reach(key_file, invites);
            let moved = reset_for_join(&files, ready, yes, stdin().is_terminal(), |owner| {
                eprint!("{}", question(owner));
                read_line(stdin().lock())
            })?;
            if let Some(moved) = &moved {
                println!("{}", report(&moved.reset));
                eprintln!("{}", forgot(moved.owner));
            }
            moved
        }
        None => {
            if installed(path, Some(identity.id()))?.is_some() {
                bail!(HAS_PROOF_HERE);
            }
            require_reach(key_file, invites)?;
            None
        }
    };
    let name = match name {
        Some(name) => name,
        None => host_name(NEW_FALLBACK)?,
    };
    Ok((invite, name, moved))
}

pub(crate) fn refuse_pair(error: Error) -> anyhow::Error {
    match pair_refusal(&error) {
        Some(text) => anyhow!(text),
        None => error.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Cursor,
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        },
        time::{Duration, UNIX_EPOCH},
    };

    use net_core::{
        DeviceName, DeviceProof, DeviceRole, Discovery, Error, Identity, Invite, LocalDirectory,
        NetEvent, Node, NodeConfig, PairFailure, Passphrase, RootStore,
    };
    use tokio::{sync::mpsc::unbounded_channel, time::Instant};

    use super::{
        Answer, Console, Decision, Own, Question, clean_name, confirmed, deadline, decide, forward,
        host, host_name, issuer, name_from, not_revoked, own_proof, parse_answer, recorder,
        unlocked, verdict,
    };
    use crate::{
        pair_output::{BAD_NAME, TOO_LATE},
        proof::installed,
        testing::{TempDir, plain_store, proof_for},
    };

    const ISSUED_AT: u64 = 1_765_000_000;
    const ASKED_AT: u64 = ISSUED_AT + 300;

    const PASSPHRASE: &str = "correct horse battery";

    fn name(text: &str) -> DeviceName {
        text.parse().unwrap()
    }

    fn passphrase(text: &str) -> Passphrase {
        Passphrase::new(text.to_string())
    }

    #[test]
    fn a_host_name_is_trimmed_and_loses_its_control_characters() {
        assert_eq!(clean_name("laptop\n"), Some(name("laptop")));
        assert_eq!(clean_name("  my laptop \r\n"), Some(name("my laptop")));
        assert_eq!(clean_name("lap\x1b[31mtop\x07"), Some(name("lap[31mtop")));
        assert_eq!(clean_name("\n\n  \nsecond\nthird\n"), Some(name("second")));
        assert_eq!(clean_name("ноутбук Ивана"), Some(name("ноутбук Ивана")));
    }

    #[test]
    fn a_host_name_without_visible_text_is_no_name() {
        for text in ["", "\n", "   ", "\x1b\x07", " \t \n \n"] {
            assert_eq!(clean_name(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_long_host_name_is_cut_to_64_bytes_on_a_character_boundary() {
        let ascii = clean_name(&"a".repeat(100)).unwrap();
        let exact = clean_name(&"b".repeat(64)).unwrap();
        let cyrillic = clean_name(&format!("x{}", "ж".repeat(40))).unwrap();
        let spaced = clean_name(&format!("{} tail", "c".repeat(63))).unwrap();

        assert_eq!(ascii.as_str(), "a".repeat(64));
        assert_eq!(exact.as_str(), "b".repeat(64));
        assert_eq!(cyrillic.as_str(), format!("x{}", "ж".repeat(31)));
        assert_eq!(cyrillic.as_str().len(), 63);
        assert_eq!(spaced.as_str(), "c".repeat(63));
    }

    #[test]
    fn the_first_source_with_a_name_wins_and_later_sources_are_not_asked() {
        fn never() -> Option<String> {
            panic!("a later source was asked");
        }

        let found = name_from(
            &[
                || None,
                || Some("  \n".to_string()),
                || Some("third\n".to_string()),
                never,
            ],
            "fallback",
        )
        .unwrap();

        assert_eq!(found, name("third"));
    }

    #[test]
    fn the_fallback_is_used_when_no_source_has_a_name() {
        assert_eq!(
            name_from(&[|| None, || Some(String::new())], "new device").unwrap(),
            name("new device")
        );
        assert_eq!(
            name_from(&[], "root machine").unwrap(),
            name("root machine")
        );
        assert!(name_from(&[], "bad\x1bname").is_err());
    }

    #[test]
    fn this_machine_has_a_name_that_is_not_empty() {
        let found = host_name("new device").unwrap();

        assert!(!found.as_str().is_empty());
        assert_eq!(found.as_str(), found.as_str().trim());
    }

    #[cfg(unix)]
    #[test]
    fn the_output_of_a_command_is_read_only_when_the_command_succeeds() {
        let mut echo = std::process::Command::new("sh");
        echo.args(["-c", "echo kitchen"]);
        let mut failing = std::process::Command::new("sh");
        failing.args(["-c", "echo kitchen; exit 3"]);
        let missing = std::process::Command::new("net-no-such-command-for-the-test");

        assert_eq!(super::command_output(echo).as_deref(), Some("kitchen\n"));
        assert_eq!(super::command_output(failing), None);
        assert_eq!(super::command_output(missing), None);
    }

    #[test]
    fn only_y_and_yes_approve() {
        for line in ["y", "Y", "yes", "YES", "Yes", " y \n", "yes\r\n"] {
            assert_eq!(parse_answer(line), Answer::Approve, "{line:?}");
            assert!(confirmed(line), "{line:?}");
        }
        for line in ["", "n", "yse", "ye", "yes please", "д"] {
            assert!(!confirmed(line), "{line:?}");
        }
    }

    #[test]
    fn an_empty_answer_and_no_reject() {
        for line in ["", "\n", "   ", "n", "N", "no", "NO", "No\n"] {
            assert_eq!(parse_answer(line), Answer::Reject, "{line:?}");
        }
    }

    #[test]
    fn other_text_is_a_new_name_when_it_is_a_valid_name() {
        let long = "a".repeat(65);

        assert_eq!(
            parse_answer(" kitchen tablet \n"),
            Answer::Rename(name("kitchen tablet"))
        );
        assert_eq!(parse_answer("nope"), Answer::Rename(name("nope")));
        assert_eq!(parse_answer("yse"), Answer::Rename(name("yse")));
        assert_eq!(parse_answer("lap\x1btop"), Answer::BadName);
        assert_eq!(parse_answer(&long), Answer::BadName);
    }

    async fn decided(lines: &[&str]) -> (Decision, Vec<String>) {
        let (sender, mut receiver) = unbounded_channel();
        for line in lines {
            sender.send(line.to_string()).unwrap();
        }
        drop(sender);
        let mut asked = Vec::new();

        let decision = decide(&name("tablet"), &mut receiver, |question| {
            asked.push(match question {
                Question::Match(name) => format!("match {name}"),
                Question::Rename(name) => format!("rename {name}"),
            });
        })
        .await;
        (decision, asked)
    }

    #[tokio::test]
    async fn yes_approves_the_proposed_name_with_one_question() {
        let (decision, asked) = decided(&["y"]).await;

        assert_eq!(decision, Decision::Approve(name("tablet")));
        assert_eq!(asked, ["match tablet"]);
    }

    #[tokio::test]
    async fn no_an_empty_line_and_the_end_of_the_input_reject() {
        for lines in [&["n"][..], &[""], &[], &["no", "y"]] {
            let (decision, asked) = decided(lines).await;

            assert_eq!(decision, Decision::Reject, "{lines:?}");
            assert_eq!(asked, ["match tablet"]);
        }
    }

    #[tokio::test]
    async fn a_new_name_approves_only_after_a_second_yes() {
        let (decision, asked) = decided(&["kitchen", "yes"]).await;

        assert_eq!(decision, Decision::Approve(name("kitchen")));
        assert_eq!(asked, ["match tablet", "rename kitchen"]);

        for second in [
            &["nope", "n"][..],
            &["nope", ""],
            &["nope"],
            &["nope", "nope"],
        ] {
            let (decision, asked) = decided(second).await;

            assert_eq!(decision, Decision::Reject, "{second:?}");
            assert_eq!(asked, ["match tablet", "rename nope"]);
        }
    }

    #[tokio::test]
    async fn a_name_that_is_not_valid_does_not_approve() {
        let (decision, asked) = decided(&["lap\x1btop", "y"]).await;

        assert_eq!(decision, Decision::BadName);
        assert_eq!(asked, ["match tablet"]);
    }

    #[test]
    fn lines_of_the_input_are_forwarded_until_the_input_ends() {
        let (sender, mut receiver) = unbounded_channel();

        forward(Cursor::new("y\nkitchen tablet\n\nlast"), &sender);
        drop(sender);

        let mut lines = Vec::new();
        while let Ok(line) = receiver.try_recv() {
            lines.push(line);
        }
        assert_eq!(lines, ["y", "kitchen tablet", "", "last"]);
    }

    #[test]
    fn forwarding_stops_when_nobody_reads_and_at_input_that_is_not_text() {
        let (sender, receiver) = unbounded_channel();
        drop(receiver);
        forward(Cursor::new("one\ntwo\n"), &sender);

        let (sender, mut receiver) = unbounded_channel();
        forward(Cursor::new(&b"one\n\xff\xfe\nthree\n"[..]), &sender);

        assert_eq!(receiver.try_recv().unwrap(), "one");
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn a_store_with_a_passphrase_asks_once_and_checks_the_answer() {
        let dir = TempDir::new("unlock");
        let store = RootStore::new(&dir.file("root"));
        store.init(&passphrase(PASSPHRASE)).unwrap();
        let mut asked = 0;

        let right = unlocked(&store, || {
            asked += 1;
            Ok(passphrase(PASSPHRASE))
        })
        .unwrap();
        let wrong = unlocked(&store, || Ok(passphrase("another horse battery"))).unwrap_err();
        let silent = unlocked(&store, || Err(anyhow::anyhow!("no terminal"))).unwrap_err();

        assert!(right.is_some());
        assert_eq!(asked, 1);
        assert_eq!(wrong.to_string(), "wrong passphrase.");
        assert_eq!(silent.to_string(), "no terminal");
    }

    #[test]
    fn a_store_that_cannot_be_read_fails_before_the_passphrase_is_asked() {
        let dir = TempDir::new("unlock-missing");
        let store = RootStore::new(&dir.file("root"));

        let error = unlocked(&store, || panic!("the passphrase was asked")).unwrap_err();

        assert!(error.to_string().contains("current.key"), "{error}");
    }

    #[test]
    fn a_store_without_a_passphrase_does_not_ask_for_one() {
        let dir = TempDir::new("unlock-plain");
        let store = plain_store(&dir);

        let passphrase = unlocked(&store, || panic!("the passphrase was asked")).unwrap();

        assert!(passphrase.is_none());
    }

    struct Machine {
        dir: TempDir,
        store: RootStore,
        person: net_core::PersonId,
        identity: Identity,
    }

    impl Machine {
        fn new(test: &str) -> Self {
            let dir = TempDir::new(test);
            let store = RootStore::new(&dir.file("root"));
            let person = store.init(&passphrase(PASSPHRASE)).unwrap();
            let identity = Identity::load_or_create(&dir.file("node.key")).unwrap();
            Self {
                dir,
                store,
                person,
                identity,
            }
        }

        fn own(
            &self,
            secret: &Passphrase,
            name: impl FnOnce() -> anyhow::Result<DeviceName>,
        ) -> anyhow::Result<Option<net_core::DeviceProof>> {
            let root = self.dir.file("root");
            let path = self.dir.file("node.proof");
            own_proof(
                &Own {
                    store: &self.store,
                    dir: &root,
                    node: self.identity.id(),
                    path: &path,
                    issued_at: 1_765_000_000,
                    passphrase: Some(secret),
                },
                name,
            )
        }
    }

    #[test]
    fn a_machine_without_a_proof_issues_one_for_itself_and_installs_it() {
        let machine = Machine::new("own-new");

        let proof = machine
            .own(&passphrase(PASSPHRASE), || Ok(name("study")))
            .unwrap()
            .unwrap();

        let stored = installed(&machine.dir.file("node.proof"), Some(machine.identity.id()))
            .unwrap()
            .unwrap();
        assert_eq!(stored, proof);
        assert_eq!(proof.cert().person_id(), machine.person);
        assert_eq!(proof.cert().node(), machine.identity.id());
        assert_eq!(*proof.cert().role(), DeviceRole::Full);
        assert_eq!(proof.cert().name().as_str(), "study");
        assert_eq!(proof.cert().issued_at(), 1_765_000_000);
        proof.verify().unwrap();
    }

    #[test]
    fn a_machine_with_its_proof_keeps_it_and_does_not_look_for_a_name() {
        let machine = Machine::new("own-present");
        let first = machine
            .own(&passphrase(PASSPHRASE), || Ok(name("study")))
            .unwrap()
            .unwrap();
        let before = std::fs::read(machine.dir.file("node.proof")).unwrap();

        let second = machine
            .own(&passphrase("not used"), || panic!("a name was looked for"))
            .unwrap();

        assert_eq!(second, None);
        assert_eq!(
            std::fs::read(machine.dir.file("node.proof")).unwrap(),
            before
        );
        assert_eq!(first.cert().name().as_str(), "study");
    }

    #[test]
    fn a_machine_with_a_proof_of_another_person_is_refused() {
        let machine = Machine::new("own-other");
        let foreign = proof_for(machine.identity.id(), "laptop", DeviceRole::Full);
        let path = machine.dir.file("node.proof");
        foreign.install(&path, &machine.identity.id()).unwrap();
        let before = std::fs::read(&path).unwrap();

        let error = machine
            .own(&passphrase(PASSPHRASE), || panic!("a name was looked for"))
            .unwrap_err()
            .to_string();

        assert!(
            error.contains(&foreign.cert().person_id().to_string()),
            "{error}"
        );
        assert!(error.contains(&machine.person.to_string()), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn a_wrong_passphrase_or_a_missing_name_installs_nothing() {
        let machine = Machine::new("own-wrong");

        let wrong = machine
            .own(&passphrase("another horse battery"), || Ok(name("study")))
            .unwrap_err();
        let nameless = machine
            .own(&passphrase(PASSPHRASE), || Err(anyhow::anyhow!("no name")))
            .unwrap_err();

        assert_eq!(wrong.to_string(), "wrong passphrase.");
        assert_eq!(nameless.to_string(), "no name");
        assert!(!machine.dir.file("node.proof").exists());
    }

    struct Run {
        result: anyhow::Result<DeviceName>,
        joined: Result<DeviceProof, Error>,
        said: String,
        code: String,
        added: Vec<net_core::IssuedDevice>,
    }

    #[derive(Default)]
    struct Setup {
        early: &'static [&'static str],
        at_the_question: Option<&'static str>,
        discard_early: bool,
        wrong_secret: bool,
        revoked: bool,
        lifetime: Option<Duration>,
    }

    async fn node(directory: &LocalDirectory, proof_of: Option<&RootStore>) -> Node {
        let identity = Identity::generate();
        let proof = proof_of.map(|store| {
            store
                .issue_device(
                    identity.id(),
                    DeviceRole::Full,
                    name("root"),
                    ISSUED_AT,
                    None,
                )
                .unwrap()
        });
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(directory.clone()),
            port: None,
            proof,
            revocation: None,
            revocation_file: None,
            proof_file: None,
            bundle: None,
            bundle_file: None,
            share_file: None,
            pending_shares: None,
            registry_dir: None,
            relays: Default::default(),
            relays_files: None,
            places: Default::default(),
            running_file: None,
            own_relay: None,
        })
        .await
        .unwrap()
    }

    async fn run(setup: Setup) -> Run {
        let dir = TempDir::new("host");
        let store = plain_store(&dir);
        let directory = LocalDirectory::new();
        let root = node(&directory, Some(&store)).await;
        let joiner = node(&directory, None).await;

        let events = root.events();
        let seconds = Arc::new(AtomicU64::new(ISSUED_AT));
        let clock = seconds.clone();
        let issuer = issuer(store, None, ISSUED_AT, move || {
            UNIX_EPOCH + Duration::from_secs(clock.load(Ordering::SeqCst))
        });
        let registry = RootStore::new(&dir.file(""));
        if setup.revoked {
            registry.revoke(joiner.id(), root.id(), None).unwrap();
        }
        let before = registry.devices().unwrap().len();
        let hosting = root
            .host_invite(
                DeviceRole::Full,
                not_revoked(RootStore::new(&dir.file(""))),
                issuer,
                recorder(RootStore::new(&dir.file(""))),
            )
            .unwrap();
        let invite = if setup.wrong_secret {
            Invite::generate(root.id()).unwrap()
        } else {
            Invite::parse(&hosting.invite().to_text()).unwrap()
        };

        let (sender, mut lines) = unbounded_channel();
        for line in setup.early {
            sender.send(line.to_string()).unwrap();
        }
        let mut said = String::new();
        let mut code = String::new();
        let console = Console {
            lines: &mut lines,
            discard_early: setup.discard_early,
            say: |text: &str| {
                said.push_str(text);
                if text.starts_with("Do the 6 digits") {
                    seconds.store(ASKED_AT, Ordering::SeqCst);
                }
                if let Some(line) = setup.at_the_question
                    && text.starts_with("Do the 6 digits")
                {
                    sender.send(line.to_string()).unwrap();
                }
            },
        };
        let deadline = Instant::now() + setup.lifetime.unwrap_or(Duration::from_secs(60));

        let (result, joined) = tokio::join!(
            host(hosting, events, deadline, console),
            joiner.join(&invite, name("tablet"), |shown| code = shown.to_string()),
        );
        root.close().await;
        joiner.close().await;
        let added = registry.devices().unwrap().split_off(before);
        Run {
            result,
            joined,
            said,
            code,
            added,
        }
    }

    #[tokio::test]
    async fn a_yes_on_the_root_machine_gives_the_new_device_its_proof() {
        let run = run(Setup {
            early: &["y"],
            ..Setup::default()
        })
        .await;

        let proof = run.joined.unwrap();
        assert_eq!(run.result.unwrap(), name("tablet"));
        assert_eq!(proof.cert().name().as_str(), "tablet");
        assert_eq!(proof.cert().issued_at(), ASKED_AT);
        assert_eq!(run.added.len(), 1);
        assert_eq!(run.added[0].node(), proof.cert().node());
        assert_eq!(run.added[0].name().as_str(), "tablet");
        assert_eq!(run.added[0].issued_at(), ASKED_AT);
        assert_eq!(run.code.len(), 6);
        let digits = format!("digits : {} {}\n", &run.code[..3], &run.code[3..]);
        assert!(
            run.said.starts_with("\nA device asks to join:\n"),
            "{}",
            run.said
        );
        assert!(run.said.contains(&digits), "{}", run.said);
        assert!(
            run.said.ends_with(
                "Do the 6 digits match the new device? Name: tablet [y/N, or type a new name] "
            ),
            "{}",
            run.said
        );
    }

    #[tokio::test]
    async fn a_new_name_that_is_confirmed_goes_into_the_certificate() {
        let run = run(Setup {
            early: &["kitchen tablet", "yes"],
            ..Setup::default()
        })
        .await;

        assert_eq!(run.result.unwrap(), name("kitchen tablet"));
        assert_eq!(run.joined.unwrap().cert().name().as_str(), "kitchen tablet");
        assert!(
            run.said.ends_with("Approve as \"kitchen tablet\"? [y/N] "),
            "{}",
            run.said
        );
    }

    #[tokio::test]
    async fn a_no_and_a_name_that_is_not_valid_add_no_device() {
        for (early, noted) in [(&["n"][..], false), (&["lap\x1btop"], true)] {
            let run = run(Setup {
                early,
                ..Setup::default()
            })
            .await;

            assert_eq!(
                run.result.unwrap_err().to_string(),
                "The device was not added."
            );
            assert!(
                matches!(run.joined, Err(Error::PairRefused(PairFailure::Rejected))),
                "{:?}",
                run.joined
            );
            assert_eq!(run.said.ends_with(&format!("{BAD_NAME}\n")), noted);
        }
    }

    #[tokio::test]
    async fn an_answer_that_comes_after_the_invite_ended_adds_no_device() {
        let run = run(Setup {
            lifetime: Some(Duration::from_millis(300)),
            ..Setup::default()
        })
        .await;

        assert_eq!(
            run.result.unwrap_err().to_string(),
            "The device was not added."
        );
        assert!(run.joined.is_err());
        assert!(run.said.ends_with(&format!("{TOO_LATE}\n")), "{}", run.said);
    }

    #[tokio::test]
    async fn a_revoked_device_is_refused_and_the_person_is_not_asked() {
        let run = run(Setup {
            early: &["y"],
            revoked: true,
            ..Setup::default()
        })
        .await;

        assert_eq!(
            run.result.unwrap_err().to_string(),
            "A revoked device used the invite. The device was not added. The invite is cancelled."
        );
        assert!(
            matches!(
                run.joined,
                Err(Error::PairRefused(PairFailure::DeviceRevoked))
            ),
            "{:?}",
            run.joined
        );
        assert_eq!(run.said, "");
        assert_eq!(run.added, []);
    }

    #[test]
    fn the_check_of_the_invite_refuses_only_the_devices_on_the_list() {
        let dir = TempDir::new("check");
        let store = plain_store(&dir);
        let (revoked, other, own) = (
            Identity::generate().id(),
            Identity::generate().id(),
            Identity::generate().id(),
        );
        let check = not_revoked(RootStore::new(&dir.file("")));
        check(revoked).unwrap();

        store.revoke(revoked, own, None).unwrap();

        let error = check(revoked).unwrap_err();
        assert!(
            matches!(error, Error::DeviceIsRevoked { node } if node == revoked),
            "{error}"
        );
        check(other).unwrap();
        std::fs::write(dir.file("revoked.list"), b"broken").unwrap();
        assert!(matches!(
            check(other),
            Err(Error::InvalidRevocationFile { .. })
        ));
    }

    #[tokio::test]
    async fn a_wrong_secret_is_reported_as_a_cancelled_invite() {
        let run = run(Setup {
            early: &["y"],
            wrong_secret: true,
            ..Setup::default()
        })
        .await;

        assert_eq!(
            run.result.unwrap_err().to_string(),
            "Someone used a wrong code. The invite is cancelled; run net pair invite again."
        );
        assert!(
            matches!(
                run.joined,
                Err(Error::PairRefused(PairFailure::WrongSecret))
            ),
            "{:?}",
            run.joined
        );
        assert_eq!(run.said, "");
    }

    #[tokio::test]
    async fn lines_typed_on_a_terminal_before_the_question_do_not_answer_it() {
        let discarded = run(Setup {
            early: &["y", "y"],
            at_the_question: Some("n"),
            discard_early: true,
            ..Setup::default()
        })
        .await;
        let kept = run(Setup {
            early: &["y"],
            at_the_question: Some("n"),
            ..Setup::default()
        })
        .await;

        assert_eq!(
            discarded.result.unwrap_err().to_string(),
            "The device was not added."
        );
        assert_eq!(kept.result.unwrap(), name("tablet"));
    }

    #[test]
    fn only_the_events_of_the_device_that_asked_decide_the_result() {
        let device = Identity::generate().id();
        let other = Identity::generate().id();
        let paired = |peer| NetEvent::Paired {
            peer,
            name: name("tablet"),
        };
        let failed = |peer| NetEvent::PairFailed {
            peer,
            reason: PairFailure::BadRequest,
        };

        assert_eq!(verdict(paired(device), device), Some(Ok(name("tablet"))));
        assert_eq!(
            verdict(failed(device), device),
            Some(Err(PairFailure::BadRequest))
        );
        assert_eq!(verdict(paired(other), device), None);
        assert_eq!(verdict(failed(other), device), None);
        assert_eq!(verdict(NetEvent::EventsMissed { missed: 1 }, device), None);
    }

    #[test]
    fn the_answer_is_awaited_for_the_10_minutes_of_the_invite() {
        let now = Instant::now();

        assert_eq!(deadline(now) - now, Duration::from_secs(600));
    }

    #[test]
    fn the_issuer_reads_the_clock_at_each_call_and_falls_back_to_the_start_time() {
        let dir = TempDir::new("issuer");
        let device = Identity::generate().id();
        let seconds = Arc::new(AtomicU64::new(ISSUED_AT + 7));
        let clock = seconds.clone();
        let ticking = issuer(plain_store(&dir), None, ISSUED_AT, move || {
            UNIX_EPOCH + Duration::from_secs(clock.load(Ordering::SeqCst))
        });
        let broken = issuer(plain_store(&dir), None, ISSUED_AT, || {
            UNIX_EPOCH - Duration::from_secs(1)
        });
        let issued_at = |issue: &dyn Fn(_, _, _) -> Result<DeviceProof, Error>| {
            issue(device, DeviceRole::Full, name("tablet"))
                .unwrap()
                .cert()
                .issued_at()
        };

        assert_eq!(issued_at(&ticking), ISSUED_AT + 7);
        seconds.store(ASKED_AT, Ordering::SeqCst);
        assert_eq!(issued_at(&ticking), ASKED_AT);
        assert_eq!(issued_at(&broken), ISSUED_AT);
    }
}
