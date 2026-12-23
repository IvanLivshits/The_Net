use std::{
    env::VarError,
    fmt::Display,
    io::{self, IsTerminal, stdin},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::{Result, anyhow, bail};
use net_core::{
    CollectedShares, Error, IssuedDevice, NetEvent, NodeId, Passphrase, RecoveryPhrase,
    RevocationList, RootMode, ShareRequests,
};
use zeroize::Zeroizing;

use crate::{
    clock::seconds_since_epoch,
    context::{
        NodeArgs, after_rotation, ask_failed, bind, load_identity, made_phrase, online,
        print_events, refuse,
    },
    pair::{confirmed, stdin_lines},
    pair_output::CLOCK,
    passphrase::{choose, prompt, unlock},
    phrase::{self, root_store},
    proof::require_services,
    reset::{read_line, typed},
    rotate::{self, PLAIN_KEYS, no_next},
    status,
};

pub const ENV: &str = "NET_RECOVERY_PHRASE";
pub const ASK: &str = "Recovery phrase (7 words): ";
pub const REPEAT: &str = "Type the recovery phrase again to confirm that you wrote it down: ";
pub const NOT_REPEATED: &str =
    "the phrase that you typed is not the phrase that was shown. Nothing was changed.";
pub const NO_TERMINAL: &str = "the recovery phrase is needed, and standard input is not a terminal. \
     Nothing was changed. Set NET_RECOVERY_PHRASE to give the phrase without a terminal.";
pub const START_NEEDS_TERMINAL: &str = "the move to quorum mode needs your answer, and standard input is not a terminal. \
     Nothing was changed. Use `--yes` to continue without the questions.";
pub const START_EXPLANATION: &str = "This rotates the root key and moves the identity to quorum mode.\n\
     The next root key is stored on this machine no more. A recovery phrase and your other\n\
     devices restore it: each device holds one share, and the phrase gives one share.\n\
     Your devices get new certificates.";
pub const RENEW_NEEDS_QUORUM: &str =
    "this identity is not in quorum mode. Nothing was changed. See `net root quorum start`.";
pub const ALREADY: &str = "this identity is already in quorum mode. Nothing was changed.";
pub const WRONG_PHRASE: &str = "the recovery phrase and the shares of the devices do not give the next root key. \
     Nothing was changed. Check the phrase and try again.";
pub const REVOKED_NEEDS_ROTATION: &str = "This identity is in quorum mode, and the revoked device can still hold a share of the next root key.\n\
     Run `net root rotate` now: the rotation makes that share useless.";
pub const NOT_A_TERMINAL: &str =
    "standard input is not a terminal, so nobody can approve. The request was rejected.";
pub const APPROVED: &str = "Approved.";
pub const REJECTED: &str = "Rejected.";
pub const TOO_LATE: &str = "Too late: the request expired, nothing was given.";
pub const RETYPE_NEEDS_TERMINAL: &str = "the new recovery phrase must be typed again, and standard input is not a terminal. \
     Nothing was changed. The phrase that was shown is not in use.";

const CONFIRMATION: &str = "quorum";

pub fn start_question() -> String {
    format!("{START_EXPLANATION}\nType \"{CONFIRMATION}\" to continue: ")
}

pub fn start_permitted(
    yes: bool,
    terminal: bool,
    ask: impl FnOnce() -> Option<String>,
) -> Result<(), &'static str> {
    typed(CONFIRMATION, START_NEEDS_TERMINAL, yes, terminal, ask)
}

pub fn phrase_env(value: Result<String, VarError>) -> Option<Zeroizing<String>> {
    value
        .ok()
        .filter(|text| !text.trim().is_empty())
        .map(Zeroizing::new)
}

pub fn ask_phrase(
    env: Option<Zeroizing<String>>,
    mut ask: impl FnMut(&'static str) -> io::Result<String>,
) -> Result<RecoveryPhrase, String> {
    let (text, typed) = match env {
        Some(text) => (text, false),
        None => {
            let text = ask(ASK).map_err(|_| NO_TERMINAL.to_string())?;
            (Zeroizing::new(text), true)
        }
    };
    let phrase = RecoveryPhrase::parse(&text).map_err(|error| phrase_refusal(&error))?;
    Ok(if typed {
        phrase.typed_by_person()
    } else {
        phrase
    })
}

pub fn phrase_refusal(error: &Error) -> String {
    match error {
        Error::PhraseLength { words } => format!(
            "a recovery phrase has 7 words, and this text has {words}. Nothing was changed."
        ),
        Error::PhraseWord { position } => {
            format!("word {position} of the phrase is not a word of the list. Nothing was changed.")
        }
        other => format!("the recovery phrase is not valid: {other}. Nothing was changed."),
    }
}

pub fn phrase_notice(phrase: &RecoveryPhrase) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "Your recovery phrase:\n\n    {}\n\n\
         Write it down now, or keep it in a password manager of your own. It is shown one time.\n\
         Whoever has this phrase and one of your devices controls your identity.\n\
         Without the phrase you cannot rotate the root key.",
        *phrase.canonical()
    ))
}

pub const LOST_NEEDS_QUORUM: &str = "`net root rotate --lost-phrase` works only in quorum mode. Nothing was changed.\n\
     This identity keeps its next root key on this machine and has no recovery phrase: run `net root rotate`.";

pub const LOST_IN_PHRASE_MODE: &str = "a lost recovery phrase cannot be replaced in phrase mode: \
     only the phrase gives the next root key. Nothing was changed.\n\
     The identity works as before, but it cannot rotate, so a stolen root key cannot be answered. \
     If you find the phrase, run `net root rotate`, or `net root quorum start` to add your devices.";

pub fn lost_phrase_notice(phrase: &RecoveryPhrase) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "{}\nYour old phrase restores nothing after this rotation.",
        *phrase_notice(phrase)
    ))
}

pub fn too_few_holders(have: usize, need: usize) -> String {
    format!(
        "{have} of your devices hold a share and are not revoked, and a rotation without the phrase needs {need}. \
         Nothing was changed, and no device was asked.\n\
         `net root status` shows which devices did not take their share yet."
    )
}

pub fn approval_text(counted: bool) -> &'static str {
    if counted { APPROVED } else { TOO_LATE }
}

pub fn repeated(
    phrase: &RecoveryPhrase,
    mut ask: impl FnMut(&'static str) -> io::Result<String>,
) -> Result<(), &'static str> {
    let typed = Zeroizing::new(ask(REPEAT).map_err(|_| RETYPE_NEEDS_TERMINAL)?);
    match RecoveryPhrase::parse(&typed) {
        Ok(again) if phrase.first_difference(&again).is_none() => Ok(()),
        _ => Err(NOT_REPEATED),
    }
}

pub fn others(devices: &[IssuedDevice], list: Option<&RevocationList>, own: NodeId) -> Vec<NodeId> {
    let mut others: Vec<NodeId> = Vec::new();
    for device in devices {
        let node = device.node();
        let out = node == own || list.is_some_and(|list| list.contains(&node));
        if !out && !others.contains(&node) {
            others.push(node);
        }
    }
    others
}

pub fn too_few(threshold: u8, have: usize) -> Option<String> {
    let need = usize::from(threshold).saturating_sub(1).max(2);
    (threshold < 2 || have < need).then(|| {
        format!(
            "a quorum with the threshold {threshold} needs at least {need} other devices that are not revoked, \
             and this identity has {have}. The threshold is at least 2. Nothing was changed.\n\
             Add a device with `net pair invite` first."
        )
    })
}

pub fn quorum_refusal(error: &Error) -> Option<String> {
    match error {
        Error::NotQuorumMode { .. } => Some(RENEW_NEEDS_QUORUM.to_string()),
        Error::AlreadyQuorumMode { .. } => Some(ALREADY.to_string()),
        Error::TooFewDevices {
            threshold, have, ..
        } => too_few(*threshold, *have),
        Error::TooFewShares { have, need } => Some(format!(
            "{have} of the {need} devices that are needed gave their share. Nothing was changed.\n\
             Start `net listen` on a device of yours, run this command again and approve the request there."
        )),
        Error::RecoveryMismatch | Error::SharesDoNotCombine(_) => Some(WRONG_PHRASE.to_string()),
        Error::PhraseLength { .. } | Error::PhraseWord { .. } => Some(phrase_refusal(error)),
        _ => None,
    }
}

pub fn collect_notice(code: impl Display, need: usize) -> String {
    let devices = match need {
        1 => "one of your devices".to_string(),
        need => format!("{need} of your devices"),
    };
    format!(
        "Code: {code}\n\
         Now approve the request on {devices}: `net listen` there shows a question with this code.\n\
         Waiting up to 2 minutes."
    )
}

pub fn collect_event_line(event: &NetEvent) -> Option<String> {
    match event {
        NetEvent::ShareSyncFailed { peer, reason } => {
            Some(format!("  [{}] no share: {reason}", peer.short()))
        }
        _ => None,
    }
}

pub fn approval_question(peer: NodeId, code: impl Display) -> String {
    format!(
        "\n[?] {} asks for the recovery share of this device. Code: {code}\n    \
         Approve only if you started `net root rotate` or `net root quorum renew` just now\n    \
         on the machine that holds your root keys, and that machine shows the same code.\n    \
         Give the share? [y/N]: ",
        peer.short()
    )
}

fn name_of(node: NodeId, devices: &[IssuedDevice]) -> String {
    let name = devices
        .iter()
        .rev()
        .find(|device| device.node() == node)
        .map(|device| device.name().as_str().to_string())
        .filter(|name| !name.is_empty());
    match name {
        Some(name) => format!("{name} ({})", node.short()),
        None => node.short(),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Delivery {
    pub text: String,
    pub enough: bool,
}

pub fn delivery(
    threshold: u8,
    all: &[NodeId],
    delivered: &[NodeId],
    devices: &[IssuedDevice],
) -> Delivery {
    let need = usize::from(threshold).saturating_sub(1);
    let have = all.iter().filter(|node| delivered.contains(node)).count();
    let missing: Vec<String> = all
        .iter()
        .filter(|node| !delivered.contains(node))
        .map(|node| name_of(*node, devices))
        .collect();
    if have >= need {
        let mut text = format!("{have} of {} devices have their new share.", all.len());
        if !missing.is_empty() {
            text.push_str(&format!(
                "\nStill without it: {}. Each gets its share when it connects to a `net listen` on this machine.",
                missing.join(", ")
            ));
        }
        return Delivery { text, enough: true };
    }
    Delivery {
        text: format!(
            "WARNING: THE CHANGE IS MADE, BUT ONLY {have} OF {} DEVICES HAVE THEIR NEW SHARE, AND {need} ARE NEEDED.\n\
             Until then the next root key exists only as encrypted shares on this machine:\n\
             if this machine is lost now, the identity cannot rotate or recover.\n\
             Without a share: {}.\n\
             Start `net listen` on those devices, and run `net listen` on this machine until each has its share.",
            all.len(),
            missing.join(", ")
        ),
        enough: false,
    }
}

pub fn started_notice(threshold: u8, devices: usize) -> String {
    format!(
        "The identity is in quorum mode: any {threshold} of your recovery phrase and {devices} devices restore the next root key."
    )
}

pub fn renewed_notice(set: u32, devices: usize) -> String {
    format!(
        "New set of shares number {set} for {devices} devices. The next root key did not change."
    )
}

const COLLECT_LIMIT: Duration = Duration::from_secs(130);
const DELIVER_DIAL: Duration = Duration::from_secs(20);
const DELIVER_LIMIT: Duration = Duration::from_secs(30);

pub(crate) fn refuse_holders(error: Error) -> anyhow::Error {
    match error {
        Error::TooFewShares { have, need } => anyhow!(too_few_holders(have, need)),
        other => refuse_quorum(other),
    }
}

pub(crate) async fn collect_for(
    args: NodeArgs,
    dir: &Path,
    passphrase: Arc<Passphrase>,
    with_phrase: bool,
) -> Result<(NodeId, CollectedShares)> {
    let node = bind(args).await?;
    let own = node.id();
    let (store, unlocking) = (root_store(dir), passphrase.clone());
    let call = tokio::task::spawn_blocking(move || match with_phrase {
        true => store.share_call(own, Some(&unlocking)),
        false => store.share_call_without_phrase(own, Some(&unlocking)),
    })
    .await;
    let collected = match call {
        Ok(Ok(call)) => {
            eprintln!("{}", collect_notice(call.code(), call.need()));
            let printing = tokio::spawn(print_events(node.events(), collect_event_line));
            let collected = node.collect_shares(&call, COLLECT_LIMIT).await;
            printing.abort();
            collected.map_err(refuse_quorum)
        }
        Ok(Err(error)) if !with_phrase => Err(refuse_holders(error)),
        Ok(Err(error)) => Err(refuse_quorum(error)),
        Err(error) => Err(error.into()),
    };
    node.close().await;
    Ok((own, collected?))
}

pub(crate) async fn deliver(args: NodeArgs, dir: &Path) -> Result<()> {
    let store = root_store(dir);
    let (state, issued) = tokio::task::spawn_blocking(move || {
        let state = store.quorum()?;
        Ok::<_, Error>((state, store.devices()?))
    })
    .await?
    .map_err(refuse)?;
    let Some(state) = state else {
        return Ok(());
    };
    let all = state.devices();

    let node = Arc::new(bind(args).await?);
    let mut events = node.events();
    let mut dials = tokio::task::JoinSet::new();
    for device in all.iter().copied() {
        let node = node.clone();
        dials.spawn(async move {
            let conn = tokio::time::timeout(DELIVER_DIAL, node.dial(device)).await;
            if matches!(conn, Ok(Ok(_))) {
                std::future::pending::<()>().await;
            }
        });
    }
    let mut delivered: Vec<NodeId> = Vec::new();
    let watching = async {
        while delivered.len() < all.len() {
            match events.next().await {
                Some(NetEvent::ShareDelivered { peer, .. }) => delivered.push(peer),
                Some(_) => {}
                None => break,
            }
        }
    };
    let _ = tokio::time::timeout(DELIVER_LIMIT, watching).await;
    dials.shutdown().await;
    if let Ok(node) = Arc::try_unwrap(node) {
        node.close().await;
    }

    let outcome = delivery(state.threshold(), &all, &delivered, &issued);
    if !outcome.enough {
        bail!(outcome.text);
    }
    eprintln!("{}", outcome.text);
    Ok(())
}

pub(crate) async fn quorum_start(args: NodeArgs, threshold: u8, yes: bool) -> Result<()> {
    let dir = std::path::absolute(&args.root_dir)?;
    let issued_at = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let (root, key_file) = (dir.clone(), args.key_file.clone());
    tokio::task::spawn_blocking(move || start(&root, &key_file, issued_at, threshold, yes))
        .await??;
    deliver(args, &dir).await
}

pub(crate) fn start(
    dir: &Path,
    key_file: &Path,
    issued_at: u64,
    threshold: u8,
    yes: bool,
) -> Result<()> {
    let store = root_store(dir);
    let status = store.status().map_err(refuse)?;
    let mode = store.mode().map_err(refuse)?;
    match mode {
        RootMode::Quorum => bail!(ALREADY),
        RootMode::Stored if !status.next_on_device() => bail!(no_next(dir)),
        _ => {}
    }
    let own = load_identity(key_file)?.id();
    let devices = store.devices().map_err(refuse)?;
    let list = store.revocation_list().map_err(refuse)?;
    let members = others(&devices, list.as_ref(), own);
    if let Some(refusal) = too_few(threshold, members.len()) {
        bail!(refusal);
    }
    require_services(key_file)?;
    let terminal = stdin().is_terminal();
    start_permitted(yes, terminal, || {
        eprint!("{}", start_question());
        read_line(stdin().lock())
    })
    .map_err(|refusal| anyhow!(refusal))?;

    let passphrase = if status.encrypted() {
        unlock().map_err(ask_failed)?
    } else {
        eprintln!("{PLAIN_KEYS}");
        choose().map_err(ask_failed)?
    };
    let phrase = match mode {
        RootMode::Phrase => typed_phrase()?,
        _ => made_phrase(phrase_notice)?,
    };

    let report = store
        .quorum_start(own, issued_at, &passphrase, &phrase, threshold)
        .map_err(|error| match (mode, error) {
            (RootMode::Phrase, Error::RecoveryMismatch) => anyhow!(phrase::WRONG),
            (_, error) => refuse_quorum(error),
        })?;
    after_rotation(&store, key_file, own, &report)?;
    println!("{}", started_notice(threshold, members.len()));
    Ok(())
}

pub(crate) async fn quorum_rotate(
    args: NodeArgs,
    dir: PathBuf,
    issued_at: u64,
    yes: bool,
) -> Result<()> {
    online(&args).await?;
    let asked = tokio::task::spawn_blocking(move || {
        rotate::permitted(yes, stdin().is_terminal(), || {
            eprint!("{}", rotate::question());
            read_line(stdin().lock())
        })
        .map_err(|refusal| anyhow!(refusal))?;
        let passphrase = unlock().map_err(ask_failed)?;
        Ok::<_, anyhow::Error>((Arc::new(passphrase), typed_phrase()?))
    });
    let (passphrase, phrase) = asked.await??;
    let (own, collected) = collect(args.clone(), &dir, passphrase.clone()).await?;

    let (root, key_file) = (dir.clone(), args.key_file.clone());
    tokio::task::spawn_blocking(move || {
        let store = root_store(&root);
        let report = store
            .quorum_rotate(own, issued_at, &passphrase, &phrase, collected)
            .map_err(refuse_quorum)?;
        after_rotation(&store, &key_file, own, &report)
    })
    .await??;
    deliver(args, &dir).await
}

pub(crate) async fn lost_phrase_rotate(
    args: NodeArgs,
    dir: PathBuf,
    issued_at: u64,
    yes: bool,
) -> Result<()> {
    online(&args).await?;
    let early = (dir.clone(), args.key_file.clone());
    let asked = tokio::task::spawn_blocking(move || {
        rotate::permitted(yes, stdin().is_terminal(), || {
            eprint!("{}", rotate::question());
            read_line(stdin().lock())
        })
        .map_err(|refusal| anyhow!(refusal))?;
        let passphrase = Arc::new(unlock().map_err(ask_failed)?);
        let own = load_identity(&early.1)?.id();
        root_store(&early.0)
            .share_call_without_phrase(own, Some(&passphrase))
            .map_err(refuse_holders)?;
        Ok::<_, anyhow::Error>(passphrase)
    });
    let passphrase = asked.await??;
    let (own, collected) = collect_for(args.clone(), &dir, passphrase.clone(), false).await?;

    let (root, key_file) = (dir.clone(), args.key_file.clone());
    tokio::task::spawn_blocking(move || {
        let phrase = made_phrase(lost_phrase_notice)?;
        let store = root_store(&root);
        let report = store
            .quorum_rotate_lost_phrase(own, issued_at, &passphrase, &phrase, collected)
            .map_err(refuse_quorum)?;
        after_rotation(&store, &key_file, own, &report)
    })
    .await??;
    deliver(args, &dir).await
}

pub(crate) async fn quorum_renew(args: NodeArgs) -> Result<()> {
    let dir = std::path::absolute(&args.root_dir)?;
    let (root, key_file) = (dir.clone(), args.key_file.clone());
    let asked = tokio::task::spawn_blocking(move || {
        let store = root_store(&root);
        if store.quorum().map_err(refuse)?.is_none() {
            bail!(RENEW_NEEDS_QUORUM);
        }
        require_services(&key_file)?;
        let passphrase = unlock().map_err(ask_failed)?;
        Ok::<_, anyhow::Error>((Arc::new(passphrase), typed_phrase()?))
    });
    let (passphrase, phrase) = asked.await??;
    let (own, collected) = collect(args.clone(), &dir, passphrase.clone()).await?;

    let root = dir.clone();
    let now = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let state = tokio::task::spawn_blocking(move || {
        root_store(&root)
            .quorum_renew(own, now, Some(&passphrase), &phrase, collected)
            .map_err(refuse_quorum)
    })
    .await??;
    println!("{}", renewed_notice(state.set(), state.devices().len()));
    deliver(args, &dir).await
}

pub(crate) async fn approve_shares(mut requests: ShareRequests) {
    let terminal = stdin().is_terminal();
    let mut lines = terminal.then(stdin_lines);
    while let Some(request) = requests.next().await {
        let Some(lines) = lines.as_mut() else {
            eprintln!(
                "{}{NOT_A_TERMINAL}",
                approval_question(request.peer(), request.code())
            );
            request.reject();
            continue;
        };
        while lines.try_recv().is_ok() {}
        eprint!("{}", approval_question(request.peer(), request.code()));
        match lines.recv().await {
            Some(line) if confirmed(&line) => {
                eprintln!("{}", approval_text(request.approve()));
            }
            _ => {
                request.reject();
                eprintln!("{REJECTED}");
            }
        }
    }
    std::future::pending::<()>().await;
}

pub(crate) fn typed_phrase() -> Result<RecoveryPhrase> {
    let env = phrase_env(std::env::var(ENV));
    ask_phrase(env, prompt()).map_err(|refusal| anyhow!(refusal))
}

pub(crate) fn refuse_quorum(error: Error) -> anyhow::Error {
    match quorum_refusal(&error) {
        Some(text) => anyhow!(text),
        None => refuse(error),
    }
}

pub(crate) async fn collect(
    args: NodeArgs,
    dir: &Path,
    passphrase: Arc<Passphrase>,
) -> Result<(NodeId, CollectedShares)> {
    collect_for(args, dir, passphrase, true).await
}

pub(crate) fn refuse_check(error: Error) -> anyhow::Error {
    match error {
        Error::InvalidCheckFile { path } => {
            anyhow!("{}: {}", path.display(), status::BAD_CHECK_FILE)
        }
        other => refuse_quorum(other),
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use net_core::{Error, NetEvent, NodeId, RecoveryPhrase};
    use zeroize::Zeroizing;

    use super::{
        ALREADY, ASK, NO_TERMINAL, NOT_REPEATED, RENEW_NEEDS_QUORUM, REPEAT, RETYPE_NEEDS_TERMINAL,
        START_NEEDS_TERMINAL, WRONG_PHRASE, approval_question, approval_text, ask_phrase,
        collect_event_line, collect_notice, delivery, phrase_env, phrase_notice, phrase_refusal,
        quorum_refusal, renewed_notice, repeated, start_permitted, start_question, started_notice,
        too_few,
    };

    const FIRST: &str = "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a";
    const SECOND: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";

    fn node(key: &str) -> NodeId {
        key.parse().unwrap()
    }

    const PHRASE: &str = "abacus drop-down zoom yo-yo felt-tip t-shirt abdomen";

    fn no_terminal(_: &'static str) -> io::Result<String> {
        Err(io::Error::other("no terminal"))
    }

    #[test]
    fn the_phrase_comes_from_the_environment_or_from_one_question() {
        let env = phrase_env(Ok(format!("  {PHRASE} ")));
        let phrase = ask_phrase(env, no_terminal).unwrap();
        assert_eq!(*phrase.canonical(), PHRASE);

        let mut asked = Vec::new();
        let typed = ask_phrase(phrase_env(Ok(" ".to_string())), |question| {
            asked.push(question);
            Ok(PHRASE.to_uppercase())
        })
        .unwrap();
        assert_eq!(*typed.canonical(), PHRASE);
        assert_eq!(asked, [ASK]);

        let missing = phrase_env(Err(std::env::VarError::NotPresent));
        assert_eq!(ask_phrase(missing, no_terminal).unwrap_err(), NO_TERMINAL);
    }

    #[test]
    fn without_a_terminal_the_phrase_is_not_asked_and_the_variable_still_gives_it() {
        use crate::passphrase::asked;

        let mut calls = 0;
        let mut never = asked(false, |_| {
            calls += 1;
            Ok(PHRASE.to_string())
        });
        let missing = phrase_env(Err(std::env::VarError::NotPresent));
        assert_eq!(ask_phrase(missing, &mut never).unwrap_err(), NO_TERMINAL);
        let given = ask_phrase(phrase_env(Ok(PHRASE.to_string())), &mut never).unwrap();
        assert_eq!(*given.canonical(), PHRASE);
        let phrase = RecoveryPhrase::parse(PHRASE).unwrap();
        assert_eq!(
            repeated(&phrase, &mut never).unwrap_err(),
            RETYPE_NEEDS_TERMINAL
        );
        drop(never);
        assert_eq!(calls, 0);
    }

    #[test]
    fn a_phrase_that_is_not_valid_is_refused_without_its_words() {
        let short = ask_phrase(None, |_| Ok("abacus zoom".to_string())).unwrap_err();
        assert_eq!(
            short,
            "a recovery phrase has 7 words, and this text has 2. Nothing was changed."
        );
        let wrong = PHRASE.replace("zoom", "zzzz");
        let refusal = ask_phrase(None, |_| Ok(wrong.clone())).unwrap_err();
        assert_eq!(
            refusal,
            "word 3 of the phrase is not a word of the list. Nothing was changed."
        );
        assert!(!refusal.contains("zzzz") && !refusal.contains("abacus"));
        assert!(phrase_refusal(&Error::RecoveryMismatch).contains("not valid"));
    }

    #[test]
    fn the_new_phrase_is_shown_and_must_be_typed_again() {
        let phrase = RecoveryPhrase::parse(PHRASE).unwrap();
        assert!(phrase_notice(&phrase).contains(&format!("\n    {PHRASE}\n")));

        assert_eq!(repeated(&phrase, no_terminal), Err(RETYPE_NEEDS_TERMINAL));
        let mut asked = Vec::new();
        let again = repeated(&phrase, |question| {
            asked.push(question);
            Ok(format!(" {} ", PHRASE.to_uppercase()))
        });
        assert_eq!((again, asked), (Ok(()), vec![REPEAT]));
        let other = PHRASE.replace("abdomen", "zoom");
        assert_eq!(repeated(&phrase, |_| Ok(other.clone())), Err(NOT_REPEATED));
        assert_eq!(
            repeated(&phrase, |_| Ok("abacus".to_string())),
            Err(NOT_REPEATED)
        );
        assert_eq!(approval_text(true), "Approved.");
        assert_eq!(
            approval_text(false),
            "Too late: the request expired, nothing was given."
        );
        let _ = Zeroizing::new(other);
    }

    #[test]
    fn the_start_needs_the_typed_word_or_yes() {
        assert!(start_question().ends_with("Type \"quorum\" to continue: "));
        assert_eq!(start_permitted(true, false, || None), Ok(()));
        assert_eq!(
            start_permitted(false, false, || None),
            Err(START_NEEDS_TERMINAL)
        );
        assert_eq!(
            start_permitted(false, true, || Some("quorum\n".to_string())),
            Ok(())
        );
        assert!(start_permitted(false, true, || Some("yes\n".to_string())).is_err());
    }

    #[test]
    fn a_quorum_needs_two_other_devices_and_a_threshold_of_two_or_more() {
        assert_eq!(too_few(2, 2), None);
        assert_eq!(too_few(3, 2), None);
        assert_eq!(too_few(4, 3), None);
        assert!(too_few(2, 1).unwrap().contains("at least 2 other devices"));
        assert!(too_few(5, 3).unwrap().contains("at least 4 other devices"));
        assert!(too_few(1, 5).is_some());
    }

    #[test]
    fn the_refusals_of_the_core_are_explained() {
        let dir = std::path::PathBuf::from("/r");
        let text = |error: Error| quorum_refusal(&error).unwrap();
        assert_eq!(
            text(Error::NotQuorumMode { dir: dir.clone() }),
            RENEW_NEEDS_QUORUM
        );
        assert_eq!(text(Error::AlreadyQuorumMode { dir }), ALREADY);
        assert_eq!(text(Error::RecoveryMismatch), WRONG_PHRASE);
        assert_eq!(text(Error::SharesDoNotCombine("x")), WRONG_PHRASE);
        assert!(text(Error::TooFewShares { have: 0, need: 1 }).starts_with("0 of the 1 devices"));
        let few = Error::TooFewDevices {
            threshold: 2,
            have: 1,
            need: 2,
        };
        assert!(text(few).contains("this identity has 1"));
        assert_eq!(quorum_refusal(&Error::KeyLogFull), None);
    }

    #[test]
    fn a_device_that_gives_no_share_is_one_line_and_the_question_shows_the_peer() {
        let peer = node(FIRST);
        let line = collect_event_line(&NetEvent::ShareSyncFailed {
            peer,
            reason: "the device did not give its share",
        });
        assert_eq!(
            line.unwrap(),
            "  [bf585af6f8] no share: the device did not give its share"
        );
        assert_eq!(
            collect_event_line(&NetEvent::EventsMissed { missed: 1 }),
            None
        );

        let question = approval_question(peer, "012345");
        assert!(question.contains("[?] bf585af6f8 asks for the recovery share"));
        assert!(question.contains("Code: 012345\n"));
        assert!(question.ends_with("Give the share? [y/N]: "));
        let notice = collect_notice("012345", 1);
        assert!(notice.starts_with("Code: 012345\n"));
        assert!(notice.contains("on one of your devices"));
        assert!(collect_notice("012345", 2).contains("on 2 of your devices"));
    }

    #[test]
    fn the_delivery_is_enough_only_with_the_threshold_less_one_devices() {
        let all = [node(FIRST), node(SECOND)];

        let both = delivery(2, &all, &all, &[]);
        assert_eq!(both.text, "2 of 2 devices have their new share.");
        assert!(both.enough);

        let one = delivery(2, &all, &all[1..], &[]);
        assert!(one.enough);
        assert!(
            one.text
                .starts_with("1 of 2 devices have their new share.\nStill without it: bf585af6f8.")
        );

        let none = delivery(2, &all, &[], &[]);
        assert!(!none.enough);
        assert!(none.text.starts_with(
            "WARNING: THE CHANGE IS MADE, BUT ONLY 0 OF 2 DEVICES HAVE THEIR NEW SHARE, AND 1 ARE NEEDED."
        ));
        assert!(
            none.text
                .contains("Without a share: bf585af6f8, ea4a6c63e2.")
        );

        let short = delivery(3, &all, &all[..1], &[]);
        assert!(!short.enough);
        assert!(short.text.contains("ONLY 1 OF 2") && short.text.contains("AND 2 ARE NEEDED"));
        assert!(
            delivery(2, &all, &[node(FIRST), node(FIRST)], &[])
                .text
                .starts_with("1 of 2")
        );
    }

    #[test]
    fn the_notices_name_the_threshold_the_set_and_the_devices() {
        assert_eq!(
            started_notice(2, 3),
            "The identity is in quorum mode: any 2 of your recovery phrase and 3 devices restore the next root key."
        );
        assert_eq!(
            renewed_notice(4, 3),
            "New set of shares number 4 for 3 devices. The next root key did not change."
        );
    }
}
