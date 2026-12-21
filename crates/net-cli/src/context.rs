use std::{
    io::{IsTerminal, stdin},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Result, anyhow, bail};
use net_core::{
    CollectedShares, DeviceProof, Error, Events, Identity, Invite, NetEvent, Node, NodeId,
    OpenDirectory, Passphrase, RecoveryPhrase, RelayAddr, RootStore, RotationReport,
};
use zeroize::Zeroizing;

use crate::{
    cli::{default_key_file, default_root_dir},
    devices::{devices_refusal, revoke_refusal, seeded_notice},
    output::{ends_the_node, identity_exists, passphrase_refusal, root_refusal, save_refusal},
    pair_output::pair_refusal,
    passphrase::PassphraseError,
    phrase::{new_phrase, phrase_refusal, root_store},
    proof::{
        beside, catch_up, drop_outdated_list, installed, join_config, node_config, proof_path,
        refresh_own, refuse_proof, require_reach, require_services, seed_bundle, seed_list,
    },
    quorum::{self, ask_phrase, collect_for, phrase_env, quorum_refusal},
    relay,
    rotate::{
        OwnProof, caught_up, next_steps, not_caught_up, own_text, report_text, rotation_refusal,
    },
    status,
};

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

pub(crate) fn not_saved(error: Error) -> anyhow::Error {
    match save_refusal(&error) {
        Some(text) => anyhow!(text),
        None => error.into(),
    }
}

pub(crate) fn ask_failed(error: PassphraseError) -> anyhow::Error {
    anyhow!(passphrase_refusal(&error))
}

pub(crate) fn refuse(error: Error) -> anyhow::Error {
    let text = root_refusal(&error)
        .or_else(|| rotation_refusal(&error))
        .or_else(|| devices_refusal(&error))
        .or_else(|| revoke_refusal(&error));
    match text {
        Some(text) => anyhow!(text),
        None => error.into(),
    }
}

pub(crate) async fn announce(node: &Node, invite: &Invite) -> Result<()> {
    node.announce_invite(invite)
        .await
        .map_err(|error| match error {
            Error::RelayNotRunning => anyhow!(relay::NOT_RUNNING),
            Error::RelayRefusedInvite => anyhow!(relay::INVITE_REFUSED),
            Error::OwnRelayUnreachable => anyhow!(relay::INVITE_NOT_TOLD),
            other => other.into(),
        })
}

pub(crate) async fn online(args: &NodeArgs) -> Result<()> {
    let key_file = args.key_file.clone();
    tokio::task::spawn_blocking(move || require_services(&key_file)).await?
}

pub(crate) async fn bind(args: NodeArgs) -> Result<Node> {
    online(&args).await?;
    let identity = load_identity(&args.key_file)?;
    let config = tokio::task::spawn_blocking(move || {
        own_files(&args.root_dir, &args.key_file, identity.id());
        node_config(
            identity,
            &args.root_dir,
            &args.key_file,
            args.relay,
            args.port,
        )
    })
    .await??;
    Ok(Node::bind(config).await?)
}

pub(crate) async fn bind_for(args: NodeArgs, invites: &[Invite]) -> Result<Node> {
    let copies = invites
        .iter()
        .map(|invite| Invite::parse(&invite.to_text()))
        .collect::<std::result::Result<Vec<Invite>, _>>()?;
    let identity = load_identity(&args.key_file)?;
    let config = tokio::task::spawn_blocking(move || {
        require_reach(&args.key_file, &copies)?;
        own_files(&args.root_dir, &args.key_file, identity.id());
        join_config(
            identity,
            &args.root_dir,
            &args.key_file,
            args.relay,
            args.port,
            &copies,
        )
    })
    .await??;
    Ok(Node::bind(config).await?)
}

pub(crate) fn own_files(root_dir: &Path, key_file: &Path, own: NodeId) {
    match catch_up(&root_store(root_dir), key_file, own) {
        Ok((replaced, list)) => {
            if replaced {
                eprintln!("{}", caught_up(&proof_path(key_file)));
            }
            if let Some(list) = list {
                eprintln!("{}", seeded_notice(&list));
            }
        }
        Err(error) => eprintln!("{}", not_caught_up(&error)),
    }
}

pub(crate) async fn print_events(mut events: Events, line_of: fn(&NetEvent) -> Option<String>) {
    while let Some(event) = events.next().await {
        if let Some(line) = line_of(&event) {
            println!("{line}");
        }
        if ends_the_node(&event) {
            return;
        }
    }
}

pub(crate) fn vacant(store: &RootStore, dir: &Path) -> Result<()> {
    match store.status() {
        Err(Error::NoRoot { .. }) => Ok(()),
        Ok(_) => bail!(identity_exists(dir)),
        Err(error) => Err(refuse(error)),
    }
}

pub(crate) fn typed_phrase() -> Result<RecoveryPhrase> {
    let env = phrase_env(std::env::var(quorum::ENV));
    ask_phrase(env, rpassword::prompt_password).map_err(|refusal| anyhow!(refusal))
}

pub(crate) fn made_phrase(
    notice: fn(&RecoveryPhrase) -> Zeroizing<String>,
) -> Result<RecoveryPhrase> {
    new_phrase(
        phrase_env(std::env::var(quorum::ENV)),
        stdin().is_terminal(),
        RecoveryPhrase::generate,
        notice,
        |text| println!("{text}"),
        rpassword::prompt_password,
    )
    .map_err(|refusal| anyhow!(refusal))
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

pub(crate) fn refuse_phrase(error: Error) -> anyhow::Error {
    match phrase_refusal(&error) {
        Some(text) => anyhow!(text),
        None => refuse(error),
    }
}

pub(crate) fn refuse_check(error: Error) -> anyhow::Error {
    match error {
        Error::InvalidCheckFile { path } => {
            anyhow!("{}: {}", path.display(), status::BAD_CHECK_FILE)
        }
        other => refuse_quorum(other),
    }
}

pub(crate) fn refuse_pair(error: Error) -> anyhow::Error {
    match pair_refusal(&error) {
        Some(text) => anyhow!(text),
        None => error.into(),
    }
}
