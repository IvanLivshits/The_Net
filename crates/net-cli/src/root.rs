use std::{
    io::{IsTerminal, stdin},
    path::{Path, PathBuf},
    time::SystemTime,
};

use anyhow::{Result, anyhow, bail};
use net_core::{DeviceProof, Error, PersonId, RootMode, RootSlot, RootStore};
use zeroize::Zeroizing;

use crate::{
    ask_failed,
    cli::default_root_dir,
    clock::seconds_since_epoch,
    context::NodeArgs,
    input::read_backups,
    not_saved,
    output::{
        IMPORT_NEEDS_TERMINAL, backup_notice, backup_passphrase_refusal, export_warning,
        file_exists, identity_exists, import_notice, import_prompt, input_refusal, stale_question,
        status_text,
    },
    pair_output::CLOCK,
    passphrase::{PassphraseError, choose, choose_backup, unlock, unlock_backup},
    phrase::{self, init_notice, no_next_file, root_store},
    quorum::{self, ask_phrase, lost_phrase_rotate, phrase_env, quorum_rotate, refuse_quorum},
    refuse,
    reset::{self, read_line},
    rotate::{self, NO_BUNDLE, bundle_notice, no_device, pick},
    status,
};

pub(crate) async fn root_init(root_dir: Option<PathBuf>) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let store = root_store(&dir);
    let target = dir.clone();

    let id = tokio::task::spawn_blocking(move || init(&store, &target)).await??;
    println!("{id}");
    eprintln!("{}", init_notice(&dir));
    Ok(())
}

pub(crate) fn init(store: &RootStore, dir: &Path) -> Result<PersonId> {
    vacant(store, dir)?;
    let env = phrase_env(std::env::var(quorum::ENV));
    if env.is_none() && !stdin().is_terminal() {
        bail!(phrase::INIT_NEEDS_TERMINAL);
    }
    let given = env
        .map(|text| ask_phrase(Some(text), rpassword::prompt_password))
        .transpose()
        .map_err(|refusal| anyhow!(refusal))?;
    let passphrase = choose().map_err(ask_failed)?;
    let phrase = match given {
        Some(phrase) => phrase,
        None => phrase::made_phrase(phrase::notice)?,
    };
    let now = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    store
        .init_with_phrase(&passphrase, &phrase, now)
        .map_err(refuse)
}

pub(crate) fn refuse_check(error: Error) -> anyhow::Error {
    match error {
        Error::InvalidCheckFile { path } => {
            anyhow!("{}: {}", path.display(), status::BAD_CHECK_FILE)
        }
        other => refuse_quorum(other),
    }
}

pub(crate) async fn root_show(root_dir: Option<PathBuf>) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let store = root_store(&dir);

    match tokio::task::spawn_blocking(move || store.status()).await? {
        Ok(status) => {
            println!("{}", status_text(&status, &dir));
            Ok(())
        }
        Err(error) => Err(refuse(error)),
    }
}

pub(crate) async fn root_export(root_dir: Option<PathBuf>, slot: RootSlot) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let store = root_store(&dir);

    let text = tokio::task::spawn_blocking(move || export(&store, slot)).await??;
    eprintln!("{}", export_warning(slot));
    println!("{}", text.as_str());
    Ok(())
}

pub(crate) fn export(store: &RootStore, slot: RootSlot) -> Result<Zeroizing<String>> {
    if slot == RootSlot::Next
        && let Some(refusal) = no_next_file(store.mode().map_err(refuse)?)
    {
        bail!(refusal);
    }
    match store.export(slot, None) {
        Err(Error::PassphraseRequired) => {
            let passphrase = unlock().map_err(ask_failed)?;
            store.export(slot, Some(&passphrase)).map_err(refuse)
        }
        other => other.map_err(refuse),
    }
}

pub(crate) fn export_file(dir: &Path, out: &Path) -> Result<String> {
    let store = root_store(dir);
    let status = store.status().map_err(refuse)?;
    if status.mode() == RootMode::Quorum {
        return Err(refuse(Error::NoBackupInQuorumMode {
            dir: dir.to_path_buf(),
        }));
    }
    if out.try_exists()? {
        bail!(file_exists(out));
    }
    let passphrase = match status.encrypted() {
        true => Some(unlock().map_err(ask_failed)?),
        false => None,
    };
    store.load_current(passphrase.as_ref()).map_err(refuse)?;
    let backup_passphrase = choose_backup().map_err(backup_ask_failed)?;
    store
        .export_backup(out, passphrase.as_ref(), &backup_passphrase)
        .map_err(refuse)?;
    Ok(backup_notice(out, status.mode()))
}

pub(crate) fn backup_ask_failed(error: PassphraseError) -> anyhow::Error {
    anyhow!(backup_passphrase_refusal(&error))
}

pub(crate) fn import_file(
    store: &RootStore,
    dir: &Path,
    file: &Path,
    expect: Option<&PersonId>,
    yes: bool,
) -> Result<PersonId> {
    vacant(store, dir)?;
    let info = store.backup_info(file).map_err(refuse)?;
    reset::typed(
        "yes",
        IMPORT_NEEDS_TERMINAL,
        yes,
        stdin().is_terminal(),
        || {
            eprint!("{}", stale_question(&info));
            read_line(stdin().lock())
        },
    )
    .map_err(|refusal| anyhow!(refusal))?;
    let backup_passphrase = unlock_backup().map_err(backup_ask_failed)?;
    let passphrase = choose().map_err(ask_failed)?;
    store
        .import_backup(file, &backup_passphrase, expect, &passphrase)
        .map_err(refuse)
}

pub(crate) async fn root_import(
    root_dir: Option<PathBuf>,
    expect: Option<PersonId>,
    from: Option<PathBuf>,
    yes: bool,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let store = root_store(&dir);
    let target = dir.clone();

    let id = tokio::task::spawn_blocking(move || match from {
        Some(file) => import_file(&store, &target, &file, expect.as_ref(), yes),
        None => import(&store, &target, expect.as_ref()),
    })
    .await??;
    println!("{id}");
    eprintln!("{}", import_notice(&dir));
    Ok(())
}

pub(crate) fn import(store: &RootStore, dir: &Path, expect: Option<&PersonId>) -> Result<PersonId> {
    vacant(store, dir)?;

    let input = stdin();
    let terminal = input.is_terminal();
    let backups = read_backups(input.lock(), |slot| {
        if terminal {
            eprintln!("{}", import_prompt(slot));
        }
    })
    .map_err(|error| anyhow!(input_refusal(&error)))?;
    let passphrase = choose().map_err(ask_failed)?;

    store
        .import(backups.current(), backups.next(), expect, &passphrase)
        .map_err(refuse)
}

pub(crate) async fn root_rotate(
    root_dir: Option<PathBuf>,
    node: NodeArgs,
    yes: bool,
    lost_phrase: bool,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let issued_at = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let (store, key_file) = (root_store(&dir), node.key_file.clone());
    let mode = tokio::task::spawn_blocking(move || store.mode())
        .await?
        .map_err(refuse)?;
    match (lost_phrase, mode) {
        (true, RootMode::Quorum) => return lost_phrase_rotate(node, dir, issued_at, yes).await,
        (true, RootMode::Phrase) => bail!(quorum::LOST_IN_PHRASE_MODE),
        (true, RootMode::Stored) => bail!(quorum::LOST_NEEDS_QUORUM),
        (false, RootMode::Quorum) => return quorum_rotate(node, dir, issued_at, yes).await,
        (false, _) => {}
    }
    tokio::task::spawn_blocking(move || rotate::rotate(&dir, &key_file, issued_at, yes, mode))
        .await?
}

pub(crate) async fn root_bundle(
    root_dir: Option<PathBuf>,
    wanted: String,
    out: Option<PathBuf>,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let target = out.clone();
    let proof =
        tokio::task::spawn_blocking(move || bundled(&dir, &wanted, target.as_deref())).await??;
    eprintln!("{}", bundle_notice(&proof, out.as_deref()));
    if out.is_none() {
        println!("{proof}");
    }
    Ok(())
}

pub(crate) fn bundled(dir: &Path, wanted: &str, out: Option<&Path>) -> Result<DeviceProof> {
    if let Some(path) = out
        && path.try_exists()?
    {
        bail!(file_exists(path));
    }
    let Some(bundle) = root_store(dir).rotation_bundle().map_err(refuse)? else {
        bail!(NO_BUNDLE);
    };
    let node = pick(wanted, &bundle).map_err(|reason| anyhow!(no_device(&reason)))?;
    let proof = bundle
        .proof_for(node)
        .ok_or_else(|| anyhow!(no_device(&rotate::NoDevice::Unknown(wanted.to_string()))))?;
    if let Some(path) = out {
        proof.save(path).map_err(not_saved)?;
    }
    Ok(proof)
}

pub(crate) fn vacant(store: &RootStore, dir: &Path) -> Result<()> {
    match store.status() {
        Err(Error::NoRoot { .. }) => Ok(()),
        Ok(_) => bail!(identity_exists(dir)),
        Err(error) => Err(refuse(error)),
    }
}
