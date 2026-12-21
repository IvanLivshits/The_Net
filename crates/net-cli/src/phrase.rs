use std::{
    io::{self, IsTerminal, stdin},
    path::Path,
    sync::Arc,
    time::SystemTime,
};

use anyhow::{Result, anyhow, bail};
use net_core::{Error, RecoveryPhrase, RootMode, RootStore};
use zeroize::Zeroizing;

use crate::{
    ask_failed,
    clock::seconds_since_epoch,
    context::{NodeArgs, load_identity},
    pair_output::CLOCK,
    passphrase::{choose, unlock},
    phrase,
    quorum::{self, ask_phrase, collect, phrase_env, repeated, typed_phrase},
    refuse,
    reset::{read_line, typed},
    root::refuse_check,
    rotate::{self, PLAIN_KEYS, no_next},
    status,
};

pub const INIT_NEEDS_TERMINAL: &str = "a new identity gets a recovery phrase that you type again, and standard input is not a terminal. \
     Nothing was written. Set NET_RECOVERY_PHRASE to give a phrase without a terminal.";
pub const NEW_NEEDS_TERMINAL: &str = "a new recovery phrase is typed again, and standard input is not a terminal. \
     Nothing was changed. Set NET_RECOVERY_PHRASE to give a phrase without a terminal.";
pub const WRONG: &str = "this phrase does not match. Nothing was changed.";
pub const ALREADY: &str = "this identity is already in phrase mode. Nothing was changed.";
pub const NOT_PHRASE_MODE: &str = "this identity is not in phrase mode. Nothing was changed.";
pub const START_NEEDS_TERMINAL: &str = "the move to phrase mode needs your answer, and standard input is not a terminal. \
     Nothing was changed. Use `--yes` to continue without the question.";
pub const START_EXPLANATION: &str = "This rotates the root key and moves the identity to phrase mode.\n\
     The next root key is stored on this machine no more: a recovery phrase gives it.\n\
     Your devices get new certificates.";
pub const STARTED: &str =
    "The identity is in phrase mode: `net root rotate` asks for the recovery phrase.";

const CONFIRMATION: &str = "phrase";
#[cfg(debug_assertions)]
const SMALL: &str = "NET_TEST_SMALL_RECOVERY";

pub fn root_store(dir: &Path) -> RootStore {
    #[cfg(debug_assertions)]
    if std::env::var_os(SMALL).is_some_and(|value| value == "1") {
        return RootStore::with_small_recovery(dir);
    }
    RootStore::new(dir)
}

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

pub fn notice(phrase: &RecoveryPhrase) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "Your recovery phrase:\n\n    {}\n\n\
         Write it down now, or keep it in a password manager of your own. It is shown one time.\n\
         Whoever has this phrase controls your identity.\n\
         Without the phrase you cannot rotate the root key.",
        *phrase.canonical()
    ))
}

pub fn new_phrase(
    env: Option<Zeroizing<String>>,
    terminal: bool,
    generate: impl FnOnce() -> Result<RecoveryPhrase, Error>,
    notice: impl FnOnce(&RecoveryPhrase) -> Zeroizing<String>,
    mut show: impl FnMut(&str),
    ask: impl FnMut(&'static str) -> io::Result<String>,
) -> Result<RecoveryPhrase, String> {
    if env.is_some() {
        return ask_phrase(env, ask);
    }
    if !terminal {
        return Err(NEW_NEEDS_TERMINAL.to_string());
    }
    let phrase = generate().map_err(|error| error.to_string())?;
    show(&notice(&phrase));
    repeated(&phrase, ask)?;
    Ok(phrase.typed_by_person())
}

pub fn init_notice(dir: &Path) -> String {
    format!(
        "Root keys stored in {}\n\
         The next root key is not stored: your recovery phrase gives it.\n\
         Keep the phrase off this device.",
        dir.display()
    )
}

pub fn no_next_file(mode: RootMode) -> Option<&'static str> {
    match mode {
        RootMode::Stored => None,
        RootMode::Phrase => Some(
            "this identity is in phrase mode: no file holds the next root key. \
             Your recovery phrase is the backup.",
        ),
        RootMode::Quorum => Some(
            "this identity is in quorum mode: no file holds the next root key. \
             Your recovery phrase and your devices are the backup.",
        ),
    }
}

pub fn phrase_refusal(error: &Error) -> Option<&'static str> {
    match error {
        Error::RecoveryMismatch => Some(WRONG),
        Error::AlreadyPhraseMode { .. } => Some(ALREADY),
        Error::NotPhraseMode { .. } => Some(NOT_PHRASE_MODE),
        _ => None,
    }
}

pub(crate) async fn phrase_check(args: NodeArgs) -> Result<bool> {
    let dir = std::path::absolute(&args.root_dir)?;
    let now = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let root = dir.clone();
    let asked = tokio::task::spawn_blocking(move || {
        let store = root_store(&root);
        match store.mode().map_err(refuse)? {
            RootMode::Stored => bail!(status::NO_PHRASE),
            RootMode::Phrase => {
                let phrase = typed_phrase()?;
                let matches = store.check_phrase(&phrase, now).map_err(refuse_check)?;
                Ok(Err(matches))
            }
            RootMode::Quorum => {
                let passphrase = unlock().map_err(ask_failed)?;
                store.load_current(Some(&passphrase)).map_err(refuse)?;
                Ok(Ok((Arc::new(passphrase), typed_phrase()?)))
            }
        }
    });
    let (passphrase, phrase) = match asked.await?? {
        Err(matches) => return Ok(matches),
        Ok(asked) => asked,
    };
    let (_, collected) = collect(args, &dir, passphrase).await?;
    tokio::task::spawn_blocking(move || {
        root_store(&dir)
            .quorum_check_phrase(&phrase, collected, now)
            .map_err(refuse_check)
    })
    .await?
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

pub(crate) fn refuse_phrase(error: Error) -> anyhow::Error {
    match phrase_refusal(&error) {
        Some(text) => anyhow!(text),
        None => refuse(error),
    }
}

pub(crate) fn phrase_start(dir: &Path, key_file: &Path, issued_at: u64, yes: bool) -> Result<()> {
    let store = root_store(dir);
    let status = store.status().map_err(refuse)?;
    match store.mode().map_err(refuse)? {
        RootMode::Phrase => bail!(phrase::ALREADY),
        RootMode::Quorum => bail!(quorum::ALREADY),
        RootMode::Stored if !status.next_on_device() => bail!(no_next(dir)),
        RootMode::Stored => {}
    }
    phrase::start_permitted(yes, stdin().is_terminal(), || {
        eprint!("{}", phrase::start_question());
        read_line(stdin().lock())
    })
    .map_err(|refusal| anyhow!(refusal))?;

    let passphrase = if status.encrypted() {
        unlock().map_err(ask_failed)?
    } else {
        eprintln!("{PLAIN_KEYS}");
        choose().map_err(ask_failed)?
    };
    let phrase = made_phrase(phrase::notice)?;
    let own = load_identity(key_file)?.id();
    let report = store
        .phrase_start(own, issued_at, &passphrase, &phrase)
        .map_err(refuse_phrase)?;
    rotate::after_rotation(&store, key_file, own, &report)?;
    println!("{}", phrase::STARTED);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, io, path::Path};

    use net_core::{Error, RecoveryPhrase, RootMode};
    use zeroize::Zeroizing;

    use super::{
        ALREADY, INIT_NEEDS_TERMINAL, NEW_NEEDS_TERMINAL, NOT_PHRASE_MODE, START_NEEDS_TERMINAL,
        WRONG, init_notice, new_phrase, no_next_file, notice, phrase_refusal, root_store,
        start_permitted, start_question,
    };
    use crate::{
        quorum::{ASK, NOT_REPEATED, REPEAT, RETYPE_NEEDS_TERMINAL},
        reset::NOT_CONFIRMED,
    };

    const PHRASE: &str = "abacus abdomen abide ablaze able abnormal abrasive";
    const OTHER: &str = "abacus abdomen abide ablaze able abnormal zoom";

    fn phrase() -> RecoveryPhrase {
        RecoveryPhrase::parse(PHRASE).unwrap()
    }

    fn no_terminal(_: &'static str) -> io::Result<String> {
        Err(io::Error::other("no terminal"))
    }

    #[test]
    fn a_phrase_from_the_environment_is_taken_as_it_is_and_never_shown() {
        let shown = RefCell::new(Vec::new());
        let given = new_phrase(
            Some(Zeroizing::new(format!(" {} ", PHRASE.to_uppercase()))),
            false,
            || panic!("no phrase is generated"),
            notice,
            |text| shown.borrow_mut().push(text.to_string()),
            |_| panic!("no question is asked"),
        )
        .unwrap();

        assert_eq!(*given.canonical(), *phrase().canonical());
        assert!(shown.borrow().is_empty());
        let refused = new_phrase(
            Some(Zeroizing::new("abacus".to_string())),
            true,
            || Ok(phrase()),
            notice,
            |_| panic!("nothing is shown"),
            no_terminal,
        )
        .unwrap_err();
        assert_eq!(
            refused,
            "a recovery phrase has 7 words, and this text has 1. Nothing was changed."
        );
    }

    #[test]
    fn a_new_phrase_is_shown_one_time_and_must_be_typed_again() {
        let shown = RefCell::new(Vec::new());
        let asked = RefCell::new(Vec::new());
        let make = |answer: io::Result<String>| {
            let mut answer = Some(answer);
            new_phrase(
                None,
                true,
                || Ok(phrase()),
                notice,
                |text| shown.borrow_mut().push(text.to_string()),
                |question| {
                    asked.borrow_mut().push(question);
                    answer.take().unwrap()
                },
            )
        };

        let made = make(Ok(PHRASE.to_string())).unwrap();

        assert_eq!(*made.canonical(), *phrase().canonical());
        assert_eq!(*shown.borrow(), [notice(&phrase()).to_string()]);
        assert_eq!(*asked.borrow(), [REPEAT]);
        assert_ne!(REPEAT, ASK);
        assert_eq!(make(Ok(OTHER.to_string())).unwrap_err(), NOT_REPEATED);
        assert_eq!(
            make(Err(io::Error::other("no terminal"))).unwrap_err(),
            RETYPE_NEEDS_TERMINAL
        );
        let failed = new_phrase(
            None,
            true,
            || Err(Error::RecoveryMismatch),
            notice,
            |_| panic!("nothing is shown"),
            no_terminal,
        );
        assert!(failed.is_err());
        let refused = new_phrase(
            None,
            false,
            || panic!("no phrase is generated"),
            notice,
            |_| panic!("nothing is shown"),
            no_terminal,
        );
        assert_eq!(refused.unwrap_err(), NEW_NEEDS_TERMINAL);
    }

    #[test]
    fn the_notice_shows_the_phrase_and_says_what_it_is_worth() {
        assert_eq!(
            *notice(&phrase()),
            format!(
                "Your recovery phrase:\n\n    {PHRASE}\n\n\
                 Write it down now, or keep it in a password manager of your own. It is shown one time.\n\
                 Whoever has this phrase controls your identity.\n\
                 Without the phrase you cannot rotate the root key."
            )
        );
        assert_eq!(
            init_notice(Path::new("/home/me/.thenet/root")),
            "Root keys stored in /home/me/.thenet/root\n\
             The next root key is not stored: your recovery phrase gives it.\n\
             Keep the phrase off this device."
        );
        assert!(INIT_NEEDS_TERMINAL.contains("Nothing was written."));
    }

    #[test]
    fn a_start_needs_the_word_or_yes() {
        assert!(start_question().ends_with("Type \"phrase\" to continue: "));
        assert_eq!(start_permitted(true, false, || None), Ok(()));
        assert_eq!(
            start_permitted(false, false, || Some("phrase".to_string())),
            Err(START_NEEDS_TERMINAL)
        );
        assert_eq!(
            start_permitted(false, true, || Some(" phrase\n".to_string())),
            Ok(())
        );
        assert_eq!(
            start_permitted(false, true, || Some("y".to_string())),
            Err(NOT_CONFIRMED)
        );
    }

    #[test]
    fn the_refusals_say_what_is_wrong_and_that_nothing_changed() {
        assert_eq!(
            phrase_refusal(&Error::RecoveryMismatch),
            Some("this phrase does not match. Nothing was changed.")
        );
        assert_eq!(phrase_refusal(&Error::RecoveryMismatch), Some(WRONG));
        let dir = || Path::new("/root").to_path_buf();
        assert_eq!(
            phrase_refusal(&Error::AlreadyPhraseMode { dir: dir() }),
            Some(ALREADY)
        );
        assert_eq!(
            phrase_refusal(&Error::NotPhraseMode { dir: dir() }),
            Some(NOT_PHRASE_MODE)
        );
        assert_eq!(phrase_refusal(&Error::KeyLogFull), None);

        assert_eq!(no_next_file(RootMode::Stored), None);
        assert_eq!(
            no_next_file(RootMode::Phrase),
            Some(
                "this identity is in phrase mode: no file holds the next root key. \
                 Your recovery phrase is the backup."
            )
        );
        assert!(
            no_next_file(RootMode::Quorum)
                .unwrap()
                .ends_with("Your recovery phrase and your devices are the backup.")
        );
    }

    #[test]
    fn a_store_without_the_test_variable_uses_the_real_derivation() {
        let dir = crate::testing::TempDir::new("phrase-real-store");
        let store = root_store(&dir.file("root"));
        assert!(matches!(store.status(), Err(Error::NoRoot { .. })));
    }
}
