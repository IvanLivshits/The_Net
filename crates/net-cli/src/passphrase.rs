use std::{
    env::VarError,
    io::{self, IsTerminal},
};

use net_core::Passphrase;
use zeroize::Zeroizing;

pub const ENV: &str = "NET_ROOT_PASSPHRASE";

const UNLOCK: &str = "Passphrase of the root keys: ";
const NEW: &str = "New passphrase for the root keys (at least 10 characters): ";
const REPEAT: &str = "Repeat the passphrase: ";

pub const BACKUP_ENV: &str = "NET_BACKUP_PASSPHRASE";
const UNLOCK_BACKUP: &str = "Passphrase of the backup: ";
const NEW_BACKUP: &str = "Passphrase for the backup (at least 10 characters): ";

#[derive(Debug)]
pub enum PassphraseError {
    Mismatch,
    NotText,
    NoTerminal,
}

pub fn unlock() -> Result<Passphrase, PassphraseError> {
    unlock_with(from_env(std::env::var(ENV))?, prompt())
}

pub fn choose() -> Result<Passphrase, PassphraseError> {
    choose_with(from_env(std::env::var(ENV))?, prompt())
}

pub fn unlock_backup() -> Result<Passphrase, PassphraseError> {
    asked_once(
        from_env(std::env::var(BACKUP_ENV))?,
        UNLOCK_BACKUP,
        prompt(),
    )
}

pub fn choose_backup() -> Result<Passphrase, PassphraseError> {
    asked_twice(from_env(std::env::var(BACKUP_ENV))?, NEW_BACKUP, prompt())
}

pub fn prompt() -> impl FnMut(&'static str) -> io::Result<String> {
    asked(io::stdin().is_terminal(), rpassword::prompt_password)
}

pub fn asked(
    terminal: bool,
    mut ask: impl FnMut(&'static str) -> io::Result<String>,
) -> impl FnMut(&'static str) -> io::Result<String> {
    move |prompt| {
        if terminal {
            ask(prompt)
        } else {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }
}

fn from_env(value: Result<String, VarError>) -> Result<Option<String>, PassphraseError> {
    match value {
        Ok(text) if text.is_empty() => Ok(None),
        Ok(text) => Ok(Some(text)),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(PassphraseError::NotText),
    }
}

fn unlock_with(
    env: Option<String>,
    ask: impl FnMut(&'static str) -> io::Result<String>,
) -> Result<Passphrase, PassphraseError> {
    asked_once(env, UNLOCK, ask)
}

fn choose_with(
    env: Option<String>,
    ask: impl FnMut(&'static str) -> io::Result<String>,
) -> Result<Passphrase, PassphraseError> {
    asked_twice(env, NEW, ask)
}

fn asked_once(
    env: Option<String>,
    prompt: &'static str,
    mut ask: impl FnMut(&'static str) -> io::Result<String>,
) -> Result<Passphrase, PassphraseError> {
    match env {
        Some(text) => Ok(Passphrase::new(text)),
        None => ask(prompt)
            .map(Passphrase::new)
            .map_err(|_| PassphraseError::NoTerminal),
    }
}

fn asked_twice(
    env: Option<String>,
    new: &'static str,
    mut ask: impl FnMut(&'static str) -> io::Result<String>,
) -> Result<Passphrase, PassphraseError> {
    if let Some(text) = env {
        return Ok(Passphrase::new(text));
    }

    let mut first = Zeroizing::new(ask(new).map_err(|_| PassphraseError::NoTerminal)?);
    let second = Zeroizing::new(ask(REPEAT).map_err(|_| PassphraseError::NoTerminal)?);
    if *first != *second {
        return Err(PassphraseError::Mismatch);
    }
    Ok(Passphrase::new(std::mem::take(&mut *first)))
}

#[cfg(test)]
mod tests {
    use std::{env::VarError, ffi::OsString, io};

    use net_core::{Passphrase, RootStore};

    use super::{NEW, PassphraseError, REPEAT, UNLOCK, choose_with, from_env, unlock_with};

    fn same(test: &str, left: &Passphrase, text: &str) -> bool {
        let dir =
            std::env::temp_dir().join(format!("net-cli-passphrase-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = RootStore::new(&dir);
        store.init(left).unwrap();
        let opened = store.load_current(Some(&Passphrase::new(text.to_string())));
        std::fs::remove_dir_all(&dir).unwrap();
        opened.is_ok()
    }

    #[test]
    fn without_a_terminal_nothing_is_asked_and_a_value_of_the_variable_still_works() {
        use super::{NEW_BACKUP, UNLOCK_BACKUP, asked, asked_once, asked_twice};

        let mut calls = 0;
        let mut never = asked(false, |_| {
            calls += 1;
            Ok("typed passphrase".to_string())
        });
        assert!(matches!(
            unlock_with(None, &mut never),
            Err(PassphraseError::NoTerminal)
        ));
        assert!(matches!(
            choose_with(None, &mut never),
            Err(PassphraseError::NoTerminal)
        ));
        assert!(matches!(
            asked_once(None, UNLOCK_BACKUP, &mut never),
            Err(PassphraseError::NoTerminal)
        ));
        assert!(matches!(
            asked_twice(None, NEW_BACKUP, &mut never),
            Err(PassphraseError::NoTerminal)
        ));
        let given = unlock_with(Some("given passphrase".to_string()), &mut never).unwrap();
        assert!(same("no-terminal", &given, "given passphrase"));
        assert!(choose_with(Some("given passphrase".to_string()), &mut never).is_ok());
        drop(never);
        assert_eq!(calls, 0);

        let mut prompts = Vec::new();
        let typed = unlock_with(
            None,
            asked(true, |prompt| {
                prompts.push(prompt);
                Ok("typed passphrase".to_string())
            }),
        );
        assert!(typed.is_ok());
        assert_eq!(prompts, [UNLOCK]);
    }

    #[test]
    fn the_backup_passphrase_has_its_own_variable_and_prompts() {
        use super::{BACKUP_ENV, ENV, NEW_BACKUP, UNLOCK_BACKUP, asked_once, asked_twice};
        assert_eq!(BACKUP_ENV, "NET_BACKUP_PASSPHRASE");
        assert_ne!(BACKUP_ENV, ENV);

        let mut prompts = Vec::new();
        let typed = asked_twice(None, NEW_BACKUP, |prompt| {
            prompts.push(prompt);
            Ok("typed passphrase".to_string())
        });
        assert!(typed.is_ok());
        assert_eq!(prompts, [NEW_BACKUP, REPEAT]);

        let mut answers = ["one passphrase", "another passphrase"].into_iter();
        let differ = asked_twice(None, NEW_BACKUP, |_| {
            Ok(answers.next().unwrap().to_string())
        });
        assert!(matches!(differ, Err(PassphraseError::Mismatch)));

        let mut prompts = Vec::new();
        let opened = asked_once(None, UNLOCK_BACKUP, |prompt| {
            prompts.push(prompt);
            Ok("typed passphrase".to_string())
        });
        assert!(opened.is_ok());
        assert_eq!(prompts, [UNLOCK_BACKUP]);
        assert!(asked_once(Some("from the env".to_string()), UNLOCK_BACKUP, no_terminal).is_ok());
        assert!(asked_twice(Some("from the env".to_string()), NEW_BACKUP, no_terminal).is_ok());
        assert!(matches!(
            asked_twice(None, NEW_BACKUP, no_terminal),
            Err(PassphraseError::NoTerminal)
        ));
    }

    fn no_terminal(_: &'static str) -> io::Result<String> {
        Err(io::Error::other("no terminal"))
    }

    #[test]
    fn the_environment_gives_the_passphrase_when_it_is_set() {
        assert_eq!(
            from_env(Ok("from the env".to_string())).unwrap().as_deref(),
            Some("from the env")
        );
    }

    #[test]
    fn an_empty_or_missing_variable_gives_no_passphrase() {
        assert_eq!(from_env(Ok(String::new())).unwrap(), None);
        assert_eq!(from_env(Err(VarError::NotPresent)).unwrap(), None);
    }

    #[test]
    fn a_variable_that_is_not_text_is_refused() {
        let error = from_env(Err(VarError::NotUnicode(OsString::new()))).unwrap_err();

        assert!(matches!(error, PassphraseError::NotText));
    }

    #[test]
    fn unlock_asks_once_when_the_environment_gives_nothing() {
        let mut prompts = Vec::new();

        let passphrase = unlock_with(None, |prompt| {
            prompts.push(prompt);
            Ok("typed passphrase".to_string())
        })
        .unwrap();

        assert_eq!(prompts, [UNLOCK]);
        assert_eq!(format!("{passphrase:?}"), "Passphrase(..)");
    }

    #[test]
    fn unlock_does_not_ask_when_the_environment_gives_the_passphrase() {
        let passphrase = unlock_with(Some("from the env".to_string()), no_terminal);

        assert!(passphrase.is_ok());
    }

    #[test]
    fn unlock_without_a_terminal_and_without_the_variable_fails() {
        let error = unlock_with(None, no_terminal).unwrap_err();

        assert!(matches!(error, PassphraseError::NoTerminal));
    }

    #[test]
    fn choose_asks_twice_and_accepts_equal_answers() {
        let mut prompts = Vec::new();

        let passphrase = choose_with(None, |prompt| {
            prompts.push(prompt);
            Ok("typed passphrase".to_string())
        })
        .unwrap();

        assert_eq!(prompts, [NEW, REPEAT]);
        assert!(same("typed", &passphrase, "typed passphrase"));
    }

    #[test]
    fn choose_refuses_answers_that_differ() {
        let mut answers = ["typed passphrase", "typed passphrasf"].into_iter();

        let error = choose_with(None, |_| Ok(answers.next().unwrap().to_string())).unwrap_err();

        assert!(matches!(error, PassphraseError::Mismatch));
    }

    #[test]
    fn choose_does_not_ask_when_the_environment_gives_the_passphrase() {
        let passphrase = choose_with(Some("from the environment".to_string()), no_terminal);

        assert!(same("env", &passphrase.unwrap(), "from the environment"));
    }

    #[test]
    fn choose_without_a_terminal_and_without_the_variable_fails() {
        let error = choose_with(None, no_terminal).unwrap_err();

        assert!(matches!(error, PassphraseError::NoTerminal));
    }

    #[test]
    fn the_test_helper_tells_passphrases_apart() {
        let passphrase = Passphrase::new("typed passphrase".to_string());

        assert!(!same("apart", &passphrase, "typed passphrasf"));
    }
}
