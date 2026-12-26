use std::{
    fmt,
    sync::{Mutex, MutexGuard, PoisonError},
};

use net_core::{
    DeviceName, Error, Identity, Locations, Passphrase, RecoveryPhrase, RootStore, SharedRelay,
};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::bridge::{IdentityState, read_identity};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Refusal {
    Mismatch,
    Exists,
    NoDraft,
    NoName,
    NotChecked,
    Core { message: String },
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::Core {
            message: error.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Check {
    Matches,
    Differs { position: usize },
    Refused { message: String },
}

pub struct Draft {
    passphrase: Passphrase,
    phrase: RecoveryPhrase,
    name: Option<DeviceName>,
    checked: bool,
}

impl fmt::Debug for Draft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Draft(..)")
    }
}

#[derive(Default)]
pub struct Planting(Mutex<Option<Draft>>);

impl fmt::Debug for Planting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Planting(..)")
    }
}

impl Planting {
    fn draft(&self) -> MutexGuard<'_, Option<Draft>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn start(
        &self,
        store: &RootStore,
        passphrase: Zeroizing<String>,
        repeat: Zeroizing<String>,
    ) -> Result<(), Refusal> {
        self.begin(store, passphrase, repeat, RecoveryPhrase::generate)
    }

    #[cfg(test)]
    pub fn start_with(
        &self,
        store: &RootStore,
        passphrase: Zeroizing<String>,
        phrase: &str,
    ) -> Result<(), Refusal> {
        let repeat = passphrase.clone();
        self.begin(store, passphrase, repeat, || RecoveryPhrase::parse(phrase))
    }

    fn begin(
        &self,
        store: &RootStore,
        mut passphrase: Zeroizing<String>,
        repeat: Zeroizing<String>,
        phrase: impl FnOnce() -> Result<RecoveryPhrase, Error>,
    ) -> Result<(), Refusal> {
        self.cancel();
        match store.status() {
            Err(Error::NoRoot { .. }) => {}
            Ok(_) => return Err(Refusal::Exists),
            Err(error) => return Err(error.into()),
        }
        if *passphrase != *repeat {
            return Err(Refusal::Mismatch);
        }
        let passphrase = Passphrase::new(std::mem::take(&mut *passphrase));
        passphrase.check_new()?;
        let phrase = phrase()?;
        *self.draft() = Some(Draft {
            passphrase,
            phrase,
            name: None,
            checked: false,
        });
        Ok(())
    }

    pub fn name(&self, name: String) -> Result<(), Refusal> {
        let name = DeviceName::try_from(name)?;
        let mut draft = self.draft();
        let draft = draft.as_mut().ok_or(Refusal::NoDraft)?;
        draft.name = Some(name);
        Ok(())
    }

    pub fn phrase(&self) -> Result<Vec<String>, Refusal> {
        let draft = self.draft();
        let draft = draft.as_ref().ok_or(Refusal::NoDraft)?;
        if draft.name.is_none() {
            return Err(Refusal::NoName);
        }
        Ok(draft
            .phrase
            .canonical()
            .split(' ')
            .map(str::to_string)
            .collect())
    }

    pub fn check(&self, typed: Zeroizing<String>) -> Result<Check, Refusal> {
        let mut draft = self.draft();
        let draft = draft.as_mut().ok_or(Refusal::NoDraft)?;
        draft.checked = false;
        let typed = match RecoveryPhrase::parse(&typed) {
            Ok(typed) => typed,
            Err(error) => {
                return Ok(Check::Refused {
                    message: error.to_string(),
                });
            }
        };
        Ok(match draft.phrase.first_difference(&typed) {
            Some(position) => Check::Differs { position },
            None => {
                draft.checked = true;
                Check::Matches
            }
        })
    }

    pub fn take_checked(&self) -> Result<Draft, Refusal> {
        let mut draft = self.draft();
        match draft.as_ref() {
            None => Err(Refusal::NoDraft),
            Some(held) if !held.checked => Err(Refusal::NotChecked),
            Some(held) if held.name.is_none() => Err(Refusal::NoName),
            Some(_) => draft.take().ok_or(Refusal::NoDraft),
        }
    }

    pub fn cancel(&self) {
        self.draft().take();
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.draft().is_none()
    }
}

pub fn finish(
    store: &RootStore,
    locations: &Locations,
    draft: Draft,
    shared: Option<&SharedRelay>,
    now: u64,
) -> Result<IdentityState, Refusal> {
    let Draft {
        passphrase,
        phrase,
        name,
        ..
    } = draft;
    let name = name.ok_or(Refusal::NoName)?;
    let phrase = phrase.typed_by_person();

    store.init_with_phrase(&passphrase, &phrase, now)?;
    let node = Identity::load_or_create(&locations.key_file)?.id();
    store.own_device(node, &locations.proof_file(), name, now, Some(&passphrase))?;
    if let Some(relay) = shared {
        locations.use_shared_relay(store, relay, node, Some(&passphrase))?;
    }
    Ok(read_identity(store, locations, now))
}

pub fn name_hint<const N: usize>(names: [Option<String>; N]) -> String {
    names
        .into_iter()
        .flatten()
        .map(|name| name.trim().to_string())
        .find(|name| !name.is_empty() && DeviceName::try_from(name.clone()).is_ok())
        .unwrap_or_default()
}
