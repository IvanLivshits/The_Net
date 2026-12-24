use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::{
    domain::{RECOVERY_ED25519, RECOVERY_ML_DSA, RECOVERY_SALT, RECOVERY_SHARE, Tag, hash},
    error::{Error, Result},
    phrase::RecoveryPhrase,
    root::{RootKey, RootPublicKey},
    rotation::KeyLog,
    shamir::{self, DISAGREE, NO_SHARES, PHRASE_X, Share},
};

const SEED: usize = 32;
const ARGON2_VERSION: Version = Version::V0x13;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Recipe {
    memory_kib: u32,
    passes: u32,
    lanes: u32,
    test: bool,
    salt: Tag,
    ed25519: Tag,
    ml_dsa: Tag,
    share: Tag,
}

pub(crate) const V1: Recipe = Recipe {
    memory_kib: 512 * 1024,
    passes: 8,
    lanes: 1,
    test: false,
    salt: RECOVERY_SALT,
    ed25519: RECOVERY_ED25519,
    ml_dsa: RECOVERY_ML_DSA,
    share: RECOVERY_SHARE,
};

#[cfg(any(test, debug_assertions))]
pub(crate) const SMALL: Recipe = Recipe {
    memory_kib: 64,
    passes: 2,
    lanes: 1,
    test: true,
    ..V1
};

const VERSIONS: [Recipe; 1] = [V1];

impl Recipe {
    fn salt(&self, current: &RootPublicKey, seq: u32) -> [u8; 32] {
        let mut bytes = current.to_canonical_bytes();
        bytes.extend_from_slice(&seq.to_be_bytes());
        hash(self.salt, &bytes)
    }

    fn seed(&self, phrase: &RecoveryPhrase, salt: &[u8; 32]) -> Result<Zeroizing<[u8; SEED]>> {
        let params = Params::new(self.memory_kib, self.passes, self.lanes, Some(SEED))
            .map_err(|_| Error::RecoveryDerivation)?;
        let mut seed = Zeroizing::new([0u8; SEED]);
        Argon2::new(Algorithm::Argon2id, ARGON2_VERSION, params)
            .hash_password_into(phrase.canonical().as_bytes(), salt, seed.as_mut_slice())
            .map_err(|_| Error::RecoveryDerivation)?;
        Ok(seed)
    }

    fn key_seeds(&self, seed: &[u8; SEED]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        (
            Zeroizing::new(hash(self.ed25519, seed)),
            Zeroizing::new(hash(self.ml_dsa, seed)),
        )
    }

    pub(crate) fn key(&self, seed: &[u8; SEED]) -> Result<RootKey> {
        let (ed25519, ml_dsa) = self.key_seeds(seed);
        RootKey::hybrid_from_seeds(&ed25519, &ml_dsa)
    }

    fn share(&self, seed: &[u8; SEED], set: u32) -> Zeroizing<[u8; 32]> {
        let mut bytes = Zeroizing::new([0u8; SEED + 4]);
        #[expect(
            clippy::indexing_slicing,
            reason = "the array has SEED + 4 bytes, and the two ranges split it at SEED"
        )]
        {
            bytes[..SEED].copy_from_slice(seed);
            bytes[SEED..].copy_from_slice(&set.to_be_bytes());
        }
        Zeroizing::new(hash(self.share, bytes.as_slice()))
    }

    pub(crate) fn test(&self) -> bool {
        self.test
    }

    pub(crate) fn next_key(
        &self,
        phrase: &RecoveryPhrase,
        current: &RootPublicKey,
        seq: u32,
    ) -> Result<RootKey> {
        let seed = self.seed(phrase, &self.salt(current, seq))?;
        self.key(&seed)
    }
}

impl Recipe {
    #[cfg(test)]
    fn phrase_share(
        &self,
        phrase: &RecoveryPhrase,
        current: &RootPublicKey,
        seq: u32,
        set: u32,
    ) -> Result<Zeroizing<[u8; 32]>> {
        let seed = self.seed(phrase, &self.salt(current, seq))?;
        Ok(self.share(&seed, set))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one split of a new seed: the phrase, the key and its number, the threshold, the holders and the set are data of the format, and the tests give the random source"
    )]
    pub(crate) fn create(
        &self,
        phrase: &RecoveryPhrase,
        current: &RootPublicKey,
        seq: u32,
        threshold: u8,
        xs: &[u8],
        set: u32,
        random: impl FnMut(&mut [u8; SEED]) -> Result<()>,
    ) -> Result<(RootKey, Vec<Share>)> {
        let given = || self.seed_for(phrase, current, seq);
        self.split(given, threshold, xs, set, random)
    }

    pub(crate) fn seed_for(
        &self,
        phrase: &RecoveryPhrase,
        current: &RootPublicKey,
        seq: u32,
    ) -> Result<Zeroizing<[u8; SEED]>> {
        self.seed(phrase, &self.salt(current, seq))
    }

    pub(crate) fn create_from(
        &self,
        phrase_seed: &[u8; SEED],
        threshold: u8,
        xs: &[u8],
        set: u32,
        random: impl FnMut(&mut [u8; SEED]) -> Result<()>,
    ) -> Result<(RootKey, Vec<Share>)> {
        let given = || Ok(Zeroizing::new(*phrase_seed));
        self.split(given, threshold, xs, set, random)
    }

    fn split(
        &self,
        phrase_seed: impl FnOnce() -> Result<Zeroizing<[u8; SEED]>>,
        threshold: u8,
        xs: &[u8],
        set: u32,
        mut random: impl FnMut(&mut [u8; SEED]) -> Result<()>,
    ) -> Result<(RootKey, Vec<Share>)> {
        shamir::check_split(threshold, xs, &[PHRASE_X])?;
        let mut seed = Zeroizing::new([0u8; SEED]);
        random(&mut seed)?;
        let key = self.key(&seed)?;
        let given = self.share(&*phrase_seed()?, set);
        let shares = shamir::split_with(&seed, threshold, xs, &[(PHRASE_X, &given)], set, random)?;
        Ok((key, shares))
    }

    fn combined(
        &self,
        phrase: Option<&Zeroizing<[u8; SEED]>>,
        shares: &[Share],
        log: &KeyLog,
    ) -> Result<(Zeroizing<[u8; SEED]>, RootKey)> {
        let seed = match phrase {
            Some(phrase) => {
                let first = shares.first().ok_or(Error::SharesDoNotCombine(NO_SHARES))?;
                let y = self.share(phrase, first.set());
                let own = Share::new(first.set(), first.threshold(), PHRASE_X, y)?;
                let all: Vec<&Share> = std::iter::once(&own).chain(shares).collect();
                shamir::combine(&all)?
            }
            None => shamir::combine(shares)?,
        };
        let key = self.key(&seed)?;
        if !log.commits_to(&key.public()) {
            return Err(Error::RecoveryMismatch);
        }
        Ok((seed, key))
    }

    fn of_phrase(&self, phrase: &RecoveryPhrase, log: &KeyLog) -> Result<Zeroizing<[u8; SEED]>> {
        let seq = log.root_seq().saturating_add(1);
        self.seed(phrase, &self.salt(log.current(), seq))
    }

    pub(crate) fn recover(
        &self,
        phrase: Option<&RecoveryPhrase>,
        shares: &[Share],
        log: &KeyLog,
    ) -> Result<RootKey> {
        if phrase.is_some() && shares.is_empty() {
            return Err(Error::SharesDoNotCombine(NO_SHARES));
        }
        let phrase = phrase
            .map(|phrase| self.of_phrase(phrase, log))
            .transpose()?;
        Ok(self.combined(phrase.as_ref(), shares, log)?.1)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one new split of the same seed: the old shares, the key log, the threshold, the holders and the set are data of the format, and the tests give the random source"
    )]
    pub(crate) fn renew(
        &self,
        phrase: &RecoveryPhrase,
        shares: &[Share],
        log: &KeyLog,
        threshold: u8,
        xs: &[u8],
        set: u32,
        random: impl FnMut(&mut [u8; SEED]) -> Result<()>,
    ) -> Result<Vec<Share>> {
        shamir::check_split(threshold, xs, &[PHRASE_X])?;
        if shares.is_empty() {
            return Err(Error::SharesDoNotCombine(NO_SHARES));
        }
        let phrase = self.of_phrase(phrase, log)?;
        let (seed, _) = self.combined(Some(&phrase), shares, log)?;
        let given = self.share(&phrase, set);
        shamir::split_with(&seed, threshold, xs, &[(PHRASE_X, &given)], set, random)
    }
}

fn recovered(
    recipes: &[Recipe],
    phrase: Option<&RecoveryPhrase>,
    shares: &[Share],
    log: &KeyLog,
) -> Result<RootKey> {
    let mut last = Error::RecoveryMismatch;
    for recipe in recipes {
        match recipe.recover(phrase, shares, log) {
            Err(error @ (Error::RecoveryMismatch | Error::SharesDoNotCombine(DISAGREE))) => {
                last = error;
            }
            outcome => return outcome,
        }
    }
    Err(last)
}

#[cfg(test)]
pub(crate) fn create(
    phrase: &RecoveryPhrase,
    current: &RootPublicKey,
    seq: u32,
    threshold: u8,
    xs: &[u8],
    set: u32,
) -> Result<(RootKey, Vec<Share>)> {
    V1.create(phrase, current, seq, threshold, xs, set, shamir::os_random)
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "only tests call this short form: the store calls the method of the format version"
    )
)]
pub(crate) fn recover(
    phrase: Option<&RecoveryPhrase>,
    shares: &[Share],
    log: &KeyLog,
) -> Result<RootKey> {
    recovered(&VERSIONS, phrase, shares, log)
}

fn committed(recipes: &[Recipe], phrase: &RecoveryPhrase, log: &KeyLog) -> Result<bool> {
    let seq = log.root_seq().saturating_add(1);
    for recipe in recipes {
        let key = recipe.next_key(phrase, log.current(), seq)?;
        if log.commits_to(&key.public()) {
            return Ok(true);
        }
    }
    Ok(false)
}

impl RecoveryPhrase {
    /// Derives the next root key of a person from this phrase.
    ///
    /// `current` is the root key that signs for the person now, and `seq` is the number of
    /// the rotation that reveals the derived key: 1 at the creation of an identity, and
    /// [`KeyLog::root_seq`] plus 1 for a rotation. The same phrase, key and number give the
    /// same key. The key is always a hybrid.
    ///
    /// The call is slow on purpose: it takes about 2 seconds and 512 MiB of memory. Async
    /// code must run it with `spawn_blocking`.
    pub fn next_key(&self, current: &RootPublicKey, seq: u32) -> Result<RootKey> {
        V1.next_key(self, current, seq)
    }

    /// Tells if this phrase gives the next root key that `log` commits to.
    ///
    /// The check uses no network. It is as slow as [`next_key`](Self::next_key) for each
    /// version of the derivation, so async code must run it with `spawn_blocking`.
    pub fn check(&self, log: &KeyLog) -> Result<bool> {
        committed(&VERSIONS, self, log)
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use crate::{
        error::Result,
        phrase::RecoveryPhrase,
        root::{RootKey, RootPublicKey},
        rotation::KeyLog,
        shamir::{Share, os_random},
    };

    pub(crate) use super::SMALL;

    pub(crate) fn create(
        phrase: &RecoveryPhrase,
        current: &RootPublicKey,
        threshold: u8,
        xs: &[u8],
        set: u32,
    ) -> (RootKey, Vec<Share>) {
        SMALL
            .create(phrase, current, 1, threshold, xs, set, os_random)
            .unwrap()
    }

    pub(crate) fn recover(
        phrase: Option<&RecoveryPhrase>,
        shares: &[Share],
        log: &KeyLog,
    ) -> Result<RootKey> {
        SMALL.recover(phrase, shares, log)
    }
}

#[cfg(test)]
mod tests;
