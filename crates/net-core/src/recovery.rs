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
        bytes[..SEED].copy_from_slice(seed);
        bytes[SEED..].copy_from_slice(&set.to_be_bytes());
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

    #[allow(clippy::too_many_arguments)]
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

    #[allow(clippy::too_many_arguments)]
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

#[cfg_attr(not(test), expect(dead_code))]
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
mod tests {
    use argon2::Version;
    use sha2::{Digest, Sha256};

    use super::{
        ARGON2_VERSION, Recipe, V1, VERSIONS, committed, create, recover, recovered, testing::SMALL,
    };
    use crate::{
        domain::frame,
        error::{Error, Result},
        person::InceptionRecord,
        phrase::RecoveryPhrase,
        root::{RootKey, RootPublicKey},
        rotation::KeyLog,
        shamir::{
            BELOW_THRESHOLD, DISAGREE, DUPLICATE_X, LOW_THRESHOLD, MIXED_SETS, NO_SHARES, PHRASE_X,
            RESERVED_X, Share, ZERO_X,
        },
    };

    const PHRASE: &str = "abacus drop-down zoom yo-yo felt-tip t-shirt abdomen";
    const OTHER_PHRASE: &str = "abacus drop-down zoom yo-yo felt-tip t-shirt zoom";

    const SALT: &str = "55f4960f4570105d4a75e9068e9a0ffced8167e3b67fbe30ebdeb74854d56497";
    const SEED: &str = "c3034048838d2290696dc6b63c2063af02c945e755819427dfd6cc7df19ccb7f";
    const ED25519_SEED: &str = "f5c45c28899ee6d37fb28f917c3b009f8b301f91f031f7b0774fd60f61f8764f";
    const ML_DSA_SEED: &str = "6d867dfaf1b9c7831bdd2d63fb9c12b7d7fd0d015d26b20b0ab645adc08346f1";
    const ED25519_PUBLIC: &str = "e5c391c7e9f5dccf2319a4e94dafa7e781a78019671cf2a6a40b7c7667c3e861";
    const SHARE_1: &str = "8c45f8512253a770b4110a008f95fac5b90d3547d1967cdc73ae814686dd542b";
    const V1_SEED: &str = "b3e2504b4da6ffc1ff643e3e90f2fe5d6f16eaef04dbb4767549e208356dbccf";
    const V1_ED25519_PUBLIC: &str =
        "ffe10202b0ef9e4cb28ab9bcac10628d59f0c2278334da3f9f491d4f97ad3bbe";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn phrase() -> RecoveryPhrase {
        RecoveryPhrase::parse(PHRASE).unwrap()
    }

    fn current() -> RootPublicKey {
        RootKey::from_seed([7; 32]).public()
    }

    fn ed25519_public(key: &RootKey) -> String {
        hex(&key.public().to_canonical_bytes()[1..33])
    }

    fn framed(tag: &str, payload: &[u8]) -> [u8; 32] {
        Sha256::digest(frame(tag, payload).unwrap()).into()
    }

    fn log_with(next: &RootPublicKey) -> KeyLog {
        KeyLog::new(InceptionRecord::new(&current(), next), Vec::new()).unwrap()
    }

    #[test]
    fn the_small_recipe_gives_the_golden_values() {
        let salt = SMALL.salt(&current(), 1);
        let seed = SMALL.seed(&phrase(), &salt).unwrap();
        let (ed25519, ml_dsa) = SMALL.key_seeds(&seed);
        let key = SMALL.key(&seed).unwrap();

        assert_eq!((SMALL.memory_kib, SMALL.passes, SMALL.lanes), (64, 2, 1));
        assert_eq!(hex(&salt), SALT);
        assert_eq!(hex(seed.as_slice()), SEED);
        assert_eq!(hex(ed25519.as_slice()), ED25519_SEED);
        assert_eq!(hex(ml_dsa.as_slice()), ML_DSA_SEED);
        assert_eq!(ed25519_public(&key), ED25519_PUBLIC);
        assert_eq!(hex(SMALL.share(&seed, 1).as_slice()), SHARE_1);
        assert_eq!(
            SMALL.next_key(&phrase(), &current(), 1).unwrap().public(),
            key.public()
        );
        assert_eq!(
            key.public(),
            RootKey::from_seeds(*ed25519, *ml_dsa).public()
        );
    }

    #[test]
    fn version_1_is_argon2id_0x13_with_512_mib_8_passes_and_1_lane() {
        assert_eq!(V1.memory_kib, 524_288);
        assert_eq!(V1.passes, 8);
        assert_eq!(V1.lanes, 1);
        assert_eq!(ARGON2_VERSION, Version::V0x13);
        assert_eq!(u32::from(ARGON2_VERSION), 0x13);
        assert_eq!(VERSIONS.len(), 1);
        assert_eq!(
            (
                VERSIONS[0].memory_kib,
                VERSIONS[0].passes,
                VERSIONS[0].lanes
            ),
            (V1.memory_kib, V1.passes, V1.lanes)
        );
    }

    #[test]
    fn each_step_is_sha_256_over_the_frame_of_its_tag() {
        let key = current();
        let mut salted = key.to_canonical_bytes();
        salted.extend_from_slice(&[0, 0, 0, 1]);
        let seed = [0x5a; 32];
        let mut shared = seed.to_vec();
        shared.extend_from_slice(&[0, 0, 1, 2]);

        assert_eq!(V1.salt(&key, 1), framed("thenet/recovery-salt/v1", &salted));
        let (ed25519, ml_dsa) = V1.key_seeds(&seed);
        assert_eq!(*ed25519, framed("thenet/recovery-ed25519/v1", &seed));
        assert_eq!(*ml_dsa, framed("thenet/recovery-ml-dsa/v1", &seed));
        assert_eq!(
            *V1.share(&seed, 0x0102),
            framed("thenet/recovery-share/v1", &shared)
        );
    }

    #[test]
    fn the_seed_is_argon2id_of_the_canonical_phrase() {
        let salt = [3u8; 32];
        let params = argon2::Params::new(64, 2, 1, Some(32)).unwrap();
        let mut expected = [0u8; 32];
        argon2::Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(PHRASE.as_bytes(), &salt, &mut expected)
            .unwrap();
        let typed =
            RecoveryPhrase::parse("  ABACUS drop-down\tzoom yo-yo felt-tip t-shirt abdomen")
                .unwrap();

        assert_eq!(*SMALL.seed(&phrase(), &salt).unwrap(), expected);
        assert_eq!(*SMALL.seed(&typed, &salt).unwrap(), expected);
    }

    #[test]
    fn the_same_inputs_give_the_same_key_and_any_other_input_gives_another_key() {
        let key = SMALL.next_key(&phrase(), &current(), 1).unwrap().public();
        let other_phrase = RecoveryPhrase::parse(OTHER_PHRASE).unwrap();
        let other_current = RootKey::from_seed([8; 32]).public();
        let more_passes = Recipe { passes: 3, ..SMALL };
        let more_memory = Recipe {
            memory_kib: 65,
            ..SMALL
        };

        assert_eq!(
            SMALL.next_key(&phrase(), &current(), 1).unwrap().public(),
            key
        );
        assert_ne!(
            SMALL.next_key(&phrase(), &current(), 2).unwrap().public(),
            key
        );
        assert_ne!(
            SMALL
                .next_key(&phrase(), &other_current, 1)
                .unwrap()
                .public(),
            key
        );
        assert_ne!(
            SMALL
                .next_key(&other_phrase, &current(), 1)
                .unwrap()
                .public(),
            key
        );
        assert_ne!(
            more_passes
                .next_key(&phrase(), &current(), 1)
                .unwrap()
                .public(),
            key
        );
        assert_ne!(
            more_memory
                .next_key(&phrase(), &current(), 1)
                .unwrap()
                .public(),
            key
        );
        assert_ne!(SMALL.salt(&current(), 1), SMALL.salt(&current(), 2));
        assert_ne!(SMALL.salt(&current(), 1), SMALL.salt(&other_current, 1));
    }

    #[test]
    fn the_derived_key_is_a_hybrid_and_its_two_seeds_differ() {
        let seed = SMALL.seed(&phrase(), &SMALL.salt(&current(), 1)).unwrap();
        let (ed25519, ml_dsa) = SMALL.key_seeds(&seed);
        let key = SMALL.key(&seed).unwrap();

        assert_eq!(
            key.public().algorithm(),
            crate::root::RootAlgorithm::Ed25519MlDsa65
        );
        assert_ne!(*ed25519, *ml_dsa);
        assert_ne!(*ed25519, *seed);
        assert_ne!(*ml_dsa, *seed);
    }

    #[test]
    fn the_shares_of_two_sets_differ_and_are_no_key_seed() {
        let seed = SMALL.seed(&phrase(), &SMALL.salt(&current(), 1)).unwrap();
        let (ed25519, ml_dsa) = SMALL.key_seeds(&seed);
        let (first, second) = (SMALL.share(&seed, 1), SMALL.share(&seed, 2));

        assert_ne!(*first, *second);
        assert_eq!(*first, *SMALL.share(&seed, 1));
        for share in [SMALL.share(&seed, 0), first, second] {
            assert_ne!(*share, *ed25519);
            assert_ne!(*share, *ml_dsa);
            assert_ne!(*share, *seed);
        }
        assert_ne!(*SMALL.share(&[1; 32], 1), *SMALL.share(&[2; 32], 1));
    }

    #[test]
    fn the_check_is_true_only_for_the_phrase_that_the_log_commits_to() {
        let next = SMALL.next_key(&phrase(), &current(), 1).unwrap();
        let log = log_with(&next.public());
        let other = RecoveryPhrase::parse(OTHER_PHRASE).unwrap();

        assert!(committed(&[SMALL], &phrase(), &log).unwrap());
        assert!(!committed(&[SMALL], &other, &log).unwrap());
        assert!(!committed(&[], &phrase(), &log).unwrap());

        let random = log_with(&RootKey::generate().unwrap().public());
        assert!(!committed(&[SMALL], &phrase(), &random).unwrap());
        let classical = log_with(&RootKey::from_seed([9; 32]).public());
        assert!(!committed(&[SMALL], &phrase(), &classical).unwrap());
    }

    #[test]
    fn the_check_uses_the_current_key_and_the_next_number_of_the_log() {
        let first = SMALL.next_key(&phrase(), &current(), 1).unwrap();
        let second = SMALL.next_key(&phrase(), &first.public(), 2).unwrap();
        let log = log_with(&first.public())
            .rotate_to(&first, &second.public())
            .unwrap();
        assert_eq!(log.root_seq(), 1);

        assert!(committed(&[SMALL], &phrase(), &log).unwrap());

        for wrong in [
            SMALL.next_key(&phrase(), &first.public(), 1).unwrap(),
            SMALL.next_key(&phrase(), &first.public(), 3).unwrap(),
            SMALL.next_key(&phrase(), &current(), 2).unwrap(),
        ] {
            let log = log_with(&first.public())
                .rotate_to(&first, &wrong.public())
                .unwrap();
            assert!(!committed(&[SMALL], &phrase(), &log).unwrap());
        }
    }

    #[test]
    fn the_check_tries_each_version_in_turn() {
        let newer = Recipe { passes: 3, ..SMALL };
        let next = newer.next_key(&phrase(), &current(), 1).unwrap();
        let log = log_with(&next.public());

        assert!(!committed(&[SMALL], &phrase(), &log).unwrap());
        assert!(committed(&[SMALL, newer], &phrase(), &log).unwrap());
        assert!(committed(&[newer, SMALL], &phrase(), &log).unwrap());
    }

    #[test]
    fn settings_that_argon2id_refuses_give_an_error_without_a_secret() {
        let too_small = Recipe {
            memory_kib: 1,
            ..SMALL
        };
        let no_passes = Recipe { passes: 0, ..SMALL };
        let next = SMALL.next_key(&phrase(), &current(), 1).unwrap();

        for recipe in [too_small, no_passes] {
            let error = recipe.next_key(&phrase(), &current(), 1).unwrap_err();
            assert!(matches!(error, Error::RecoveryDerivation), "{error}");
            assert_eq!(
                error.to_string(),
                "the key could not be derived from the recovery phrase"
            );
            let error =
                committed(&[recipe, SMALL], &phrase(), &log_with(&next.public())).unwrap_err();
            assert!(matches!(error, Error::RecoveryDerivation), "{error}");
        }
    }

    #[test]
    fn a_derived_key_shows_no_seed_in_debug() {
        let seed = SMALL.seed(&phrase(), &SMALL.salt(&current(), 1)).unwrap();
        let (ed25519, ml_dsa) = SMALL.key_seeds(&seed);

        let shown = format!("{:?}", SMALL.key(&seed).unwrap());

        for secret in [seed.as_slice(), ed25519.as_slice(), ml_dsa.as_slice()] {
            assert!(!shown.contains(&hex(secret)), "{shown}");
        }
        assert!(!shown.contains("abacus"), "{shown}");
    }

    const QUORUM_PHRASE_SHARE: &str =
        "8c45f8512253a770b4110a008f95fac5b90d3547d1967cdc73ae814686dd542b";
    const QUORUM_SHARE_1: &str = "13316ea0e0d634656d330bceabb5ca15c25beaf8bab2231131b8860c9cdf8618";
    const QUORUM_SHARE_2: &str = "e6a11a9e1778a20302bdc85a99a65dfb6f45391e9380bcdb8a80f9f5c742f5d1";
    const QUORUM_ED25519_PUBLIC: &str =
        "4860fb45d12f7a2e3ac96358f70d54bbe13d58dfb132ea079e7047ce6cc0248b";

    fn seeded(calls: &mut usize) -> impl FnMut(&mut [u8; 32]) -> Result<()> + '_ {
        move |bytes| {
            for (place, byte) in bytes.iter_mut().enumerate() {
                *byte = (0x40 + place + 0x20 * *calls) as u8;
            }
            *calls += 1;
            Ok(())
        }
    }

    fn quorum(threshold: u8, xs: &[u8], seq: u32, set: u32) -> (RootKey, Vec<Share>) {
        SMALL
            .create(
                &phrase(),
                &current(),
                seq,
                threshold,
                xs,
                set,
                seeded(&mut 0),
            )
            .unwrap()
    }

    fn copy(of: &Share) -> Share {
        relabelled(of, of.set(), of.threshold())
    }

    fn relabelled(of: &Share, set: u32, threshold: u8) -> Share {
        Share::new(set, threshold, of.x(), zeroize::Zeroizing::new(*of.y())).unwrap()
    }

    fn picked(shares: &[Share], places: &[usize]) -> Vec<Share> {
        places.iter().map(|place| copy(&shares[*place])).collect()
    }

    fn subsets(of: usize, size: usize) -> Vec<Vec<usize>> {
        (0u32..1 << of)
            .filter(|mask| mask.count_ones() as usize == size)
            .map(|mask| (0..of).filter(|place| mask >> place & 1 == 1).collect())
            .collect()
    }

    fn mismatch(outcome: Result<RootKey>) {
        let error = outcome.unwrap_err();
        assert!(matches!(error, Error::RecoveryMismatch), "{error}");
    }

    fn refused(outcome: Result<RootKey>, expected: &str) {
        let error = outcome.unwrap_err();
        assert!(
            matches!(error, Error::SharesDoNotCombine(reason) if reason == expected),
            "{error}"
        );
    }

    #[test]
    fn a_quorum_with_a_fixed_seed_gives_the_golden_shares_and_key() {
        let mut calls = 0;

        let (key, shares) = SMALL
            .create(&phrase(), &current(), 1, 2, &[1, 2], 1, seeded(&mut calls))
            .unwrap();

        assert_eq!(calls, 1);
        let seed: [u8; 32] = std::array::from_fn(|place| 0x40 + place as u8);
        assert_eq!(key.public(), SMALL.key(&seed).unwrap().public());
        assert_eq!(ed25519_public(&key), QUORUM_ED25519_PUBLIC);
        let of_phrase = SMALL.phrase_share(&phrase(), &current(), 1, 1).unwrap();
        assert_eq!(hex(of_phrase.as_slice()), QUORUM_PHRASE_SHARE);
        assert_eq!(QUORUM_PHRASE_SHARE, SHARE_1);
        assert_eq!(shares.len(), 2);
        for (share, x) in shares.iter().zip([1, 2]) {
            assert_eq!((share.set(), share.threshold(), share.x()), (1, 2, x));
        }
        assert_eq!(hex(shares[0].y()), QUORUM_SHARE_1);
        assert_eq!(hex(shares[1].y()), QUORUM_SHARE_2);
    }

    #[test]
    fn the_phrase_and_one_device_or_two_devices_restore_the_key_and_one_device_does_not() {
        let (key, shares) = quorum(2, &[1, 2], 1, 1);
        let log = log_with(&key.public());

        for place in [0, 1] {
            let one = picked(&shares, &[place]);
            assert_eq!(
                SMALL.recover(Some(&phrase()), &one, &log).unwrap().public(),
                key.public()
            );
            refused(SMALL.recover(None, &one, &log), BELOW_THRESHOLD);
        }
        assert_eq!(
            SMALL.recover(None, &shares, &log).unwrap().public(),
            key.public()
        );
        assert_eq!(
            SMALL
                .recover(Some(&phrase()), &shares, &log)
                .unwrap()
                .public(),
            key.public()
        );
        refused(SMALL.recover(None, &[], &log), NO_SHARES);
        refused(SMALL.recover(Some(&phrase()), &[], &log), NO_SHARES);
    }

    #[test]
    fn with_the_threshold_3_the_phrase_and_any_2_devices_or_any_3_devices_restore_the_key() {
        let (key, shares) = quorum(3, &[1, 2, 3, 4], 1, 1);
        let log = log_with(&key.public());

        for pair in subsets(4, 2) {
            let two = picked(&shares, &pair);
            assert_eq!(
                SMALL.recover(Some(&phrase()), &two, &log).unwrap().public(),
                key.public(),
                "{pair:?}"
            );
            refused(SMALL.recover(None, &two, &log), BELOW_THRESHOLD);
        }
        for three in subsets(4, 3) {
            let chosen = picked(&shares, &three);
            assert_eq!(
                SMALL.recover(None, &chosen, &log).unwrap().public(),
                key.public(),
                "{three:?}"
            );
        }
        for place in 0..4 {
            let one = picked(&shares, &[place]);
            refused(SMALL.recover(Some(&phrase()), &one, &log), BELOW_THRESHOLD);
        }
        assert_eq!(
            SMALL
                .recover(Some(&phrase()), &shares, &log)
                .unwrap()
                .public(),
            key.public()
        );
    }

    #[test]
    fn a_wrong_phrase_gives_an_error_and_never_a_key() {
        let (key, shares) = quorum(2, &[1, 2], 1, 1);
        let log = log_with(&key.public());
        let other = RecoveryPhrase::parse(OTHER_PHRASE).unwrap();

        mismatch(SMALL.recover(Some(&other), &picked(&shares, &[0]), &log));
        mismatch(SMALL.recover(Some(&other), &picked(&shares, &[1]), &log));
        refused(
            SMALL.recover(Some(&other), &picked(&shares, &[1, 0]), &log),
            DISAGREE,
        );
        let (_, three) = quorum(3, &[1, 2, 3], 1, 1);
        refused(SMALL.recover(Some(&other), &three, &log), DISAGREE);
        assert_eq!(
            SMALL
                .recover(Some(&other), &picked(&shares, &[0]), &log)
                .unwrap_err()
                .to_string(),
            "the shares and the phrase do not give the next root key of this person"
        );
    }

    #[test]
    fn shares_with_a_changed_threshold_give_an_error() {
        let (key, shares) = quorum(3, &[1, 2, 3], 1, 1);
        let log = log_with(&key.public());
        let lower: Vec<Share> = shares.iter().map(|share| relabelled(share, 1, 2)).collect();
        let higher: Vec<Share> = shares.iter().map(|share| relabelled(share, 1, 4)).collect();

        mismatch(SMALL.recover(None, &picked(&lower, &[0, 1]), &log));
        mismatch(SMALL.recover(Some(&phrase()), &picked(&lower, &[0]), &log));
        refused(SMALL.recover(None, &higher, &log), BELOW_THRESHOLD);
        assert_eq!(
            SMALL.recover(None, &shares, &log).unwrap().public(),
            key.public()
        );
    }

    #[test]
    fn a_share_of_another_set_gives_an_error() {
        let (key, first) = quorum(2, &[1, 2], 1, 1);
        let (same_key, second) = quorum(2, &[1, 2], 1, 2);
        let log = log_with(&key.public());
        assert_eq!(key.public(), same_key.public());
        assert_ne!(first[0].y(), second[0].y());

        refused(
            SMALL.recover(None, &[copy(&first[0]), copy(&second[1])], &log),
            MIXED_SETS,
        );
        let forged = [copy(&first[0]), relabelled(&second[1], 1, 2)];
        mismatch(SMALL.recover(None, &forged, &log));
        mismatch(SMALL.recover(Some(&phrase()), &forged[1..], &log));
        assert_eq!(
            SMALL
                .recover(Some(&phrase()), &picked(&second, &[1]), &log)
                .unwrap()
                .public(),
            key.public()
        );
    }

    #[test]
    fn shares_made_for_another_rotation_give_an_error() {
        let (key, shares) = quorum(2, &[1, 2], 2, 1);
        let log = log_with(&key.public());
        let (other_key, _) = SMALL
            .create(&phrase(), &current(), 1, 2, &[1, 2], 1, seeded(&mut 3))
            .unwrap();
        let other_log = log_with(&other_key.public());

        mismatch(SMALL.recover(Some(&phrase()), &picked(&shares, &[0]), &log));
        mismatch(SMALL.recover(Some(&phrase()), &picked(&shares, &[0]), &other_log));
        mismatch(SMALL.recover(None, &shares, &other_log));
        let moved = log_with(&key.public())
            .rotate_to(&key, &other_key.public())
            .unwrap();
        mismatch(SMALL.recover(None, &shares, &moved));
    }

    #[test]
    fn the_share_of_the_phrase_is_never_among_the_returned_shares() {
        for (threshold, xs) in [
            (2u8, vec![1u8, 2]),
            (3, vec![1, 2, 3, 4]),
            (5, vec![9, 8, 7, 6]),
        ] {
            let (_, shares) = quorum(threshold, &xs, 1, 7);
            let of_phrase = SMALL.phrase_share(&phrase(), &current(), 1, 7).unwrap();

            let positions: Vec<u8> = shares.iter().map(Share::x).collect();
            assert_eq!(positions, xs);
            for share in &shares {
                assert_ne!(share.x(), PHRASE_X);
                assert_ne!(share.y(), &*of_phrase);
                assert_eq!((share.set(), share.threshold()), (7, threshold));
            }
        }
    }

    #[test]
    fn a_device_share_at_the_position_of_the_phrase_is_refused() {
        let (key, shares) = quorum(2, &[1, 2], 1, 1);
        let log = log_with(&key.public());
        let at_phrase =
            Share::new(1, 2, PHRASE_X, zeroize::Zeroizing::new(*shares[0].y())).unwrap();

        refused(
            SMALL.recover(Some(&phrase()), &[at_phrase], &log),
            DUPLICATE_X,
        );
    }

    #[test]
    fn bad_parameters_are_refused_before_the_seed_and_before_argon2id() {
        let broken = Recipe {
            memory_kib: 1,
            ..SMALL
        };
        let many: Vec<u8> = (1..=254).collect();
        for (threshold, xs, expected) in [
            (1u8, &[1u8, 2][..], LOW_THRESHOLD),
            (0, &[1, 2], LOW_THRESHOLD),
            (2, &[0, 1], ZERO_X),
            (2, &[1, PHRASE_X], RESERVED_X),
            (2, &[1, 1], DUPLICATE_X),
            (3, &[1], BELOW_THRESHOLD),
            (2, &[], BELOW_THRESHOLD),
            (2, &many, crate::shamir::TOO_MANY_SHARES),
        ] {
            let mut calls = 0;

            let error = broken
                .create(
                    &phrase(),
                    &current(),
                    1,
                    threshold,
                    xs,
                    1,
                    seeded(&mut calls),
                )
                .unwrap_err();

            assert!(
                matches!(error, Error::InvalidSplit(reason) if reason == expected),
                "{error}"
            );
            assert_eq!(calls, 0);
        }

        let mut calls = 0;
        let error = broken
            .create(&phrase(), &current(), 1, 2, &[1, 2], 1, seeded(&mut calls))
            .unwrap_err();
        assert!(matches!(error, Error::RecoveryDerivation), "{error}");
        assert_eq!(calls, 1);
    }

    #[test]
    fn a_source_that_fails_gives_its_error_and_no_quorum() {
        let error = SMALL
            .create(&phrase(), &current(), 1, 2, &[1, 2], 1, |_| {
                Err(Error::EchoMismatch)
            })
            .unwrap_err();

        assert!(matches!(error, Error::EchoMismatch), "{error}");
    }

    #[test]
    fn the_source_gives_the_seed_first_and_then_the_free_points_of_the_split() {
        let mut calls = 0;

        let (key, shares) = SMALL
            .create(
                &phrase(),
                &current(),
                1,
                4,
                &[1, 2, 3, 4],
                1,
                seeded(&mut calls),
            )
            .unwrap();

        assert_eq!(calls, 3);
        let seed: [u8; 32] = std::array::from_fn(|place| 0x40 + place as u8);
        assert_eq!(key.public(), SMALL.key(&seed).unwrap().public());
        assert_eq!(shares[0].y()[0], 0x60);
        assert_eq!(shares[1].y()[0], 0x80);
        let log = log_with(&key.public());
        assert_eq!(
            SMALL.recover(None, &shares, &log).unwrap().public(),
            key.public()
        );
    }

    #[test]
    fn recovery_tries_each_version_and_gives_the_last_error() {
        let newer = Recipe { passes: 3, ..SMALL };
        let (key, shares) = newer
            .create(&phrase(), &current(), 1, 2, &[1, 2], 1, seeded(&mut 0))
            .unwrap();
        let log = log_with(&key.public());
        let one = picked(&shares, &[0]);

        mismatch(recovered(&[SMALL], Some(&phrase()), &one, &log));
        mismatch(recovered(&[], Some(&phrase()), &one, &log));
        for versions in [[SMALL, newer], [newer, SMALL]] {
            assert_eq!(
                recovered(&versions, Some(&phrase()), &one, &log)
                    .unwrap()
                    .public(),
                key.public()
            );
        }
        refused(
            recovered(&[SMALL, newer], None, &one, &log),
            BELOW_THRESHOLD,
        );
        let (_, three) = quorum(3, &[1, 2, 3], 1, 1);
        let other = RecoveryPhrase::parse(OTHER_PHRASE).unwrap();
        refused(
            recovered(&[SMALL, newer], Some(&other), &three, &log),
            DISAGREE,
        );
    }

    #[test]
    fn an_error_of_a_recovery_and_a_share_show_no_secret() {
        let (key, shares) = quorum(2, &[1, 2], 1, 1);
        let other = RecoveryPhrase::parse(OTHER_PHRASE).unwrap();
        let error = SMALL
            .recover(
                Some(&other),
                &picked(&shares, &[0]),
                &log_with(&key.public()),
            )
            .unwrap_err();

        for shown in [
            error.to_string(),
            format!("{error:?}"),
            format!("{shares:?}"),
        ] {
            assert!(!shown.contains(&hex(shares[0].y())), "{shown}");
            assert!(!shown.contains("abacus"), "{shown}");
            assert!(!shown.contains("zoom"), "{shown}");
        }
    }

    #[test]
    #[ignore = "one real Argon2id run takes 512 MiB and about 2 seconds for each call: \
                cargo test -p net-core --release -- --ignored version_1"]
    fn version_1_gives_its_golden_key_and_passes_the_check() {
        let seed = V1.seed(&phrase(), &V1.salt(&current(), 1)).unwrap();
        let key = phrase().next_key(&current(), 1).unwrap();

        assert_eq!(hex(seed.as_slice()), V1_SEED);
        assert_eq!(ed25519_public(&key), V1_ED25519_PUBLIC);
        assert_eq!(key.public(), V1.key(&seed).unwrap().public());
        assert!(phrase().check(&log_with(&key.public())).unwrap());
        let other = RecoveryPhrase::parse(OTHER_PHRASE).unwrap();
        assert!(!other.check(&log_with(&key.public())).unwrap());
        let (quorum_key, shares) = create(&phrase(), &current(), 1, 2, &[1, 2], 1).unwrap();
        let log = log_with(&quorum_key.public());
        assert_eq!(
            recover(Some(&phrase()), &picked(&shares, &[1]), &log)
                .unwrap()
                .public(),
            quorum_key.public()
        );
        assert_eq!(
            recover(None, &shares, &log).unwrap().public(),
            quorum_key.public()
        );
    }
}
