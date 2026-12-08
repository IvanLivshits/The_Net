use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::{
    domain::{RECOVERY_ED25519, RECOVERY_ML_DSA, RECOVERY_SALT, RECOVERY_SHARE, Tag, hash},
    error::{Error, Result},
    phrase::RecoveryPhrase,
    root::{RootKey, RootPublicKey},
    rotation::KeyLog,
};

const SEED: usize = 32;
const ARGON2_VERSION: Version = Version::V0x13;

#[derive(Clone, Copy)]
struct Recipe {
    memory_kib: u32,
    passes: u32,
    lanes: u32,
    salt: Tag,
    ed25519: Tag,
    ml_dsa: Tag,
    share: Tag,
}

const V1: Recipe = Recipe {
    memory_kib: 512 * 1024,
    passes: 8,
    lanes: 1,
    salt: RECOVERY_SALT,
    ed25519: RECOVERY_ED25519,
    ml_dsa: RECOVERY_ML_DSA,
    share: RECOVERY_SHARE,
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

    fn key(&self, seed: &[u8; SEED]) -> Result<RootKey> {
        let (ed25519, ml_dsa) = self.key_seeds(seed);
        RootKey::hybrid_from_seeds(&ed25519, &ml_dsa)
    }

    #[cfg_attr(not(test), expect(dead_code))]
    fn share(&self, seed: &[u8; SEED], set: u32) -> Zeroizing<[u8; 32]> {
        let mut bytes = Zeroizing::new([0u8; SEED + 4]);
        bytes[..SEED].copy_from_slice(seed);
        bytes[SEED..].copy_from_slice(&set.to_be_bytes());
        Zeroizing::new(hash(self.share, bytes.as_slice()))
    }

    fn next_key(
        &self,
        phrase: &RecoveryPhrase,
        current: &RootPublicKey,
        seq: u32,
    ) -> Result<RootKey> {
        let seed = self.seed(phrase, &self.salt(current, seq))?;
        self.key(&seed)
    }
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
mod tests {
    use argon2::Version;
    use sha2::{Digest, Sha256};

    use super::{ARGON2_VERSION, Recipe, V1, VERSIONS, committed};
    use crate::{
        domain::frame,
        error::Error,
        person::InceptionRecord,
        phrase::RecoveryPhrase,
        root::{RootKey, RootPublicKey},
        rotation::KeyLog,
    };

    const PHRASE: &str = "abacus drop-down zoom yo-yo felt-tip t-shirt abdomen";
    const OTHER_PHRASE: &str = "abacus drop-down zoom yo-yo felt-tip t-shirt zoom";
    const SMALL: Recipe = Recipe {
        memory_kib: 64,
        passes: 2,
        lanes: 1,
        ..V1
    };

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
    }
}
