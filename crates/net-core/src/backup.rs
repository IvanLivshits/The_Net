use std::fmt;

use data_encoding::BASE32_NOPAD_NOCASE;
use zeroize::Zeroizing;

use crate::{
    domain::{BACKUP, BACKUP_FILE, hash},
    error::{Error, Result},
    passphrase::Passphrase,
    root::{RootAlgorithm, RootKey},
    rotation::KeyLog,
    sealed::{Policy, SEALING, Sealing},
};

const MAGIC: &[u8; 4] = b"tnkb";
const FILE_VERSION: u8 = 0x02;
const STORED: u8 = 0x00;
const PHRASE: u8 = 0x01;
const PHRASE_TEST: u8 = 0xF1;
const DIGEST: usize = 32;
const FIXED: usize = 6 + SEALING;

pub(crate) const MAX_FILE: u64 = 256 * 1024;
pub(crate) const TOO_LARGE: &str = "the file is too large for a backup";
pub(crate) const NOT_A_FILE: &str = "the file does not start as a backup file";
pub(crate) const UNKNOWN_VERSION: &str = "the version is not known";
pub(crate) const DAMAGED: &str = "the check value does not match, so the file is damaged";
pub(crate) const CUT_SHORT: &str = "the file ends too early";
pub(crate) const UNKNOWN_MODE: &str = "the mode is not known";
pub(crate) const BAD_SEALING: &str = "the passphrase hash is not known or its cost is out of range";
pub(crate) const BAD_LOG: &str = "the key log is not valid";
pub(crate) const BAD_KEY: &str = "a root key is not valid";
pub(crate) const FOREIGN_KEY: &str = "a root key does not belong to the key log";
pub(crate) const NEXT_WITH_PHRASE: &str = "a next key comes with the mark of phrase mode";
pub(crate) const TRAILING: &str = "bytes follow the last field";

fn bad(reason: &'static str) -> Error {
    Error::InvalidBackupFile(reason)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackupMode {
    Stored,
    Phrase { test: bool },
}

pub(crate) struct Backup {
    pub(crate) mode: BackupMode,
    pub(crate) log: KeyLog,
    pub(crate) current: RootKey,
    pub(crate) next: Option<RootKey>,
}

pub(crate) struct Head<'a> {
    pub(crate) mode: BackupMode,
    pub(crate) log: KeyLog,
    sealing: Sealing,
    public: &'a [u8],
    sealed: &'a [u8],
}

impl<'a> Head<'a> {
    pub(crate) fn read(bytes: &'a [u8], policy: &Policy) -> Result<Self> {
        let (magic, _) = bytes.split_first_chunk::<4>().ok_or(bad(NOT_A_FILE))?;
        if magic != MAGIC {
            return Err(bad(NOT_A_FILE));
        }
        let split = bytes.len().checked_sub(DIGEST).ok_or(bad(CUT_SHORT))?;
        let (body, digest) = bytes.split_at_checked(split).ok_or(bad(CUT_SHORT))?;
        let (fixed, rest) = body.split_first_chunk::<FIXED>().ok_or(bad(CUT_SHORT))?;
        let [_, _, _, _, version, mode, sealing @ ..] = fixed;
        if *version != FILE_VERSION {
            return Err(bad(UNKNOWN_VERSION));
        }
        if hash(BACKUP_FILE, body) != digest {
            return Err(bad(DAMAGED));
        }
        let mode = match *mode {
            STORED => BackupMode::Stored,
            PHRASE => BackupMode::Phrase { test: false },
            PHRASE_TEST => BackupMode::Phrase { test: true },
            _ => return Err(bad(UNKNOWN_MODE)),
        };
        let sealing = Sealing::from_bytes(sealing, policy).ok_or(bad(BAD_SEALING))?;

        let (log, rest) = field(rest)?;
        let public = &body[..body.len() - rest.len()];
        let log = KeyLog::from_canonical_bytes(log).map_err(|_| bad(BAD_LOG))?;
        let (sealed, rest) = field(rest)?;
        if !rest.is_empty() {
            return Err(bad(TRAILING));
        }
        Ok(Self {
            mode,
            log,
            sealing,
            public,
            sealed,
        })
    }

    pub(crate) fn open(self, passphrase: &Passphrase) -> Result<Backup> {
        let plain = self.sealing.open(passphrase, self.sealed, self.public)?;
        let (current, rest) = secret(&plain)?;
        let (next, rest) = secret(rest)?;
        if !rest.is_empty() {
            return Err(bad(TRAILING));
        }
        let current = current.ok_or(bad(BAD_KEY))?;
        if current.public() != *self.log.current() {
            return Err(bad(FOREIGN_KEY));
        }
        match (&next, self.mode) {
            (Some(next), BackupMode::Stored) if !self.log.commits_to(&next.public()) => {
                return Err(bad(FOREIGN_KEY));
            }
            (Some(_), BackupMode::Phrase { .. }) => return Err(bad(NEXT_WITH_PHRASE)),
            _ => {}
        }
        Ok(Backup {
            mode: self.mode,
            log: self.log,
            current,
            next,
        })
    }
}

impl Backup {
    pub(crate) fn encode(&self, passphrase: &Passphrase, sealing: Sealing) -> Result<Vec<u8>> {
        let log = self.log.to_canonical_bytes();
        let mut bytes = Vec::with_capacity(log.len() + 512);
        bytes.extend_from_slice(MAGIC);
        bytes.push(FILE_VERSION);
        bytes.push(match self.mode {
            BackupMode::Stored => STORED,
            BackupMode::Phrase { test: false } => PHRASE,
            BackupMode::Phrase { test: true } => PHRASE_TEST,
        });
        bytes.extend_from_slice(&sealing.to_bytes());
        bytes.extend_from_slice(&(log.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&log);

        let mut plain = Zeroizing::new(Vec::new());
        for key in [Some(&self.current), self.next.as_ref()] {
            let secret = key.map(RootKey::to_secret_bytes).unwrap_or_default();
            plain.extend_from_slice(&(secret.len() as u16).to_be_bytes());
            plain.extend_from_slice(&secret);
        }
        let sealed = sealing.seal(passphrase, &plain, &bytes)?;
        bytes.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&sealed);
        let digest = hash(BACKUP_FILE, &bytes);
        bytes.extend_from_slice(&digest);
        Ok(bytes)
    }
}

fn field(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<4>().ok_or(bad(CUT_SHORT))?;
    rest.split_at_checked(u32::from_be_bytes(*length) as usize)
        .ok_or(bad(CUT_SHORT))
}

fn secret(bytes: &[u8]) -> Result<(Option<RootKey>, &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>().ok_or(bad(CUT_SHORT))?;
    let (secret, rest) = rest
        .split_at_checked(usize::from(u16::from_be_bytes(*length)))
        .ok_or(bad(CUT_SHORT))?;
    if secret.is_empty() {
        return Ok((None, rest));
    }
    let key = RootKey::from_secret_bytes(secret).map_err(|_| bad(BAD_KEY))?;
    Ok((Some(key), rest))
}

const VERSION: u8 = 0x01;
const CURRENT_ID: u8 = 0x01;
const NEXT_ID: u8 = 0x02;
const PREFIX: &str = "tnk_";
const CHECKSUM_LENGTH: usize = 4;
const GROUP: usize = 4;

/// Which of the two root keys of a person a key is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RootSlot {
    /// The key that signs for the person now.
    Current,
    /// The key that replaces the current one at the next rotation.
    Next,
}

impl RootSlot {
    fn id(self) -> u8 {
        match self {
            Self::Current => CURRENT_ID,
            Self::Next => NEXT_ID,
        }
    }

    fn from_id(id: u8) -> Option<Self> {
        match id {
            CURRENT_ID => Some(Self::Current),
            NEXT_ID => Some(Self::Next),
            _ => None,
        }
    }
}

impl fmt::Display for RootSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Current => "current",
            Self::Next => "next",
        })
    }
}

impl RootKey {
    /// Writes this key as a backup string that a person can copy. The string is a plain secret.
    pub fn to_backup(&self, slot: RootSlot) -> Zeroizing<String> {
        let secret = self.to_secret_bytes();
        let mut body = Zeroizing::new(Vec::with_capacity(length(secret.len())));
        body.push(VERSION);
        body.push(slot.id());
        body.extend_from_slice(&secret);
        encode(body)
    }

    /// Reads a key from a backup string. The string must be a backup of the `slot` key.
    ///
    /// Case, `-` and ASCII white space are ignored. Every version of the format computes the
    /// last 4 bytes in the same way, with the tag `thenet/backup/v1`. A new version that
    /// changes the checksum also changes the prefix.
    pub fn from_backup(text: &str, slot: RootSlot) -> Result<Self> {
        let mut cleaned = Zeroizing::new(String::with_capacity(text.len()));
        cleaned.extend(
            text.chars()
                .filter(|c| *c != '-' && !c.is_ascii_whitespace()),
        );

        let (prefix, encoded) = cleaned
            .split_at_checked(PREFIX.len())
            .ok_or(Error::InvalidBackup)?;
        if !prefix.eq_ignore_ascii_case(PREFIX) {
            return Err(Error::InvalidBackup);
        }

        let decoded = BASE32_NOPAD_NOCASE
            .decode_len(encoded.len())
            .map_err(|_| Error::InvalidBackup)?;
        let known = RootAlgorithm::ALL
            .iter()
            .any(|algorithm| length(algorithm.secret_length()) == decoded);
        if !known || BASE32_NOPAD_NOCASE.encode_len(decoded) != encoded.len() {
            return Err(Error::InvalidBackup);
        }
        let mut bytes = Zeroizing::new(vec![0u8; decoded]);
        BASE32_NOPAD_NOCASE
            .decode_mut(encoded.as_bytes(), bytes.as_mut_slice())
            .map_err(|_| Error::InvalidBackup)?;

        let (body, found) = bytes.split_at(decoded - CHECKSUM_LENGTH);
        if checksum(body) != found {
            return Err(Error::BackupChecksum);
        }

        let [version, slot_id, secret @ ..] = body else {
            return Err(Error::InvalidBackup);
        };
        if *version != VERSION {
            return Err(Error::InvalidBackup);
        }
        let found = RootSlot::from_id(*slot_id).ok_or(Error::InvalidBackup)?;
        if found != slot {
            return Err(Error::WrongRootSlot {
                expected: slot,
                found,
            });
        }

        Self::from_secret_bytes(secret)
    }
}

fn length(secret: usize) -> usize {
    2 + secret + CHECKSUM_LENGTH
}

fn encode(mut bytes: Zeroizing<Vec<u8>>) -> Zeroizing<String> {
    let checksum = checksum(&bytes);
    bytes.extend_from_slice(&checksum);

    let mut encoded = Zeroizing::new(vec![0u8; BASE32_NOPAD_NOCASE.encode_len(bytes.len())]);
    BASE32_NOPAD_NOCASE.encode_mut(&bytes, &mut encoded);
    encoded.make_ascii_lowercase();

    let mut text = Zeroizing::new(String::with_capacity(
        PREFIX.len() + encoded.len() + encoded.len() / GROUP,
    ));
    text.push_str(PREFIX);
    for (index, group) in encoded.chunks(GROUP).enumerate() {
        if index > 0 {
            text.push('-');
        }
        text.extend(group.iter().map(|byte| char::from(*byte)));
    }
    text
}

fn checksum(body: &[u8]) -> [u8; CHECKSUM_LENGTH] {
    let digest = hash(BACKUP, body);
    [digest[0], digest[1], digest[2], digest[3]]
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::{RootSlot, checksum, encode, length};
    use crate::{
        domain::{BACKUP, hash},
        error::{Error, report},
        person::InceptionRecord,
        root::RootKey,
    };

    const GOLDEN: &str =
        "tnk_aeaq-caib-aeaq-caib-aeaq-caib-aeaq-caib-aeaq-caib-aeaq-caib-aeaq-caib-aeid-3i7g";
    const GOLDEN_NEXT: &str =
        "tnk_aeba-caih-a4dq-obyh-a4dq-obyh-a4dq-obyh-a4dq-obyh-a4dq-obyh-a4dq-obyh-a4kg-uoec";
    const HYBRID_GOLDEN: &str = "tnk_aeaq-caqb-aeaq-caib-aeaq-caib-aeaq-caib-aeaq-caib-aeaq-caib-aeaq-caib-aeba-eaqc-aiba-eaqc-aiba-eaqc-aiba-eaqc-aiba-eaqc-aiba-eaqc-aiba-fpvl-ox7a";
    const ALPHABET: &str = "abcdefghijklmnopqrstuvwxyz234567";

    fn key(seed: u8) -> RootKey {
        RootKey::from_seed([seed; 32])
    }

    fn golden() -> String {
        key(1).to_backup(RootSlot::Current).to_string()
    }

    fn with_body(change: impl FnOnce(&mut Vec<u8>)) -> String {
        let mut body = vec![0x01, 0x01];
        body.extend_from_slice(&key(1).to_secret_bytes());
        change(&mut body);
        encode(Zeroizing::new(body)).to_string()
    }

    fn import(text: &str, slot: RootSlot) -> Error {
        RootKey::from_backup(text, slot).err().unwrap()
    }

    #[test]
    fn the_backup_of_a_fixed_key_never_changes() {
        assert_eq!(golden(), GOLDEN);
    }

    #[test]
    fn the_backup_of_a_fixed_next_key_never_changes() {
        let key = key(7);

        assert_eq!(*key.to_backup(RootSlot::Next), GOLDEN_NEXT);
        assert_eq!(
            RootKey::from_backup(GOLDEN_NEXT, RootSlot::Next)
                .unwrap()
                .public(),
            key.public()
        );
    }

    #[test]
    fn a_backup_is_the_prefix_and_16_groups_of_4_lowercase_base32_characters() {
        let text = golden();
        let groups: Vec<&str> = text.strip_prefix("tnk_").unwrap().split('-').collect();

        assert_eq!(text.len(), 4 + 64 + 15);
        assert_eq!(groups.len(), 16);
        for group in groups {
            assert_eq!(group.len(), 4, "{group}");
            assert!(group.chars().all(|c| ALPHABET.contains(c)), "{group}");
        }
    }

    #[test]
    fn a_hybrid_backup_is_the_prefix_and_29_groups_of_4_characters() {
        let key = RootKey::from_seeds([1; 32], [2; 32]);

        let text = key.to_backup(RootSlot::Current);

        let groups: Vec<&str> = text.strip_prefix("tnk_").unwrap().split('-').collect();
        assert_eq!(text.len(), 148);
        assert_eq!(groups.len(), 29);
        assert!(groups.iter().all(|group| group.len() == 4), "{groups:?}");
        assert_eq!(*text, HYBRID_GOLDEN);
    }

    #[test]
    fn a_hybrid_backup_imports_as_the_same_key() {
        let key = RootKey::generate().unwrap();

        for slot in [RootSlot::Current, RootSlot::Next] {
            let read = RootKey::from_backup(&key.to_backup(slot), slot).unwrap();

            assert_eq!(read.public(), key.public());
            assert_eq!(read.to_secret_bytes(), key.to_secret_bytes());
        }
    }

    #[test]
    fn a_backup_with_a_length_between_the_two_algorithms_is_rejected() {
        for length in [41, 56, 71, 73, 80] {
            let text = encode(Zeroizing::new(vec![0x01; length - 4])).to_string();

            let error = import(&text, RootSlot::Current);

            assert!(matches!(error, Error::InvalidBackup), "{length}: {error}");
        }
    }

    #[test]
    fn a_hybrid_secret_inside_a_short_backup_is_rejected() {
        let text = with_body(|body| body[3] = 0x02);

        let error = import(&text, RootSlot::Current);

        assert!(matches!(error, Error::RootSecretLength), "{error}");
    }

    #[test]
    fn length_counts_the_version_the_slot_the_secret_and_the_checksum() {
        assert_eq!(length(34), 40);
        assert_eq!(length(66), 72);
    }

    #[test]
    fn the_checksum_is_the_first_4_bytes_of_the_tagged_hash() {
        let body = [7u8; 36];

        assert_eq!(checksum(&body), hash(BACKUP, &body)[..4]);
    }

    #[test]
    fn current_and_next_backups_of_one_key_differ() {
        let key = key(1);

        assert_ne!(
            *key.to_backup(RootSlot::Current),
            *key.to_backup(RootSlot::Next)
        );
    }

    #[test]
    fn imported_keys_give_the_same_person_id() {
        let current = RootKey::generate().unwrap();
        let next = RootKey::generate().unwrap();
        let original = InceptionRecord::new(&current.public(), &next.public());

        let current =
            RootKey::from_backup(&current.to_backup(RootSlot::Current), RootSlot::Current).unwrap();
        let next = RootKey::from_backup(&next.to_backup(RootSlot::Next), RootSlot::Next).unwrap();
        let imported = InceptionRecord::new(&current.public(), &next.public());

        assert_eq!(imported.person_id(), original.person_id());
        assert_eq!(imported, original);
    }

    #[test]
    fn the_golden_string_imports_the_fixed_key() {
        let imported = RootKey::from_backup(GOLDEN, RootSlot::Current).unwrap();

        assert_eq!(imported.public(), key(1).public());
    }

    #[test]
    fn any_changed_character_is_a_checksum_error() {
        let text = golden();
        let start = "tnk_".len();

        let mut checked = 0;
        for (index, original) in text.char_indices().skip(start) {
            if original == '-' {
                continue;
            }
            for replacement in ALPHABET.chars().filter(|c| *c != original) {
                let mut changed = text.clone();
                changed.replace_range(index..index + 1, &replacement.to_string());

                let error = import(&changed, RootSlot::Current);

                assert!(
                    matches!(error, Error::BackupChecksum),
                    "position {index}: {error}"
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 64 * 31);
    }

    #[test]
    fn a_typo_is_a_checksum_error() {
        let text = golden();
        let first = text.as_bytes()[4];
        let other = if first == b'a' { "b" } else { "a" };
        let changed = format!("tnk_{other}{}", &text[5..]);

        let error = import(&changed, RootSlot::Current);

        assert!(matches!(error, Error::BackupChecksum), "{error}");
    }

    #[test]
    fn a_current_backup_is_not_imported_as_the_next_key() {
        let text = key(1).to_backup(RootSlot::Current);

        let error = import(&text, RootSlot::Next);

        assert!(
            matches!(
                error,
                Error::WrongRootSlot {
                    expected: RootSlot::Next,
                    found: RootSlot::Current
                }
            ),
            "{error}"
        );
        assert_eq!(
            error.to_string(),
            "this is a backup of the current root key, not of the next one"
        );
    }

    #[test]
    fn a_next_backup_is_not_imported_as_the_current_key() {
        let text = key(1).to_backup(RootSlot::Next);

        let error = import(&text, RootSlot::Current);

        assert!(
            matches!(
                error,
                Error::WrongRootSlot {
                    expected: RootSlot::Current,
                    found: RootSlot::Next
                }
            ),
            "{error}"
        );
    }

    #[test]
    fn a_next_backup_imports_as_the_next_key() {
        let text = key(2).to_backup(RootSlot::Next);

        let imported = RootKey::from_backup(&text, RootSlot::Next).unwrap();

        assert_eq!(imported.public(), key(2).public());
    }

    #[test]
    fn upper_case_is_accepted() {
        let imported = RootKey::from_backup(&golden().to_uppercase(), RootSlot::Current).unwrap();

        assert_eq!(imported.public(), key(1).public());
    }

    #[test]
    fn a_backup_without_dashes_is_accepted() {
        let imported = RootKey::from_backup(&golden().replace('-', ""), RootSlot::Current).unwrap();

        assert_eq!(imported.public(), key(1).public());
    }

    #[test]
    fn spaces_and_line_breaks_are_ignored() {
        let spread = format!(
            "  \t{}\r\n",
            golden().replace('-', " \n").replace('_', "_ ")
        );

        let imported = RootKey::from_backup(&spread, RootSlot::Current).unwrap();

        assert_eq!(imported.public(), key(1).public());
    }

    #[test]
    fn white_space_that_is_not_ascii_is_rejected() {
        let text = golden().replacen('-', "\u{a0}", 1);

        let error = import(&text, RootSlot::Current);

        assert!(matches!(error, Error::InvalidBackup), "{error}");
    }

    #[test]
    fn a_backup_without_the_prefix_is_rejected() {
        let text = golden();

        for wrong in [
            text[4..].to_string(),
            format!("tnp_{}", &text[4..]),
            format!("tnk{}", &text[4..]),
            String::new(),
            "tn".to_string(),
            "é".to_string(),
        ] {
            let error = import(&wrong, RootSlot::Current);

            assert!(matches!(error, Error::InvalidBackup), "{wrong:?}: {error}");
        }
    }

    #[test]
    fn a_backup_of_63_or_65_characters_is_rejected() {
        let text = golden();

        for wrong in [text[..text.len() - 1].to_string(), format!("{text}a")] {
            let error = import(&wrong, RootSlot::Current);

            assert!(matches!(error, Error::InvalidBackup), "{error}");
        }
    }

    #[test]
    fn a_character_outside_base32_is_rejected() {
        let text = golden();

        for bad in ["1", "8", "0", "=", "!", "é"] {
            let wrong = format!("{}{bad}{}", &text[..4], &text[5..]);

            let error = import(&wrong, RootSlot::Current);

            assert!(matches!(error, Error::InvalidBackup), "{bad}: {error}");
        }
    }

    #[test]
    fn an_unknown_version_is_rejected() {
        let text = with_body(|body| body[0] = 0x02);

        let error = import(&text, RootSlot::Current);

        assert!(matches!(error, Error::InvalidBackup), "{error}");
    }

    #[test]
    fn an_unknown_slot_byte_is_rejected() {
        for id in [0x00, 0x03] {
            let text = with_body(|body| body[1] = id);

            let error = import(&text, RootSlot::Current);

            assert!(matches!(error, Error::InvalidBackup), "{id}: {error}");
        }
    }

    #[test]
    fn an_unknown_secret_format_inside_a_valid_backup_is_reported_as_such() {
        let text = with_body(|body| body[2] = 0x02);

        let error = import(&text, RootSlot::Current);

        assert!(
            matches!(error, Error::UnknownRootSecretFormat(0x02)),
            "{error}"
        );
    }

    #[test]
    fn an_unknown_algorithm_inside_a_valid_backup_is_reported_as_such() {
        let text = with_body(|body| body[3] = 0x03);

        let error = import(&text, RootSlot::Current);

        assert!(
            matches!(error, Error::UnknownRootAlgorithm(0x03)),
            "{error}"
        );
    }

    #[test]
    fn the_slot_names_are_current_and_next() {
        assert_eq!(RootSlot::Current.to_string(), "current");
        assert_eq!(RootSlot::Next.to_string(), "next");
    }

    #[test]
    fn no_error_shows_a_part_of_the_input() {
        let text = golden();
        let typo = format!(
            "tnk_{}{}",
            if text.as_bytes()[4] == b'a' { "b" } else { "a" },
            &text[5..]
        );
        let cases = [
            (typo, RootSlot::Current),
            (text.clone(), RootSlot::Next),
            (format!("{text}a"), RootSlot::Current),
            (text[4..].to_string(), RootSlot::Current),
            (with_body(|body| body[0] = 0x02), RootSlot::Current),
            (with_body(|body| body[1] = 0x03), RootSlot::Current),
            (with_body(|body| body[2] = 0x02), RootSlot::Current),
            (with_body(|body| body[3] = 0x02), RootSlot::Current),
        ];

        for (input, slot) in cases {
            let error = import(&input, slot);
            let shown = format!("{error} {error:?} {}", report(&error));

            let encoded = input.replace("tnk_", "").replace('-', "");
            for start in 0..encoded.len() - 3 {
                let part = &encoded[start..start + 4];
                assert!(!shown.contains(part), "{shown} shows {part}");
            }
        }
    }
}
