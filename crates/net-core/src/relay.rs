use std::{
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    str::FromStr,
};

use data_encoding::BASE32_NOPAD_NOCASE;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::{
    domain::frame,
    error::{Error, Result},
    fs::{create, promote, read_limited, read_secret, stage},
    person::PersonId,
    root::{RootKey, RootSignature},
    rotation::KeyLog,
};

const LIST_VERSION: u8 = 0x01;
const LIST_CONTEXT: &str = "thenet/relay-list/v1";
const RECORD_VERSION: u8 = 0x01;
const RECORD_CONTEXT: &str = "thenet/relay-address/v1";
const BOOK_VERSION: u8 = 0x01;
const PREFIX: &str = "tnr_";
const KEY_LENGTH: usize = 32;
const SIGNATURE_LENGTH: usize = 64;
const LIST_HEAD: usize = 1 + 32 + 4 + 8 + 1;
const MAX_SIGNATURE: usize = 8 * 1024;
const IPV4: u8 = 0x04;
const IPV6: u8 = 0x06;

/// The most relay keys that a relay list holds.
pub(crate) const MAX_KEYS: usize = 8;
const SECRET_FILE_VERSION: u8 = 0x01;
/// The most addresses that an address record holds.
pub(crate) const MAX_ADDRESSES: usize = 4;
pub(crate) const MAX_LIST_BYTES: u64 =
    (LIST_HEAD + MAX_KEYS * KEY_LENGTH + 2 + MAX_SIGNATURE) as u64;
pub(crate) const MAX_RECORD_BYTES: usize =
    1 + KEY_LENGTH + 8 + 1 + MAX_ADDRESSES * (1 + 16 + 2) + SIGNATURE_LENGTH;
pub(crate) const MAX_BOOK_BYTES: u64 = (2 + MAX_KEYS * (2 + MAX_RECORD_BYTES)) as u64;

/// The public key of a relay: an Ed25519 key that belongs to one relay of a person.
///
/// It is never a node key and never a root key. The root key of the person vouches for it
/// in the [`RelayList`], and the relay signs its [`AddressRecord`] with it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelayKey([u8; KEY_LENGTH]);

impl RelayKey {
    /// Reads a relay key from its 32 bytes. Bytes that are not an Ed25519 key are refused.
    pub fn from_bytes(bytes: &[u8; KEY_LENGTH]) -> Result<Self> {
        VerifyingKey::from_bytes(bytes)
            .map(|_| Self(*bytes))
            .map_err(|_| Error::InvalidRelayKey)
    }

    /// The 32 bytes of the key.
    pub fn as_bytes(&self) -> &[u8; KEY_LENGTH] {
        &self.0
    }

    fn verify(&self, context: &str, payload: &[u8], signature: &[u8; SIGNATURE_LENGTH]) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.0) else {
            return false;
        };
        let Ok(message) = frame(context, payload) else {
            return false;
        };
        key.verify_strict(&message, &Signature::from_bytes(signature))
            .is_ok()
    }
}

impl fmt::Display for RelayKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let encoded = BASE32_NOPAD_NOCASE.encode(&self.0).to_ascii_lowercase();
        write!(f, "{PREFIX}{encoded}")
    }
}

impl fmt::Debug for RelayKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelayKey({self})")
    }
}

impl FromStr for RelayKey {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let encoded = text.strip_prefix(PREFIX).ok_or(Error::InvalidRelayKey)?;
        let bytes = BASE32_NOPAD_NOCASE
            .decode(encoded.as_bytes())
            .map_err(|_| Error::InvalidRelayKey)?;
        let bytes: [u8; KEY_LENGTH] = bytes.try_into().map_err(|_| Error::InvalidRelayKey)?;
        if Self(bytes).to_string() != text.to_ascii_lowercase() {
            return Err(Error::InvalidRelayKey);
        }
        Self::from_bytes(&bytes)
    }
}

/// The secret key of a relay. It stays on the machine that runs the relay.
///
/// The key signs the address records of its relay. It is wiped when the value is dropped,
/// and its `Debug` form shows only the public key.
pub struct RelaySecret(SigningKey);

impl RelaySecret {
    /// Makes a new relay key from the random bytes of the operating system.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; KEY_LENGTH]);
        getrandom::fill(seed.as_mut_slice()).map_err(|source| Error::Random(Box::new(source)))?;
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    /// The public key of the relay.
    pub fn public(&self) -> RelayKey {
        RelayKey(self.0.verifying_key().to_bytes())
    }

    /// Reads the relay key of this machine from its file. `None`: the file does not exist.
    ///
    /// The file holds a format version (`0x01`) and the 32 bytes of the key, with no
    /// passphrase. A file with other content is an [`Error::InvalidRelayKeyFile`].
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match read_secret(path) {
            Ok(bytes) => bytes,
            Err(source) => {
                return match source.kind() {
                    io::ErrorKind::NotFound => Ok(None),
                    io::ErrorKind::InvalidData => Err(Error::InvalidRelayKeyFile {
                        path: path.to_path_buf(),
                    }),
                    _ => Err(Error::ReadFile {
                        path: path.to_path_buf(),
                        source,
                    }),
                };
            }
        };
        match bytes.split_first() {
            Some((&SECRET_FILE_VERSION, seed)) => <&[u8; KEY_LENGTH]>::try_from(seed)
                .map(|seed| Some(Self(SigningKey::from_bytes(seed))))
                .map_err(|_| Error::InvalidRelayKeyFile {
                    path: path.to_path_buf(),
                }),
            _ => Err(Error::InvalidRelayKeyFile {
                path: path.to_path_buf(),
            }),
        }
    }

    /// Reads the relay key of this machine from its file, and makes the key and the file
    /// on first use.
    ///
    /// The new file is readable by its owner only. It holds the key with no passphrase, so
    /// a relay starts with no person at the machine. Someone who reads the file can sign
    /// address records of this relay.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if let Some(secret) = Self::load(path)? {
            return Ok(secret);
        }
        let secret = Self::generate()?;
        let mut bytes = Zeroizing::new([0u8; 1 + KEY_LENGTH]);
        #[expect(
            clippy::indexing_slicing,
            reason = "the array has 1 + KEY_LENGTH bytes, and it is split at 1"
        )]
        {
            bytes[0] = SECRET_FILE_VERSION;
            bytes[1..].copy_from_slice(secret.0.as_bytes());
        }
        create(path, bytes.as_slice()).map_err(|source| Error::WriteFile {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(secret)
    }

    #[cfg(test)]
    pub(crate) fn from_seed(seed: [u8; KEY_LENGTH]) -> Self {
        Self(SigningKey::from_bytes(&seed))
    }
}

impl fmt::Debug for RelaySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelaySecret({})", self.public())
    }
}

/// The relays of a person: their relay keys, signed by the root key of the person.
///
/// Each list has a version, which starts at 1. A list with a higher version replaces a list
/// with a lower one. A rotation of the root key signs the list again with the new key and
/// the same version, and that list replaces each list of an earlier root key. A key that a
/// newer list leaves out is not a relay of the person any more. A list holds at most 8
/// keys, and it can hold none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayList {
    body: ListBody,
    signature: RootSignature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ListBody {
    person_id: PersonId,
    root_seq: u32,
    version: u64,
    keys: Vec<RelayKey>,
}

impl ListBody {
    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(LIST_HEAD + self.keys.len() * KEY_LENGTH);
        bytes.push(LIST_VERSION);
        bytes.extend_from_slice(self.person_id.as_bytes());
        bytes.extend_from_slice(&self.root_seq.to_be_bytes());
        bytes.extend_from_slice(&self.version.to_be_bytes());
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a relay list has at most MAX_KEYS keys, which is 8"
        )]
        let count = self.keys.len() as u8;
        bytes.push(count);
        for key in &self.keys {
            bytes.extend_from_slice(key.as_bytes());
        }
        bytes
    }
}

impl RelayList {
    pub(crate) fn sign(
        root: &RootKey,
        log: &KeyLog,
        version: u64,
        mut keys: Vec<RelayKey>,
    ) -> Result<Self> {
        if root.public() != *log.current() {
            return Err(Error::NotCurrentRoot);
        }
        if version == 0 {
            return Err(Error::InvalidRelayList("the list version is 0"));
        }
        keys.sort_unstable();
        keys.dedup();
        if keys.len() > MAX_KEYS {
            return Err(Error::RelayListFull);
        }
        let body = ListBody {
            person_id: log.person_id(),
            root_seq: log.root_seq(),
            version,
            keys,
        };
        let signature = root.sign(LIST_CONTEXT, &body.to_bytes())?;
        Ok(Self { body, signature })
    }

    /// Checks that the person of `log` signed this list with the current root key.
    ///
    /// The list must name the person of the log and the number of its current root key. A
    /// higher number is [`Error::UnknownRootSeq`], and a lower one is
    /// [`Error::OutdatedRootSeq`]. A device takes a new list only after this check.
    pub fn verify(&self, log: &KeyLog) -> Result<()> {
        self.same_person(log)?;
        let (found, current) = (self.body.root_seq, log.root_seq());
        if found > current {
            return Err(Error::UnknownRootSeq(found));
        }
        if found < current {
            return Err(Error::OutdatedRootSeq { found, current });
        }
        log.current()
            .verify(LIST_CONTEXT, &self.body.to_bytes(), &self.signature)
    }

    /// Checks that a root key of `log` signed this list: the key with the number that the
    /// list names, which can be an older key than the current one.
    ///
    /// A device keeps the list that it holds across a rotation of the root key, until the
    /// list of the new key comes. This is the check of such a stored list. It is not the
    /// check of a list that comes from outside.
    pub fn verify_stored(&self, log: &KeyLog) -> Result<()> {
        self.same_person(log)?;
        let signer = log
            .prefix(self.body.root_seq)
            .ok_or(Error::UnknownRootSeq(self.body.root_seq))?;
        signer
            .current()
            .verify(LIST_CONTEXT, &self.body.to_bytes(), &self.signature)
    }

    fn same_person(&self, log: &KeyLog) -> Result<()> {
        let expected = log.person_id();
        if self.body.person_id != expected {
            return Err(Error::RelayListPersonMismatch {
                expected,
                found: self.body.person_id,
            });
        }
        Ok(())
    }

    /// The person who owns the relays.
    pub fn person_id(&self) -> PersonId {
        self.body.person_id
    }

    /// Which root key of the person signed the list. 0 is the key of the inception record.
    pub fn root_seq(&self) -> u32 {
        self.body.root_seq
    }

    /// The version of the list. It starts at 1 and grows with each change.
    pub fn version(&self) -> u64 {
        self.body.version
    }

    /// The relay keys, sorted by their bytes.
    pub fn keys(&self) -> &[RelayKey] {
        &self.body.keys
    }

    /// Whether the list holds the relay key `key`.
    pub fn contains(&self, key: &RelayKey) -> bool {
        self.body.keys.binary_search(key).is_ok()
    }

    /// Whether this list replaces `other`. Both must be lists of one person. A list of a
    /// later root key replaces a list of an earlier one. Between two lists of one root key,
    /// the list with the higher version replaces the other. Verify both lists first.
    pub fn is_newer_than(&self, other: &RelayList) -> bool {
        self.body.person_id == other.body.person_id
            && (self.body.root_seq, self.body.version) > (other.body.root_seq, other.body.version)
    }

    /// The list in its fixed layout: the signed fields, then the signature behind its
    /// length. The bytes are the same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = self.body.to_bytes();
        self.signature.write_framed(&mut bytes);
        bytes
    }

    /// Reads a list from the bytes that `to_canonical_bytes` returns.
    ///
    /// This checks the layout only. Call [`RelayList::verify`] before the list is trusted.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let invalid = Error::InvalidRelayList;
        let ([version], rest) = take::<1>(bytes).ok_or(invalid(CUT_SHORT))?;
        if version != LIST_VERSION {
            return Err(invalid("the version is not known"));
        }
        let (person_id, rest) = take::<32>(rest).ok_or(invalid(CUT_SHORT))?;
        let (root_seq, rest) = take::<4>(rest).ok_or(invalid(CUT_SHORT))?;
        let (list_version, rest) = take::<8>(rest).ok_or(invalid(CUT_SHORT))?;
        let list_version = u64::from_be_bytes(list_version);
        if list_version == 0 {
            return Err(invalid("the list version is 0"));
        }
        let ([count], mut rest) = take::<1>(rest).ok_or(invalid(CUT_SHORT))?;
        let count = usize::from(count);
        if count > MAX_KEYS {
            return Err(invalid("the list holds too many relay keys"));
        }
        let mut keys: Vec<RelayKey> = Vec::with_capacity(count);
        for _ in 0..count {
            let (key, after) = take::<KEY_LENGTH>(rest).ok_or(invalid(CUT_SHORT))?;
            rest = after;
            let key =
                RelayKey::from_bytes(&key).map_err(|_| invalid("a relay key is not a key"))?;
            if keys.last().is_some_and(|last| *last >= key) {
                return Err(invalid("the relay keys are not sorted and unique"));
            }
            keys.push(key);
        }
        let (length, rest) = take::<2>(rest).ok_or(invalid(CUT_SHORT))?;
        if usize::from(u16::from_be_bytes(length)) != rest.len() {
            return Err(invalid("the length of the signature is wrong"));
        }
        let signature = RootSignature::from_canonical_bytes(rest)
            .map_err(|_| invalid("the signature is not a root signature"))?;
        Ok(Self {
            body: ListBody {
                person_id: PersonId::from_bytes(person_id),
                root_seq: u32::from_be_bytes(root_seq),
                version: list_version,
                keys,
            },
            signature,
        })
    }

    /// Reads a list from a file that holds its canonical bytes. A file that does not exist
    /// is `None`.
    ///
    /// This checks the layout only. Call [`RelayList::verify`] before the list is trusted.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let Some(bytes) = read_file(path, MAX_LIST_BYTES)? else {
            return Ok(None);
        };
        Self::from_canonical_bytes(&bytes)
            .map(Some)
            .map_err(|source| broken(path, source))
    }
}

const CUT_SHORT: &str = "the bytes end too early";
const TOO_MANY_RECORDS: &str = "the file holds too many records";

/// Where one relay is now: its addresses, signed by the key of the relay.
///
/// Each record has a sequence number, which starts at 1. A record with a higher number
/// replaces a record of the same relay with a lower one. A record holds 1 to 4 addresses.
/// Each address is an IP address with a port: a record holds no name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRecord {
    relay: RelayKey,
    seq: u64,
    addresses: Vec<SocketAddr>,
    signature: [u8; SIGNATURE_LENGTH],
}

fn record_body(relay: &RelayKey, seq: u64, addresses: &[SocketAddr]) -> Vec<u8> {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a record has at most MAX_ADDRESSES addresses, which is 4"
    )]
    let count = addresses.len() as u8;
    let mut bytes = Vec::with_capacity(MAX_RECORD_BYTES);
    bytes.push(RECORD_VERSION);
    bytes.extend_from_slice(relay.as_bytes());
    bytes.extend_from_slice(&seq.to_be_bytes());
    bytes.push(count);
    for address in addresses {
        match address.ip() {
            IpAddr::V4(ip) => {
                bytes.push(IPV4);
                bytes.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                bytes.push(IPV6);
                bytes.extend_from_slice(&ip.octets());
            }
        }
        bytes.extend_from_slice(&address.port().to_be_bytes());
    }
    bytes
}

fn usable(address: &SocketAddr) -> bool {
    let ip = address.ip();
    let mapped = matches!(ip, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some());
    address.port() != 0 && !ip.is_unspecified() && !ip.is_multicast() && !mapped
}

fn checked(addresses: &[SocketAddr]) -> std::result::Result<(), &'static str> {
    if addresses.is_empty() {
        return Err("the record holds no address");
    }
    if addresses.len() > MAX_ADDRESSES {
        return Err("the record holds too many addresses");
    }
    if !addresses.iter().all(usable) {
        return Err("an address cannot be dialed");
    }
    let repeated = addresses
        .iter()
        .enumerate()
        .any(|(place, address)| addresses.iter().take(place).any(|other| other == address));
    if repeated {
        return Err("an address is there two times");
    }
    Ok(())
}

impl AddressRecord {
    /// Makes the record of the relay of `secret` with the sequence number `seq` and signs it.
    ///
    /// `addresses` are 1 to 4 different addresses. An address with the port 0, an
    /// unspecified address, a multicast address and an IPv4 address in its IPv6 form are
    /// refused. The order of the addresses has no meaning, and it is kept.
    pub fn sign(secret: &RelaySecret, seq: u64, addresses: &[SocketAddr]) -> Result<Self> {
        if seq == 0 {
            return Err(Error::InvalidRelayRecord("the sequence number is 0"));
        }
        checked(addresses).map_err(Error::InvalidRelayRecord)?;
        let relay = secret.public();
        let message = frame(RECORD_CONTEXT, &record_body(&relay, seq, addresses))?;
        Ok(Self {
            relay,
            seq,
            addresses: addresses.to_vec(),
            signature: secret.0.sign(&message).to_bytes(),
        })
    }

    /// Checks that the relay key of the record signed it.
    ///
    /// This does not tell if the relay belongs to a person: the [`RelayList`] does.
    pub fn verify(&self) -> Result<()> {
        let body = record_body(&self.relay, self.seq, &self.addresses);
        if self.relay.verify(RECORD_CONTEXT, &body, &self.signature) {
            Ok(())
        } else {
            Err(Error::InvalidRelayRecord(
                "the relay key did not sign the record",
            ))
        }
    }

    /// The key of the relay.
    pub fn relay(&self) -> RelayKey {
        self.relay
    }

    /// The sequence number of the record.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The addresses of the relay.
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// The record in its fixed layout: the signed fields, then the 64 bytes of the
    /// signature. The bytes are the same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = record_body(&self.relay, self.seq, &self.addresses);
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    /// Reads a record from the bytes that `to_canonical_bytes` returns.
    ///
    /// This checks the layout only. Call [`AddressRecord::verify`] before the record is
    /// trusted.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let invalid = Error::InvalidRelayRecord;
        let ([version], rest) = take::<1>(bytes).ok_or(invalid(CUT_SHORT))?;
        if version != RECORD_VERSION {
            return Err(invalid("the version is not known"));
        }
        let (relay, rest) = take::<KEY_LENGTH>(rest).ok_or(invalid(CUT_SHORT))?;
        let relay = RelayKey::from_bytes(&relay).map_err(|_| invalid("the key is not a key"))?;
        let (seq, rest) = take::<8>(rest).ok_or(invalid(CUT_SHORT))?;
        let seq = u64::from_be_bytes(seq);
        if seq == 0 {
            return Err(invalid("the sequence number is 0"));
        }
        let ([count], mut rest) = take::<1>(rest).ok_or(invalid(CUT_SHORT))?;
        if usize::from(count) > MAX_ADDRESSES {
            return Err(invalid("the record holds too many addresses"));
        }
        let mut addresses = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let ([kind], after) = take::<1>(rest).ok_or(invalid(CUT_SHORT))?;
            let (ip, after) = match kind {
                IPV4 => {
                    let (ip, after) = take::<4>(after).ok_or(invalid(CUT_SHORT))?;
                    (IpAddr::V4(Ipv4Addr::from(ip)), after)
                }
                IPV6 => {
                    let (ip, after) = take::<16>(after).ok_or(invalid(CUT_SHORT))?;
                    (IpAddr::V6(Ipv6Addr::from(ip)), after)
                }
                _ => return Err(invalid("the kind of an address is not known")),
            };
            let (port, after) = take::<2>(after).ok_or(invalid(CUT_SHORT))?;
            rest = after;
            addresses.push(SocketAddr::new(ip, u16::from_be_bytes(port)));
        }
        checked(&addresses).map_err(invalid)?;
        let signature: [u8; SIGNATURE_LENGTH] = rest
            .try_into()
            .map_err(|_| invalid("the length of the signature is wrong"))?;
        Ok(Self {
            relay,
            seq,
            addresses,
            signature,
        })
    }

    /// Reads one record from a file that holds its canonical bytes.
    ///
    /// This checks the layout only. Call [`AddressRecord::verify`] before the record is
    /// trusted.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = read_file(path, MAX_RECORD_BYTES as u64)?.ok_or_else(|| Error::ReadFile {
            path: path.to_path_buf(),
            source: io::ErrorKind::NotFound.into(),
        })?;
        Self::from_canonical_bytes(&bytes).map_err(|source| broken(path, source))
    }
}

/// What a device knows about the relays of its person: the relay list, and the newest
/// address record of each relay of the list.
///
/// The value holds only checked data. It takes a list only with a valid signature of the
/// current root key and a higher version. It takes an address record only for a key of
/// the list, with a valid signature of that key and a higher sequence number. When a new
/// list leaves a key out, the record of that key is dropped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnRelays {
    list: Option<RelayList>,
    records: Vec<AddressRecord>,
}

impl OwnRelays {
    /// One sentence for the person after [`NetEvent::RelayListNotTaken`](crate::NetEvent):
    /// what happened and what the device needs. It names no command and no button.
    pub const NOT_TAKEN: &str = "This device joined, but it did not get the relay list, so it cannot reach your other devices yet. Bring the relay list and an address record of one relay to this device from the machine that holds the root keys.";

    /// Reads the relay list and the address records of a device from their two files.
    ///
    /// A file that does not exist holds nothing. The list must be a list of the person of
    /// `log`, signed by a root key of that log. Records without a list, and a record whose
    /// key the list does not hold, are left out. A file with other content is an
    /// [`Error::InvalidRelayFile`].
    pub fn load(list_file: &Path, records_file: &Path, log: &KeyLog) -> Result<Self> {
        let Some(list) = RelayList::load(list_file)? else {
            return Ok(Self::default());
        };
        list.verify_stored(log)
            .map_err(|source| broken(list_file, source))?;
        let mut relays = Self {
            list: Some(list),
            records: Vec::new(),
        };
        if let Some(bytes) = read_file(records_file, MAX_BOOK_BYTES)? {
            for record in decode_records(&bytes).map_err(|source| broken(records_file, source))? {
                record
                    .verify()
                    .map_err(|source| broken(records_file, source))?;
                match relays.take_record(record) {
                    Ok(()) | Err(Error::RelayNotListed { .. }) => {}
                    Err(source) => return Err(broken(records_file, source)),
                }
            }
        }
        Ok(relays)
    }

    /// Writes the relay list and the address records to their two files. Each file is
    /// replaced in one step. The list is written first, so a crash between the two leaves
    /// records that the next [`OwnRelays::load`] checks against the new list.
    pub fn store(&self, list_file: &Path, records_file: &Path) -> Result<()> {
        let written = |path: &Path, bytes: &[u8]| {
            stage(path, bytes)
                .and_then(|tmp| promote(&tmp, path))
                .map_err(|source| Error::WriteFile {
                    path: path.to_path_buf(),
                    source,
                })
        };
        if let Some(list) = &self.list {
            written(list_file, &list.to_canonical_bytes())?;
        }
        written(records_file, &encode_records(&self.records)?)
    }

    /// The relay list, if the device holds one.
    pub fn list(&self) -> Option<&RelayList> {
        self.list.as_ref()
    }

    /// The address records, sorted by the bytes of their relay keys. Each relay of the
    /// list has at most one.
    pub fn records(&self) -> &[AddressRecord] {
        &self.records
    }

    /// Tells if the device can use own relays: it holds a list and at least one record.
    pub fn is_usable(&self) -> bool {
        self.list.is_some() && !self.records.is_empty()
    }

    /// Takes a new relay list.
    ///
    /// The current root key of `log` must have signed it, and it must replace the list that
    /// the device holds, as [`RelayList::is_newer_than`] tells: otherwise the error is
    /// [`Error::RelayListNotNewer`]. The record of each relay that the new list leaves out
    /// is dropped. On an error nothing changes.
    pub fn take_list(&mut self, list: RelayList, log: &KeyLog) -> Result<()> {
        list.verify(log)?;
        if let Some(held) = &self.list
            && !list.is_newer_than(held)
        {
            return Err(Error::RelayListNotNewer {
                held: held.version(),
                found: list.version(),
            });
        }
        self.records.retain(|record| list.contains(&record.relay));
        self.list = Some(list);
        Ok(())
    }

    /// Takes a new address record.
    ///
    /// The relay key of the record must have signed it, and the relay list must hold that
    /// key: otherwise the error is [`Error::RelayNotListed`]. The sequence number must be
    /// higher than the number of the record that the device holds for the relay: otherwise
    /// the error is [`Error::RelayRecordNotNewer`]. On an error nothing changes.
    pub fn take_record(&mut self, record: AddressRecord) -> Result<()> {
        record.verify()?;
        let listed = self
            .list
            .as_ref()
            .is_some_and(|list| list.contains(&record.relay));
        if !listed {
            return Err(Error::RelayNotListed {
                relay: record.relay,
            });
        }
        match self
            .records
            .binary_search_by(|held| held.relay.cmp(&record.relay))
        {
            Ok(place) => {
                #[expect(
                    clippy::indexing_slicing,
                    reason = "the binary search found the record at this place"
                )]
                let held = &mut self.records[place];
                if record.seq <= held.seq {
                    return Err(Error::RelayRecordNotNewer {
                        held: held.seq,
                        found: record.seq,
                    });
                }
                *held = record;
            }
            Err(place) => self.records.insert(place, record),
        }
        Ok(())
    }
}

fn encode_records(records: &[AddressRecord]) -> Result<Vec<u8>> {
    let invalid = Error::InvalidRelayRecord;
    let count = u8::try_from(records.len()).map_err(|_| invalid(TOO_MANY_RECORDS))?;
    let mut bytes = vec![BOOK_VERSION, count];
    for record in records {
        let record = record.to_canonical_bytes();
        let length = u16::try_from(record.len()).map_err(|_| invalid(TOO_MANY_RECORDS))?;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&record);
    }
    Ok(bytes)
}

fn decode_records(bytes: &[u8]) -> Result<Vec<AddressRecord>> {
    let invalid = Error::InvalidRelayRecord;
    let ([version, count], mut rest) = take::<2>(bytes).ok_or(invalid(CUT_SHORT))?;
    if version != BOOK_VERSION {
        return Err(invalid("the version of the file is not known"));
    }
    if usize::from(count) > MAX_KEYS {
        return Err(invalid(TOO_MANY_RECORDS));
    }
    let mut records = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let (length, after) = take::<2>(rest).ok_or(invalid(CUT_SHORT))?;
        let (record, after) = after
            .split_at_checked(usize::from(u16::from_be_bytes(length)))
            .ok_or(invalid(CUT_SHORT))?;
        rest = after;
        records.push(AddressRecord::from_canonical_bytes(record)?);
    }
    if !rest.is_empty() {
        return Err(invalid("bytes follow the last record"));
    }
    Ok(records)
}

fn take<const N: usize>(bytes: &[u8]) -> Option<([u8; N], &[u8])> {
    let (head, rest) = bytes.split_first_chunk::<N>()?;
    Some((*head, rest))
}

fn read_file(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    match read_limited(path, limit) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(source) => match source.kind() {
            io::ErrorKind::NotFound => Ok(None),
            io::ErrorKind::InvalidData => Err(broken(
                path,
                Error::InvalidRelayList("the file is too large"),
            )),
            _ => Err(Error::ReadFile {
                path: path.to_path_buf(),
                source,
            }),
        },
    }
}

fn broken(path: &Path, source: Error) -> Error {
    Error::InvalidRelayFile {
        path: path.to_path_buf(),
        source: Box::new(source),
    }
}

pub(crate) mod admitted;
#[cfg(test)]
mod admitted_tests;
pub(crate) mod control;
pub(crate) mod lists;
mod lone;
pub(crate) mod names;
pub(crate) mod net;
mod shared;
#[cfg(test)]
mod store_tests;
pub(crate) mod tls;

pub use admitted::{AdmittedList, RelayPack};
pub use lists::RelayLists;
pub(crate) use lone::{lone_record, sign_lone_record};
pub use net::{InvitePlaces, OwnRelayState};
pub use shared::SharedRelay;

#[cfg(test)]
pub(crate) mod testing;

pub(crate) mod guests;
#[cfg(test)]
mod join_tests;
#[cfg(test)]
pub(crate) mod net_tests;
#[cfg(any(feature = "relay", test))]
pub mod publish;
pub(crate) mod reach;
#[cfg(any(feature = "relay", test))]
pub mod server;
#[cfg(test)]
mod server_tests;
#[cfg(test)]
pub(crate) mod shared_tests;
#[cfg(test)]
mod tests;
