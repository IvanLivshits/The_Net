use std::{error::Error as StdError, io, path::PathBuf, time::Duration};

use crate::{backup::RootSlot, id::NodeId, pair::PairFailure, person::PersonId, relay::RelayKey};

type Source = Box<dyn StdError + Send + Sync>;

pub(crate) type Result<T> = std::result::Result<T, Error>;

/// Everything that can go wrong inside the core.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The text is not a node key.
    #[error("`{0}` is not a node key")]
    InvalidNodeId(String),

    /// The text is not a relay address.
    #[error("`{0}` is not a relay address")]
    InvalidRelayAddr(String),

    /// A file or a directory could not be read.
    #[error("reading {}", .path.display())]
    ReadFile {
        /// The file or the directory.
        path: PathBuf,
        /// Why reading failed.
        source: io::Error,
    },

    /// The key file holds something other than a key.
    #[error("{} is not a 32-byte key", .path.display())]
    KeyLength {
        /// The key file.
        path: PathBuf,
    },

    /// No node key is stored in this file, so there is nothing to reset.
    #[error("{} does not exist", .path.display())]
    KeyMissing {
        /// The key file.
        path: PathBuf,
    },

    /// A file or a directory could not be written.
    #[error("writing {}", .path.display())]
    WriteFile {
        /// The file or the directory.
        path: PathBuf,
        /// Why writing failed.
        source: io::Error,
    },

    /// The node could not open its socket.
    #[error("binding endpoint")]
    Bind(#[source] Source),

    /// The peer did not answer the connection attempt in time.
    #[error("peer did not answer in time")]
    ConnectTimeout,

    /// The connection attempt was refused or failed.
    #[error("connecting")]
    Connect(#[source] Source),

    /// A stream of an open connection failed.
    #[error("stream failed")]
    Stream(#[source] Source),

    /// The hello of a connection failed, so the connection was closed.
    #[error("the hello failed: {0}")]
    HelloFailed(&'static str),

    /// This node turned the peer away after the hello, because of its access policy.
    #[error("the peer was rejected: {0}")]
    PeerRejected(&'static str),

    /// The peer turned this node away after the hello, because of its access policy.
    #[error("the peer rejected this node")]
    RejectedByPeer,

    /// The key log of the peer and the key log of this node have different rotations with
    /// the same number.
    #[error("the key log of the peer conflicts with the key log of this node")]
    KeyLogConflict,

    /// This node missed a rotation of the root key, and the peer has no new certificate for it.
    #[error("this device missed a rotation of the root key and was not re-issued")]
    NotReissued,

    /// The peer went silent in the middle of an exchange.
    #[error("no answer from the peer within {0:?}")]
    PeerTimeout(Duration),

    /// The peer replied with something other than what was sent.
    #[error("echo mismatch")]
    EchoMismatch,

    /// The operating system did not give random bytes for a new key.
    #[error("getting random bytes from the operating system")]
    Random(#[source] Source),

    /// A signature context is empty, is not ASCII or is longer than 255 bytes.
    #[error("a signature context must be 1 to 255 ASCII bytes")]
    InvalidContext,

    /// The algorithm id of a root key or signature is not known to this version.
    #[error("unknown root key algorithm {0:#04x}")]
    UnknownRootAlgorithm(u8),

    /// The bytes are not a root public key.
    #[error("the bytes are not a root public key")]
    InvalidRootKey,

    /// The bytes are not a root signature.
    #[error("the bytes are not a root signature")]
    InvalidRootSignature,

    /// The bytes are not an inception record.
    #[error("the bytes are not an inception record")]
    InvalidInceptionRecord,

    /// The version of a record is not known to this version of the core.
    #[error("unknown record version {0:#04x}")]
    UnknownRecordVersion(u8),

    /// The digest algorithm id of a record is not known to this version of the core.
    #[error("unknown digest algorithm {0:#04x}")]
    UnknownDigestAlgorithm(u8),

    /// The bytes are not a rotation record.
    #[error("the bytes are not a rotation record: {0}")]
    InvalidRotationRecord(&'static str),

    /// A rotation record names another person than the inception record of the key log.
    #[error("the rotation record belongs to {found}, not to {expected}")]
    RotationPersonMismatch {
        /// The person of the inception record.
        expected: PersonId,
        /// The person that the rotation record names.
        found: PersonId,
    },

    /// A rotation record does not have the number that follows the record before it.
    #[error("the rotation record has the number {found}, not {expected}")]
    RotationOutOfOrder {
        /// The number that the record must have at this place in the key log.
        expected: u32,
        /// The number that the record has.
        found: u32,
    },

    /// A rotation record does not name the hash of the record before it.
    #[error("the rotation record {seq} does not follow the record before it")]
    RotationNotLinked {
        /// The number of the rotation record.
        seq: u32,
    },

    /// A rotation record reveals a key that the record before it did not commit to.
    #[error("the rotation record {seq} reveals a key that the record before it did not commit to")]
    RotationKeyNotCommitted {
        /// The number of the rotation record.
        seq: u32,
    },

    /// A rotation record commits to the key that it reveals, so the key would not change.
    #[error("the rotation record {seq} commits to the key that it reveals")]
    RotationKeepsKey {
        /// The number of the rotation record.
        seq: u32,
    },

    /// The bytes are not a key log.
    #[error("the bytes are not a key log: {0}")]
    InvalidKeyLog(&'static str),

    /// The file of the key log could not be used.
    #[error("{} is not a valid key log", .path.display())]
    InvalidKeyLogFile {
        /// The file of the key log.
        path: PathBuf,
        /// Why the file was refused.
        #[source]
        source: Box<Error>,
    },

    /// A certificate or a revocation list names a root key that the person rotated away from.
    #[error("root key number {found} is no longer in use: the current number is {current}")]
    OutdatedRootSeq {
        /// The number of the root key that signed.
        found: u32,
        /// The number of the current root key of the key log.
        current: u32,
    },

    /// The key log has the largest number of rotations that it can hold.
    #[error("the key log is full")]
    KeyLogFull,

    /// The text is not a person id.
    #[error("`{0}` is not a person id")]
    InvalidPersonId(String),

    /// The secret bytes of a root key have the wrong length.
    #[error("the secret of a root key has the wrong length")]
    RootSecretLength,

    /// The format of the secret bytes of a root key is not known to this version of the core.
    #[error("unknown root secret format {0:#04x}")]
    UnknownRootSecretFormat(u8),

    /// A root key is already stored in this file. It is never replaced.
    #[error("{} already holds a root key", .path.display())]
    RootKeyExists {
        /// The key file.
        path: PathBuf,
    },

    /// No root key is stored in this file.
    #[error("{} does not exist", .path.display())]
    RootKeyMissing {
        /// The key file.
        path: PathBuf,
    },

    /// The file holds something other than a root key.
    #[error("{} is not a root key file", .path.display())]
    InvalidRootSecret {
        /// The key file.
        path: PathBuf,
        /// What is wrong with the file.
        source: Source,
    },

    /// A recovery phrase does not have 7 words.
    #[error("a recovery phrase has 7 words, and this text has {words}")]
    PhraseLength {
        /// The number of words in the text.
        words: usize,
    },

    /// A word of a recovery phrase is not in the word list.
    #[error("word {position} of the recovery phrase is not in the word list")]
    PhraseWord {
        /// The position of the word in the text, from 1.
        position: usize,
    },

    /// A key could not be derived from a recovery phrase.
    #[error("the key could not be derived from the recovery phrase")]
    RecoveryDerivation,

    /// A seed cannot be split into shares in the way that was asked.
    #[error("the seed cannot be split into these shares: {0}")]
    InvalidSplit(&'static str),

    /// Shares do not combine into a seed.
    #[error("the shares do not combine: {0}")]
    SharesDoNotCombine(&'static str),

    /// The shares, with or without the recovery phrase, do not give the next root key that
    /// the key log commits to.
    #[error("the shares and the phrase do not give the next root key of this person")]
    RecoveryMismatch,

    /// A message with a share of the quorum is not valid.
    #[error("the share is not valid: {0}")]
    InvalidShare(&'static str),

    /// A request for a share of the quorum, or the answer to it, is not valid.
    #[error("the request for a share is not valid: {0}")]
    InvalidShareRequest(&'static str),

    /// The file of the quorum in the root directory holds something else.
    #[error("the file of the quorum is not valid: {0}")]
    InvalidQuorumFile(&'static str),

    /// A recovery of the identity on a new machine cannot use what the helpers gave.
    #[error("the recovery is not possible: {0}")]
    InvalidRecovery(&'static str),

    /// The phrase does not give the next root key, and no helper gave a share.
    #[error(
        "the phrase does not give the next root key of this person, \
         or the identity is in quorum mode and no helper gave a share"
    )]
    RecoveryWithoutShare,

    /// The file with the time of the last phrase check holds something else.
    #[error("{} is not a file of the last phrase check", .path.display())]
    InvalidCheckFile {
        /// The file.
        path: PathBuf,
    },

    /// The file of phrase mode in the root directory holds something else.
    #[error("the file of phrase mode is not valid: {0}")]
    InvalidPhraseFile(&'static str),

    /// The identity is not in phrase mode.
    #[error("{} is not in phrase mode", .dir.display())]
    NotPhraseMode {
        /// The root directory.
        dir: PathBuf,
    },

    /// The identity is already in phrase mode.
    #[error("{} is already in phrase mode", .dir.display())]
    AlreadyPhraseMode {
        /// The root directory.
        dir: PathBuf,
    },

    /// A test build made the identity with a weak derivation of the next root key.
    #[error(
        "this identity was made by a test build and cannot be used: {}",
        .dir.display()
    )]
    TestIdentity {
        /// The root directory.
        dir: PathBuf,
    },

    /// The identity is not in quorum mode.
    #[error("{} is not in quorum mode", .dir.display())]
    NotQuorumMode {
        /// The root directory.
        dir: PathBuf,
    },

    /// The identity is already in quorum mode.
    #[error("{} is already in quorum mode", .dir.display())]
    AlreadyQuorumMode {
        /// The root directory.
        dir: PathBuf,
    },

    /// A quorum needs more devices than the person has.
    #[error(
        "a quorum with the threshold {threshold} needs at least {need} other devices that are \
         not revoked, and there are {have}"
    )]
    TooFewDevices {
        /// The threshold of the quorum.
        threshold: u8,
        /// How many devices are there, without the machine that holds the root keys.
        have: usize,
        /// How many devices are needed.
        need: usize,
    },

    /// Too few devices gave their share.
    #[error("{have} of the {need} devices that are needed gave their share")]
    TooFewShares {
        /// How many devices gave a share.
        have: usize,
        /// How many devices must give one.
        need: usize,
    },

    /// The file of a share holds something other than a share.
    #[error("{} is not a valid share: {reason}", .path.display())]
    InvalidShareFile {
        /// The file of the share.
        path: PathBuf,
        /// What is wrong with the file.
        reason: &'static str,
    },

    /// The text is not a backup of a root key.
    #[error("the text is not a backup of a root key")]
    InvalidBackup,

    /// The bytes are not a backup file of an identity, or the file is damaged.
    #[error("this is not a valid backup file: {0}")]
    InvalidBackupFile(&'static str),

    /// The passphrase of a backup file is wrong.
    #[error("the passphrase of the backup is wrong")]
    WrongBackupPassphrase,

    /// The identity has rotations or a recovery phrase, so its backup is a file with the
    /// key log and not a short string.
    #[error("the backup of {} is a file with the key log, not a string", .dir.display())]
    BackupNeedsFile {
        /// The directory of the store.
        dir: PathBuf,
    },

    /// The identity is in quorum mode. Its backup is the recovery phrase and the devices.
    #[error("{} is in quorum mode and has no backup file", .dir.display())]
    NoBackupInQuorumMode {
        /// The directory of the store.
        dir: PathBuf,
    },

    /// The checksum of a backup does not match. A character was mistyped.
    #[error("the backup has a mistyped character: its checksum does not match")]
    BackupChecksum,

    /// The backup holds the other root key of the person.
    #[error("this is a backup of the {found} root key, not of the {expected} one")]
    WrongRootSlot {
        /// The key that was asked for.
        expected: RootSlot,
        /// The key that the backup holds.
        found: RootSlot,
    },

    /// No inception record is stored in this file.
    #[error("{} does not exist", .path.display())]
    RecordMissing {
        /// The record file.
        path: PathBuf,
    },

    /// An inception record is already stored in this file. It is never replaced.
    #[error("{} already holds an inception record", .path.display())]
    RecordExists {
        /// The record file.
        path: PathBuf,
    },

    /// The file holds something other than an inception record.
    #[error("{} is not an inception record file", .path.display())]
    InvalidRecord {
        /// The record file.
        path: PathBuf,
        /// What is wrong with the file.
        source: Source,
    },

    /// The directory holds a root key but no inception record: an earlier `init` did not finish.
    #[error(
        "{} holds an unfinished identity: {} is present, the inception record is missing",
        .dir.display(),
        .present.display()
    )]
    IncompleteRoot {
        /// The directory of the store.
        dir: PathBuf,
        /// The key file that was found.
        present: PathBuf,
    },

    /// The directory holds no identity: no inception record and no root key.
    #[error("no identity in {}", .dir.display())]
    NoRoot {
        /// The directory of the store.
        dir: PathBuf,
    },

    /// A stored root key is not the key that the inception record names.
    #[error("{} does not belong to the stored identity", .path.display())]
    RootMismatch {
        /// The key file.
        path: PathBuf,
    },

    /// The next root key was asked for, but the store does not hold it.
    #[error("the next root key is not stored in {}", .dir.display())]
    NextNotOnDevice {
        /// The directory of the store.
        dir: PathBuf,
    },

    /// The imported keys belong to another person than the expected one.
    #[error("the keys belong to {found}, not to {expected}")]
    PersonMismatch {
        /// The person that was asked for.
        expected: PersonId,
        /// The person that the keys belong to.
        found: PersonId,
    },

    /// A new passphrase is too short to protect a root key.
    #[error("the passphrase must have at least {min} characters")]
    WeakPassphrase {
        /// The smallest number of characters that is accepted.
        min: usize,
    },

    /// The passphrase does not open the encrypted root key, or the key file was changed.
    #[error("the passphrase does not open the root key")]
    WrongPassphrase,

    /// The root key is encrypted and no passphrase was given.
    #[error("the root key is encrypted and needs a passphrase")]
    PassphraseRequired,

    /// The bytes of an encrypted root key are damaged or ask for a cost that is not accepted.
    #[error("the encrypted root key is not valid: {0}")]
    InvalidEncryptedRoot(&'static str),

    /// The text is not the name of a device.
    #[error("the name of a device is not valid: {0}")]
    InvalidDeviceName(&'static str),

    /// The root key is not the key that the inception record names as current.
    #[error("the root key is not the current root key of the inception record")]
    NotCurrentRoot,

    /// The certificate names another person than the inception record.
    #[error("the certificate belongs to {found}, not to {expected}")]
    CertPersonMismatch {
        /// The person of the inception record.
        expected: PersonId,
        /// The person that the certificate names.
        found: PersonId,
    },

    /// The certificate names a root key that this version of the core does not know.
    #[error("unknown root key number {0}")]
    UnknownRootSeq(u32),

    /// The bytes are not a device certificate.
    #[error("the bytes are not a device certificate: {0}")]
    InvalidDeviceCert(&'static str),

    /// The bytes are not a revocation list.
    #[error("the bytes are not a revocation list: {0}")]
    InvalidRevocationList(&'static str),

    /// The revocation list names another person than the inception record.
    #[error("the revocation list belongs to {found}, not to {expected}")]
    RevocationPersonMismatch {
        /// The person of the inception record.
        expected: PersonId,
        /// The person that the list names.
        found: PersonId,
    },

    /// The file holds something other than a valid revocation list of the person.
    #[error("{} is not a valid revocation list", .path.display())]
    InvalidRevocationFile {
        /// The file of the list.
        path: PathBuf,
        /// What is wrong with the file.
        source: Source,
    },

    /// No revocation list is stored in this file.
    #[error("{} does not exist", .path.display())]
    RevocationListMissing {
        /// The file of the list.
        path: PathBuf,
    },

    /// The revocation list of the person names this device.
    #[error("this device is revoked")]
    ThisDeviceIsRevoked,

    /// A newer revocation list leaves out a device that the current list revokes. A list
    /// only grows, so such a list is refused.
    #[error("the revocation list leaves out a device that the current list revokes")]
    RevocationDropsDevice,

    /// The revocation list could not be checked.
    #[error("the revocation list could not be checked")]
    RevocationNotChecked,

    /// A node without a device proof cannot check a revocation list.
    #[error("a node without a device proof takes no revocation list")]
    RevocationNeedsProof,

    /// The device is already revoked. Nothing was written.
    #[error("the device {} is already revoked", .node.short())]
    AlreadyRevoked {
        /// The device.
        node: NodeId,
    },

    /// The device is the machine that holds the root keys. It cannot revoke itself.
    #[error("the machine that holds the root keys cannot revoke itself")]
    CannotRevokeSelf,

    /// The bytes are not a relay list.
    #[error("the bytes are not a relay list: {0}")]
    InvalidRelayList(&'static str),

    /// The relay list names another person than the key log.
    #[error("the relay list belongs to {found}, not to {expected}")]
    RelayListPersonMismatch {
        /// The person of the key log.
        expected: PersonId,
        /// The person that the list names.
        found: PersonId,
    },

    /// The relay list is not newer than the list that the device holds. A device takes a
    /// list only with a higher version.
    #[error("the relay list has the version {found}, and the stored list has {held}")]
    RelayListNotNewer {
        /// The version of the list that the device holds.
        held: u64,
        /// The version of the list that was refused.
        found: u64,
    },

    /// The relay list already holds as many relay keys as it can, or its version cannot grow.
    #[error("the relay list is full")]
    RelayListFull,

    /// A temporary file is in the way: another change of the relay list runs now, or an
    /// earlier one was interrupted. If none runs, remove the file.
    #[error(
        "{} exists: another change of the relay list runs now, or an earlier one was interrupted",
        .path.display()
    )]
    RelayListBusy {
        /// The temporary file.
        path: PathBuf,
    },

    /// The bytes are not the key of a relay.
    #[error("this is not the key of a relay")]
    InvalidRelayKey,

    /// The file of the relay key holds something other than a relay key.
    #[error("{} does not hold the key of a relay", .path.display())]
    InvalidRelayKeyFile {
        /// The file.
        path: PathBuf,
    },

    /// The relay of this machine did not start.
    #[error("the relay did not start: {0}")]
    RelayStart(String),

    /// The invite names the relay of this machine, and no running relay took the invite in
    /// time. A new device could not reach this machine through the relay, so the invite
    /// was not shown.
    #[error("the relay of this machine does not run, so it did not take the invite")]
    RelayNotRunning,

    /// The invite names a relay on another machine, and that relay answered but did not
    /// take the invite: it holds as many live invites as it can. A new device could not
    /// reach this machine through the relay, so the invite was not shown.
    #[error("the relay did not take the invite: it holds too many live invites")]
    RelayRefusedInvite,

    /// The bytes are not an admitted list.
    #[error("the bytes are not an admitted list: {0}")]
    InvalidAdmittedList(&'static str),

    /// The admitted list is older than the list that the relay machine holds.
    #[error("the admitted list has the version {found}, and the stored list has {held}")]
    AdmittedListNotNewer {
        /// The version of the list that the relay machine holds.
        held: u64,
        /// The version of the list that was refused.
        found: u64,
    },

    /// The revocation list is older than the list that the relay machine holds.
    #[error("the revocation list has the version {found}, and the stored list has {held}")]
    RevocationListNotNewer {
        /// The version of the list that the relay machine holds.
        held: u64,
        /// The version of the list that was refused.
        found: u64,
    },

    /// The bytes are not a pack for a relay machine.
    #[error("the bytes are not a pack for a relay: {0}")]
    InvalidRelayPack(&'static str),

    /// The key log of the pack does not continue the key log that the relay machine
    /// holds: it is the log of another person, a shorter log, or a log with another
    /// rotation at the same place.
    #[error("the key log of the pack does not continue the key log of this relay: {0}")]
    RelayTrustMismatch(&'static str),

    /// The pack does not name the relay of this machine in its relay list.
    #[error("the relay list of the pack does not hold the relay {relay} of this machine")]
    RelayNotInPack {
        /// The key of the relay of this machine.
        relay: RelayKey,
    },

    /// The relay machine holds no lists: no pack was imported.
    #[error("this machine holds no admitted list")]
    NoRelayLists,

    /// The person has no relay, so there is nothing to give to a relay machine.
    #[error("the person has no relay")]
    NoRelayListed,

    /// The file with the status of the relay of this machine is damaged.
    #[error("{path} does not hold the status of a relay")]
    InvalidRelayStatus {
        /// The file.
        path: PathBuf,
    },

    /// The relay list of the person already holds this key.
    #[error("the relay {relay} is already in the relay list")]
    RelayAlreadyListed {
        /// The key.
        relay: RelayKey,
    },

    /// The bytes are not an address record of a relay, or the relay key did not sign them.
    #[error("the bytes are not an address record of a relay: {0}")]
    InvalidRelayRecord(&'static str),

    /// The relay list of the person does not hold the key of this address record. A device
    /// takes no address of such a relay.
    #[error("the relay {relay} is not in the relay list")]
    RelayNotListed {
        /// The key that signed the record.
        relay: RelayKey,
    },

    /// The address record is not newer than the record that the device holds for the same
    /// relay. A device takes a record only with a higher sequence number.
    #[error("the address record has the number {found}, and the stored record has {held}")]
    RelayRecordNotNewer {
        /// The sequence number of the record that the device holds.
        held: u64,
        /// The sequence number of the record that was refused.
        found: u64,
    },

    /// The values of the shared relay of a build do not fit each other.
    #[error("the shared relay of this build is not valid: {0}")]
    InvalidSharedRelay(&'static str),

    /// The machine holds root keys or is a device of a person, and a shared relay was
    /// asked for on it.
    #[error(
        "a shared relay runs on a machine of its own, and this machine holds root keys or is a device of a person"
    )]
    SharedRelayNeedsOwnMachine,

    /// The node runs on the own relays of its person, and no relay answers now.
    #[error("no relay of this device answers, so this device cannot reach another device now")]
    OwnRelayUnreachable,

    /// The text is not a name for a friend.
    #[error("the name of a friend is not valid: {0}")]
    InvalidFriendName(&'static str),

    /// The bytes are not an entry of a friend, or the entry does not verify.
    #[error("the entry of a friend is not valid: {0}")]
    InvalidFriendEntry(&'static str),

    /// A file of the list of friends is damaged or does not verify.
    #[error("{} does not hold a valid friend: {reason}", .path.display())]
    InvalidFriendFile {
        /// The file.
        path: PathBuf,
        /// What is wrong with the file.
        reason: String,
    },

    /// The device has the limited role, so it adds and removes no friend.
    #[error("this device has the limited role, so it cannot add or remove a friend")]
    FriendsNeedFullRole,

    /// The device has no device proof, so its person has no friends on it.
    #[error("this device has no device proof, so it has no friends")]
    FriendsNeedProof,

    /// The person is not a friend.
    #[error("{person} is not a friend")]
    NotAFriend {
        /// The person.
        person: PersonId,
    },

    /// This device is in a call, calls a friend or rings. It takes one call at a time.
    #[error("this device is in another call")]
    InACall,

    /// The call ended, so it takes no frame.
    #[error("the call ended")]
    CallEnded,

    /// A frame of a call is empty or longer than the limit.
    #[error("a frame of {size} bytes does not fit a call")]
    CallFrameSize {
        /// The length of the frame, in bytes.
        size: usize,
    },

    /// The list of friends did not take the change.
    #[error("the list of friends did not take the change: {0}")]
    FriendNotTaken(&'static str),

    /// The file holds something other than a valid relay list or valid address records.
    #[error("{} does not hold valid data of the relays", .path.display())]
    InvalidRelayFile {
        /// The file.
        path: PathBuf,
        /// What is wrong with the file.
        source: Source,
    },

    /// The revocation list already holds as many devices as it can.
    #[error("the revocation list is full")]
    RevocationListFull,

    /// A temporary file is in the way: another revocation runs now, or an earlier one was
    /// interrupted. If none runs, remove the file.
    #[error(
        "{} exists: another revocation runs now, or an earlier one was interrupted",
        .path.display()
    )]
    RevocationBusy {
        /// The temporary file.
        path: PathBuf,
    },

    /// The device is revoked. A revoked device gets no certificate.
    #[error("the device {} is revoked", .node.short())]
    DeviceIsRevoked {
        /// The device.
        node: NodeId,
    },

    /// The file holds something other than the registry of the issued devices.
    #[error("{} is not a valid registry of devices: {reason}", .path.display())]
    InvalidDevicesFile {
        /// The file of the registry.
        path: PathBuf,
        /// What is wrong with the file.
        reason: &'static str,
    },

    /// A temporary file is in the way: another certificate is issued now, or an earlier
    /// issue was interrupted. If none runs, remove the file.
    #[error(
        "{} exists: another certificate is issued now, or an earlier issue was interrupted",
        .path.display()
    )]
    DevicesBusy {
        /// The temporary file.
        path: PathBuf,
    },

    /// The proof of a device does not hold the key log of the store: another person issued
    /// it, or an older or a newer root key did.
    #[error("the certificate of {node} was not issued with the current root key of this store")]
    NotOfCurrentRoot {
        /// The device of the proof.
        node: NodeId,
    },

    /// The registry already holds as many devices as it can.
    #[error("the registry of devices is full")]
    DevicesFull,

    /// A rotation of the root key runs now in another process.
    #[error("{} is locked: a rotation of the root key runs now", .path.display())]
    RotationInProgress {
        /// The lock file of the rotation.
        path: PathBuf,
    },

    /// The file holds something other than the bundle of the last rotation.
    #[error("{} is not a valid rotation bundle: {reason}", .path.display())]
    InvalidBundleFile {
        /// The file of the bundle.
        path: PathBuf,
        /// What is wrong with the file.
        reason: &'static str,
    },

    /// The root machine refused to let this device join the person.
    #[error("the root machine refused: {0}")]
    PairRefused(PairFailure),

    /// Pairing failed for a reason other than a refusal by the root machine.
    #[error("pairing failed: {0}")]
    PairFailed(PairFailure),

    /// A file that the node keeps next to its key was refused.
    #[error("{}: {source}", .path.display())]
    NodeFile {
        /// The file.
        path: PathBuf,
        /// Why it was refused.
        source: Box<Error>,
    },

    /// A revocation list lies next to the key, and the node has no device proof to check
    /// it with.
    #[error(
        "{} is a revocation list, and this device has no device proof to check it with",
        .path.display()
    )]
    ListWithoutProof {
        /// The file of the list.
        path: PathBuf,
    },

    /// The file of the choice for the public services holds something other than a choice.
    #[error("{} is not a file of the choice for the public services", .path.display())]
    ServicesFile {
        /// The file.
        path: PathBuf,
    },

    /// The file of the chosen sound devices holds something other than a choice, or a
    /// choice does not fit into the file.
    #[error("{} is not a file of the chosen sound devices", .path.display())]
    SoundFile {
        /// The file.
        path: PathBuf,
    },

    /// The app knows no model with this name. It loads only a model of its own list.
    #[error("{id} is not a model of the list of the app")]
    ModelNotListed {
        /// The name that was asked for.
        id: String,
    },

    /// A file of a model does not have the SHA-256 of the list. The file was deleted.
    #[error(
        "The file is not the file of the list: its SHA-256 is different. It was deleted from {}.",
        .path.display()
    )]
    ModelHashMismatch {
        /// The file that was deleted.
        path: PathBuf,
    },

    /// The person did not agree to the download of a model on this device.
    #[error("Nobody agreed to the download of a model on this device.")]
    ModelDownloadsNotAllowed,

    /// The file of the answer for the download of a model holds something other than an
    /// answer.
    #[error("{} is not a file of the answer for the download of a model", .path.display())]
    ModelDownloadsFile {
        /// The file.
        path: PathBuf,
    },

    /// Something that is not a file lies in the place of a model.
    #[error("{} is not a file of a model", .path.display())]
    ModelFile {
        /// The path.
        path: PathBuf,
    },

    /// The place of the models has too little free space for the file.
    #[error(
        "Not enough free space for the model: the file needs {}, and {} is free.",
        crate::model::amount(*.needed),
        crate::model::amount(*.free)
    )]
    ModelNoRoom {
        /// The bytes that the download still needs.
        needed: u64,
        /// The free bytes in the place of the models.
        free: u64,
    },

    /// The person did not turn the public services on for this device, so the node has no
    /// way to reach another node.
    #[error("the public relays and the lookup service are off for this device")]
    PublicServicesOff,

    /// The text is not an invite.
    #[error("the text is not an invite")]
    InvalidInvite,

    /// The checksum of an invite does not match. A character was mistyped.
    #[error("the invite has a mistyped character: its checksum does not match")]
    InviteChecksum,

    /// The bytes or the text are not a device proof.
    #[error("the bytes are not a device proof: {0}")]
    InvalidDeviceProof(&'static str),

    /// No device proof is stored in this file.
    #[error("{} does not exist", .path.display())]
    ProofMissing {
        /// The proof file.
        path: PathBuf,
    },

    /// The proof was issued for another device than this one.
    #[error("the proof is for device {found}, this device is {expected}")]
    ProofForAnotherDevice {
        /// The key of this device.
        expected: NodeId,
        /// The key of the device that the proof names.
        found: NodeId,
    },

    /// This machine holds the proof of a device of another person than the person of the
    /// root keys.
    #[error("this machine is a device of {found}, and the root keys belong to {expected}")]
    ProofOfAnotherPerson {
        /// The person of the root keys.
        expected: PersonId,
        /// The person that the stored proof names.
        found: PersonId,
    },

    /// The signature does not belong to this key, context and payload.
    #[error("the signature is not valid")]
    BadSignature,
}

impl Error {
    pub(crate) fn bind(source: impl StdError + Send + Sync + 'static) -> Self {
        Self::Bind(Box::new(source))
    }

    pub(crate) fn connect(source: impl StdError + Send + Sync + 'static) -> Self {
        Self::Connect(Box::new(source))
    }

    pub(crate) fn stream(source: impl StdError + Send + Sync + 'static) -> Self {
        Self::Stream(Box::new(source))
    }
}

pub(crate) fn report(error: &dyn StdError) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::{Error, report};

    #[test]
    fn report_of_an_error_without_a_cause_is_its_message() {
        assert_eq!(report(&Error::EchoMismatch), "echo mismatch");
    }

    #[test]
    fn report_appends_every_cause() {
        let error = Error::stream(Error::connect(io::Error::other("socket closed")));

        assert_eq!(report(&error), "stream failed: connecting: socket closed");
    }

    #[test]
    fn bind_keeps_the_cause() {
        let error = Error::bind(io::Error::other("port taken"));

        assert_eq!(report(&error), "binding endpoint: port taken");
    }
}
