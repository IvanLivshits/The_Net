use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

const MAX_CONTEXT: usize = 255;

pub(crate) const BACKUP: Tag = Tag::new("thenet/backup/v1");
pub(crate) const BACKUP_FILE: Tag = Tag::new("thenet/backup-file/v1");
pub(crate) const FRIEND_CODE: Tag = Tag::new("thenet/friend-code/v1");
pub(crate) const FRIEND_DIGEST: Tag = Tag::new("thenet/friend-digest/v1");
pub(crate) const INVITE: Tag = Tag::new("thenet/invite/v1");
pub(crate) const NEXT_ROOT: Tag = Tag::new("thenet/next-root/v1");
pub(crate) const PAIR_CODE: Tag = Tag::new("thenet/pair-code/v1");
pub(crate) const PAIR_PROOF: Tag = Tag::new("thenet/pair-proof/v1");
pub(crate) const PERSON: Tag = Tag::new("thenet/person/v1");
pub(crate) const RELAY_ADMIT: Tag = Tag::new("thenet/relay-admit/v1");
pub(crate) const RELAY_PIN: Tag = Tag::new("thenet/relay-pin/v1");
pub(crate) const RELAY_GUEST: Tag = Tag::new("thenet/relay-guest/v1");
pub(crate) const RECOVERY_ED25519: Tag = Tag::new("thenet/recovery-ed25519/v1");
pub(crate) const RECOVERY_ML_DSA: Tag = Tag::new("thenet/recovery-ml-dsa/v1");
pub(crate) const RECOVERY_SALT: Tag = Tag::new("thenet/recovery-salt/v1");
pub(crate) const RECOVER_SESSION: Tag = Tag::new("thenet/recover-session/v1");
pub(crate) const RECOVERY_SHARE: Tag = Tag::new("thenet/recovery-share/v1");
pub(crate) const ROTATION_PREV: Tag = Tag::new("thenet/rotation-prev/v1");
pub(crate) const SHARE_CALL: Tag = Tag::new("thenet/share-call/v1");
pub(crate) const SHARE_NONCE: Tag = Tag::new("thenet/share-nonce/v1");
pub(crate) const SHARE_SEAL: Tag = Tag::new("thenet/share-seal/v1");

#[derive(Debug, Clone, Copy)]
pub(crate) struct Tag(&'static str);

impl Tag {
    pub(crate) const fn new(text: &'static str) -> Self {
        assert!(valid(text), "a tag must be 1 to 255 ASCII bytes");
        Self(text)
    }
}

pub(crate) fn frame(context: &str, payload: &[u8]) -> Result<Vec<u8>> {
    if !valid(context) {
        return Err(Error::InvalidContext);
    }
    let length = u8::try_from(context.len()).map_err(|_| Error::InvalidContext)?;
    Ok(join(length, context, payload))
}

pub(crate) fn hash(tag: Tag, bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    #[expect(
        clippy::cast_possible_truncation,
        reason = "`Tag::new` takes a text of 1 to 255 bytes"
    )]
    let length = tag.0.len() as u16;
    hasher.update(length.to_be_bytes());
    hasher.update(tag.0);
    hasher.update(bytes);
    hasher.finalize().into()
}

const fn valid(context: &str) -> bool {
    !context.is_empty() && context.len() <= MAX_CONTEXT && context.is_ascii()
}

fn join(length: u8, context: &str, payload: &[u8]) -> Vec<u8> {
    let length = u16::from(length);

    let mut message = Vec::with_capacity(2 + context.len() + payload.len());
    message.extend_from_slice(&length.to_be_bytes());
    message.extend_from_slice(context.as_bytes());
    message.extend_from_slice(payload);
    message
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::{
        BACKUP, INVITE, NEXT_ROOT, PAIR_CODE, PAIR_PROOF, PERSON, Tag, frame, hash, valid,
    };
    use crate::error::Error;

    #[test]
    fn frame_is_the_big_endian_context_length_then_context_then_payload() {
        assert_eq!(frame("ab", b"c").unwrap(), [0, 2, b'a', b'b', b'c']);
        assert_eq!(frame("a", b"bc").unwrap(), [0, 1, b'a', b'b', b'c']);
        assert_eq!(frame("a", b"").unwrap(), [0, 1, b'a']);
    }

    #[test]
    fn frame_accepts_the_longest_context() {
        let context = "c".repeat(255);

        let message = frame(&context, b"p").unwrap();

        assert_eq!(message[..2], [0, 255]);
        assert_eq!(message.len(), 2 + 255 + 1);
    }

    #[test]
    fn frame_rejects_an_empty_context() {
        let error = frame("", b"payload").unwrap_err();

        assert!(matches!(error, Error::InvalidContext), "{error}");
    }

    #[test]
    fn frame_rejects_a_context_that_is_not_ascii() {
        let error = frame("thenet/тест/v1", b"payload").unwrap_err();

        assert!(matches!(error, Error::InvalidContext), "{error}");
    }

    #[test]
    fn frame_rejects_a_context_longer_than_255_bytes() {
        let error = frame(&"c".repeat(256), b"payload").unwrap_err();

        assert!(matches!(error, Error::InvalidContext), "{error}");
    }

    #[test]
    fn valid_accepts_1_to_255_ascii_bytes_only() {
        assert!(valid("a"));
        assert!(valid(&"c".repeat(255)));
        assert!(!valid(""));
        assert!(!valid(&"c".repeat(256)));
        assert!(!valid("é"));
    }

    #[test]
    fn hash_is_sha256_of_the_framed_tag_and_bytes() {
        let expected: [u8; 32] = Sha256::digest([0, 2, b'a', b'b', b'c']).into();

        assert_eq!(hash(Tag::new("ab"), b"c"), expected);
        assert_eq!(
            hash(PERSON, b"record"),
            <[u8; 32]>::from(Sha256::digest(
                frame("thenet/person/v1", b"record").unwrap()
            ))
        );
    }

    #[test]
    fn hash_of_a_fixed_input_never_changes() {
        let text: String = hash(Tag::new("a"), b"")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();

        assert_eq!(text, GOLDEN_HASH);
    }

    const GOLDEN_HASH: &str = "6a9662194f63c1d38f6685d65fd9d380e049f447fb13e0b9d9c7a4f2d92015cc";

    #[test]
    fn hash_signs_the_border_between_tag_and_bytes() {
        assert_ne!(hash(Tag::new("ab"), b"c"), hash(Tag::new("a"), b"bc"));
    }

    #[test]
    fn the_protocol_tags_differ() {
        assert_ne!(hash(NEXT_ROOT, b"x"), hash(PERSON, b"x"));
        assert_ne!(hash(BACKUP, b"x"), hash(PERSON, b"x"));
        assert_eq!(BACKUP.0, "thenet/backup/v1");
        assert_eq!(super::BACKUP_FILE.0, "thenet/backup-file/v1");
        assert_ne!(hash(super::BACKUP_FILE, b"x"), hash(BACKUP, b"x"));
        assert_eq!(INVITE.0, "thenet/invite/v1");
        assert_eq!(PAIR_CODE.0, "thenet/pair-code/v1");
        assert_eq!(PAIR_PROOF.0, "thenet/pair-proof/v1");
        assert_ne!(hash(PAIR_CODE, b"x"), hash(PAIR_PROOF, b"x"));
        assert_ne!(hash(INVITE, b"x"), hash(BACKUP, b"x"));
        assert_eq!(NEXT_ROOT.0, "thenet/next-root/v1");
        assert_eq!(PERSON.0, "thenet/person/v1");
    }

    #[test]
    #[should_panic(expected = "a tag must be 1 to 255 ASCII bytes")]
    fn a_tag_that_is_not_valid_is_refused() {
        let _ = Tag::new("");
    }
}
