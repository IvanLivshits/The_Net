use std::fmt;

use zeroize::Zeroizing;

use crate::error::{Error, Result};

const MIN_CHARACTERS: usize = 10;

/// The passphrase that encrypts the root keys of a person on disk. It is never printed.
pub struct Passphrase(Zeroizing<String>);

impl Passphrase {
    /// Takes the passphrase as it was typed. The text is used byte for byte.
    ///
    /// There is no check of the length here: a passphrase that opens a store must stay
    /// usable when the rules for new passphrases change.
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Checks a passphrase that a person chooses now. A passphrase with fewer than 10
    /// characters is [`Error::WeakPassphrase`].
    ///
    /// Every method that takes a new passphrase makes this check itself. A program calls
    /// it to refuse a passphrase before it asks for more.
    pub fn check_new(&self) -> Result<()> {
        if self.0.chars().count() < MIN_CHARACTERS {
            return Err(Error::WeakPassphrase {
                min: MIN_CHARACTERS,
            });
        }
        Ok(())
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase(..)")
    }
}

#[cfg(test)]
mod tests {
    use zeroize::ZeroizeOnDrop;

    use super::Passphrase;
    use crate::error::Error;

    fn passphrase(text: &str) -> Passphrase {
        Passphrase::new(text.to_string())
    }

    #[test]
    fn the_bytes_are_the_text_as_it_was_typed() {
        assert_eq!(passphrase(" Пароль 1 ").as_bytes(), " Пароль 1 ".as_bytes());
    }

    #[test]
    fn ten_characters_are_strong_enough() {
        assert!(passphrase("0123456789").check_new().is_ok());
        assert!(passphrase("0123456789 and more").check_new().is_ok());
    }

    #[test]
    fn nine_characters_are_weak() {
        let error = passphrase("012345678").check_new().unwrap_err();

        assert!(
            matches!(error, Error::WeakPassphrase { min: 10 }),
            "{error}"
        );
        assert_eq!(
            error.to_string(),
            "the passphrase must have at least 10 characters"
        );
    }

    #[test]
    fn the_length_is_counted_in_characters_and_not_in_bytes() {
        assert!("пароль".len() >= 10);

        assert!(passphrase("пароль").check_new().is_err());
        assert!(passphrase("парольпаро").check_new().is_ok());
    }

    #[test]
    fn a_short_passphrase_can_still_be_made() {
        assert_eq!(passphrase("short").as_bytes(), b"short");
        assert_eq!(passphrase("").as_bytes(), b"");
    }

    #[test]
    fn debug_output_shows_no_passphrase() {
        let text = format!("{:?}", passphrase("correct horse battery"));

        assert_eq!(text, "Passphrase(..)");
    }

    #[test]
    fn the_text_is_wiped_when_the_passphrase_is_dropped() {
        fn wiped_on_drop<T: ZeroizeOnDrop>(_: &T) {}

        wiped_on_drop(&passphrase("correct horse battery").0);
    }
}
