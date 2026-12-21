use std::{fmt, sync::LazyLock};

use zeroize::Zeroizing;

use crate::error::{Error, Result};

const LIST: &str = include_str!("wordlist/eff_large_wordlist.txt");
const WORDS: usize = 7;
const LIST_SIZE: u16 = 7776;
const FAIR_LIMIT: u16 = 62208;
const LONGEST_WORD: usize = 9;
const PLACEHOLDER: &str = "RecoveryPhrase(..)";

static WORD_LIST: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    LIST.lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(_, word)| word)
        .collect()
});

/// The recovery phrase of a person: 7 words from the EFF Large Wordlist.
///
/// The phrase is a secret like a root key. It has no `Display`, its `Debug` shows no word,
/// and its memory is erased when it is dropped. [`canonical`](Self::canonical) is the one
/// way to read the words.
pub struct RecoveryPhrase {
    words: Zeroizing<[u16; WORDS]>,
    typed: bool,
}

impl RecoveryPhrase {
    /// Makes a new phrase. Each word is chosen with randomness from the operating system,
    /// and each word of the list has the same chance.
    pub fn generate() -> Result<Self> {
        Self::generate_with(|bytes| {
            getrandom::fill(bytes).map_err(|source| Error::Random(Box::new(source)))
        })
    }

    fn generate_with(mut random: impl FnMut(&mut [u8; 2]) -> Result<()>) -> Result<Self> {
        let mut phrase = Self {
            words: Zeroizing::new([0; WORDS]),
            typed: false,
        };
        for slot in phrase.words.iter_mut() {
            *slot = index(&mut random)?;
        }
        Ok(phrase)
    }

    /// Reads a phrase that a person typed.
    ///
    /// Case is ignored, and so is white space before, after and between the words. The text
    /// must hold exactly 7 words of the list. An error names the position of a wrong word
    /// and never holds the text.
    pub fn parse(text: &str) -> Result<Self> {
        let mut phrase = Self {
            words: Zeroizing::new([0; WORDS]),
            typed: false,
        };
        let mut words = 0;
        for word in text.split_whitespace() {
            if let Some(slot) = phrase.words.get_mut(words) {
                let position = words + 1;
                *slot = find(word).ok_or(Error::PhraseWord { position })?;
            }
            words += 1;
        }
        if words != WORDS {
            return Err(Error::PhraseLength { words });
        }
        Ok(phrase)
    }

    /// Marks the phrase as typed by the person now, at a keyboard. A phrase from a
    /// variable or a file does not show that the person still has it, so it stays
    /// unmarked. Only a marked phrase sets the time of the last phrase check of a
    /// [`RootStore`](crate::RootStore).
    pub fn typed_by_person(mut self) -> Self {
        self.typed = true;
        self
    }

    /// The position of the first word that differs from `other`, from 1. `None` if the
    /// two phrases are the same.
    ///
    /// A program uses it when a person types a new phrase again, to say which word to
    /// look at. The result holds no word.
    pub fn first_difference(&self, other: &Self) -> Option<usize> {
        let mut first = None;
        for (place, (own, theirs)) in self.words.iter().zip(other.words.iter()).enumerate() {
            if own != theirs && first.is_none() {
                first = Some(place + 1);
            }
        }
        first
    }

    pub(crate) fn typed(&self) -> bool {
        self.typed
    }

    /// The canonical form of the phrase: the 7 words in lowercase with one space between
    /// them. The text is a plain secret, and it is erased when it is dropped.
    pub fn canonical(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(String::with_capacity(WORDS * (LONGEST_WORD + 1)));
        for (place, index) in self.words.iter().enumerate() {
            if place > 0 {
                text.push(' ');
            }
            text.push_str(WORD_LIST.get(usize::from(*index)).copied().unwrap_or(""));
        }
        text
    }
}

impl fmt::Debug for RecoveryPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(PLACEHOLDER)
    }
}

fn index(mut random: impl FnMut(&mut [u8; 2]) -> Result<()>) -> Result<u16> {
    let mut bytes = Zeroizing::new([0u8; 2]);
    loop {
        random(&mut bytes)?;
        let value = u16::from_be_bytes(*bytes);
        if value < FAIR_LIMIT {
            return Ok(value % LIST_SIZE);
        }
    }
}

fn find(word: &str) -> Option<u16> {
    let lower = Zeroizing::new(word.to_ascii_lowercase());
    let found = WORD_LIST.binary_search(&lower.as_str()).ok()?;
    u16::try_from(found).ok()
}

#[cfg(test)]
mod tests;
