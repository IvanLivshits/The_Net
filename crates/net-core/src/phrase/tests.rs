use std::collections::{BTreeSet, VecDeque};

use sha2::{Digest, Sha256};
use zeroize::ZeroizeOnDrop;

use super::{
    FAIR_LIMIT, LIST, LIST_SIZE, LONGEST_WORD, PLACEHOLDER, RecoveryPhrase, WORD_LIST, WORDS, find,
    index,
};
use crate::error::{Error, Result};

const LIST_SHA256: &str = "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e";
const PHRASE: &str = "abacus drop-down zoom yo-yo felt-tip t-shirt abdomen";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn fake(values: &[u16]) -> impl FnMut(&mut [u8; 2]) -> Result<()> + use<> {
    let mut values: VecDeque<u16> = values.iter().copied().collect();
    move |bytes| {
        let value = values.pop_front().ok_or(Error::EchoMismatch)?;
        *bytes = value.to_be_bytes();
        Ok(())
    }
}

fn words(phrase: &RecoveryPhrase) -> Vec<String> {
    phrase.canonical().split(' ').map(str::to_owned).collect()
}

#[test]
fn the_bundled_list_is_the_file_that_the_attribution_names() {
    assert_eq!(hex(&Sha256::digest(LIST.as_bytes())), LIST_SHA256);
    let attribution = include_str!("../wordlist/ATTRIBUTION.md");
    assert!(attribution.contains(LIST_SHA256));
}

#[test]
fn the_list_has_7776_lines_with_the_dice_numbers_in_order() {
    let lines: Vec<&str> = LIST.lines().collect();
    assert_eq!(lines.len(), 7776);
    assert_eq!(LIST.len(), LIST.trim_end().len() + 1);

    let mut expected = Vec::new();
    for number in 11111..=66666u32 {
        let digits = number.to_string();
        if digits.bytes().all(|digit| (b'1'..=b'6').contains(&digit)) {
            expected.push(digits);
        }
    }
    let dice: Vec<&str> = lines
        .iter()
        .map(|line| line.split_once('\t').unwrap().0)
        .collect();
    assert_eq!(dice, expected);
    assert_eq!(dice[0], "11111");
    assert_eq!(dice[7775], "66666");
}

#[test]
fn the_words_are_unique_lowercase_and_sorted_bytewise() {
    assert_eq!(WORD_LIST.len(), usize::from(LIST_SIZE));
    assert_eq!(WORD_LIST[0], "abacus");
    assert_eq!(WORD_LIST[7775], "zoom");
    let unique: BTreeSet<&str> = WORD_LIST.iter().copied().collect();
    assert_eq!(unique.len(), WORD_LIST.len());
    for word in WORD_LIST.iter() {
        assert!(!word.is_empty() && word.len() <= LONGEST_WORD, "{word}");
        assert!(
            word.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-'),
            "{word}"
        );
    }
    assert!(
        WORD_LIST
            .windows(2)
            .all(|pair| pair[0].as_bytes() < pair[1].as_bytes())
    );
    assert_eq!(
        WORD_LIST.iter().map(|word| word.len()).max(),
        Some(LONGEST_WORD)
    );
}

#[test]
fn each_word_is_found_at_its_place_and_nothing_else_is_found() {
    for (place, word) in WORD_LIST.iter().enumerate() {
        assert_eq!(find(word), Some(place as u16), "{word}");
    }
    assert_eq!(find("ZOOM"), Some(7775));
    for unknown in ["", "zoo", "zooms", "abacu", "11111", "11111\tabacus", "зум"] {
        assert_eq!(find(unknown), None, "{unknown}");
    }
}

#[test]
fn the_fair_limit_is_the_largest_multiple_of_the_list_size_in_two_bytes() {
    assert_eq!(FAIR_LIMIT, 8 * LIST_SIZE);
    assert!(u32::from(FAIR_LIMIT) + u32::from(LIST_SIZE) > 65536);
}

#[test]
fn an_index_takes_a_value_below_the_limit_and_rejects_the_values_at_or_above_it() {
    assert_eq!(index(fake(&[0])).unwrap(), 0);
    assert_eq!(index(fake(&[7775])).unwrap(), 7775);
    assert_eq!(index(fake(&[7776])).unwrap(), 0);
    assert_eq!(index(fake(&[62207])).unwrap(), 7775);
    assert_eq!(index(fake(&[0x1234])).unwrap(), 0x1234);

    assert_eq!(index(fake(&[62208, 5])).unwrap(), 5);
    assert_eq!(index(fake(&[u16::MAX, 62208, 65000, 62207])).unwrap(), 7775);
    assert!(matches!(
        index(fake(&[62208, u16::MAX])),
        Err(Error::EchoMismatch)
    ));
}

#[test]
fn each_index_comes_from_the_same_number_of_values() {
    let mut counts = vec![0u8; usize::from(LIST_SIZE)];
    for value in 0..=u16::MAX {
        let mut source = fake(&[value, 0]);
        let found = index(&mut source).unwrap();
        let mut rest = [0xff; 2];
        let used_second = source(&mut rest).is_err();
        assert_eq!(used_second, value >= FAIR_LIMIT, "{value}");
        if !used_second {
            counts[usize::from(found)] += 1;
        }
    }
    assert!(counts.iter().all(|count| *count == 8));
}

#[test]
fn a_phrase_is_made_of_the_values_of_the_source_in_order() {
    let source = fake(&[7775, 0, 62208, 1, 2, 7776 + 3, 4, 5]);

    let phrase = RecoveryPhrase::generate_with(source).unwrap();

    let expected: Vec<&str> = [7775, 0, 1, 2, 3, 4, 5]
        .iter()
        .map(|place| WORD_LIST[*place])
        .collect();
    assert_eq!(words(&phrase), expected);
}

#[test]
fn a_source_that_fails_gives_its_error_and_no_phrase() {
    let error = RecoveryPhrase::generate_with(fake(&[1, 2, 3])).unwrap_err();

    assert!(matches!(error, Error::EchoMismatch), "{error}");
}

#[test]
fn the_first_difference_is_the_position_of_the_first_other_word() {
    let phrase = RecoveryPhrase::parse(PHRASE).unwrap();
    let other = |text: &str| RecoveryPhrase::parse(text).unwrap();

    assert_eq!(phrase.first_difference(&other(PHRASE)), None);
    assert_eq!(
        phrase.first_difference(&other(&PHRASE.to_uppercase())),
        None
    );
    assert_eq!(
        phrase.first_difference(&other("zoom drop-down zoom yo-yo felt-tip t-shirt abdomen")),
        Some(1)
    );
    assert_eq!(
        phrase.first_difference(&other("abacus drop-down zoom abacus felt-tip t-shirt zoom")),
        Some(4)
    );
    assert_eq!(
        phrase.first_difference(&other("abacus drop-down zoom yo-yo felt-tip t-shirt zoom")),
        Some(7)
    );
}

#[test]
fn a_generated_phrase_has_7_words_of_the_list_and_two_phrases_differ() {
    let first = RecoveryPhrase::generate().unwrap();
    let second = RecoveryPhrase::generate().unwrap();

    for phrase in [&first, &second] {
        let words = words(phrase);
        assert_eq!(words.len(), WORDS);
        assert!(words.iter().all(|word| find(word).is_some()), "bad word");
    }
    assert_ne!(*first.canonical(), *second.canonical());
}

#[test]
fn the_canonical_form_goes_through_parse_and_back() {
    let phrase = RecoveryPhrase::parse(PHRASE).unwrap();

    assert_eq!(phrase.canonical().as_str(), PHRASE);
    assert_eq!(
        RecoveryPhrase::parse(&phrase.canonical())
            .unwrap()
            .canonical()
            .as_str(),
        PHRASE
    );
    let generated = RecoveryPhrase::generate().unwrap();
    let again = RecoveryPhrase::parse(&generated.canonical()).unwrap();
    assert_eq!(*again.canonical(), *generated.canonical());
}

#[test]
fn parse_ignores_case_and_white_space() {
    for text in [
        "ABACUS Drop-Down zOOm YO-YO felt-tip T-shirt abdomen",
        "  abacus drop-down zoom yo-yo felt-tip t-shirt abdomen  ",
        "abacus\tdrop-down\nzoom   yo-yo \r\n felt-tip\u{a0}t-shirt\u{2003}abdomen\n",
    ] {
        let phrase = RecoveryPhrase::parse(text).unwrap();
        assert_eq!(phrase.canonical().as_str(), PHRASE, "{text:?}");
    }
}

#[test]
fn a_phrase_without_exactly_7_words_is_rejected_with_its_number_of_words() {
    for (text, count) in [
        ("", 0),
        ("   \n", 0),
        ("abacus", 1),
        ("abacus drop-down zoom yo-yo felt-tip t-shirt", 6),
        (
            "abacus drop-down zoom yo-yo felt-tip t-shirt abdomen zoom",
            8,
        ),
    ] {
        let error = RecoveryPhrase::parse(text).unwrap_err();
        assert!(
            matches!(error, Error::PhraseLength { words } if words == count),
            "{error}"
        );
    }
    assert_eq!(
        RecoveryPhrase::parse("abacus zoom")
            .unwrap_err()
            .to_string(),
        "a recovery phrase has 7 words, and this text has 2"
    );
}

#[test]
fn an_unknown_word_is_rejected_with_its_position_and_without_the_text() {
    for (text, wrong) in [
        (
            "secretword drop-down zoom yo-yo felt-tip t-shirt abdomen",
            1,
        ),
        (
            "abacus drop-down zoom secretword felt-tip t-shirt abdomen",
            4,
        ),
        ("abacus drop-down zoom yo-yo felt-tip t-shirt secretword", 7),
        ("abacus drop down zoom yo-yo felt-tip t-shirt", 2),
        ("abacus secretword", 2),
        (
            "abacus drop-down zoom yo-yo felt-tip t-shirt abdomen secretword",
            8,
        ),
    ] {
        let error = RecoveryPhrase::parse(text).unwrap_err();
        if wrong == 8 {
            assert!(matches!(error, Error::PhraseLength { words: 8 }), "{error}");
        } else {
            assert!(
                matches!(error, Error::PhraseWord { position } if position == wrong),
                "{error}"
            );
        }
        for shown in [error.to_string(), format!("{error:?}")] {
            assert!(!shown.contains("secretword"), "{shown}");
            for word in ["abacus", "zoom", "yo-yo", "abdomen"] {
                assert!(!shown.contains(word), "{shown}");
            }
        }
    }
    assert_eq!(
        RecoveryPhrase::parse("abacus nope")
            .unwrap_err()
            .to_string(),
        "word 2 of the recovery phrase is not in the word list"
    );
}

#[test]
fn debug_shows_a_placeholder_and_no_word() {
    let phrase = RecoveryPhrase::parse(PHRASE).unwrap();

    for shown in [format!("{phrase:?}"), format!("{phrase:#?}")] {
        assert_eq!(shown, PLACEHOLDER);
        for word in PHRASE.split(' ') {
            assert!(!shown.contains(word), "{shown}");
        }
    }
    assert_eq!(PLACEHOLDER, "RecoveryPhrase(..)");
}

#[test]
fn the_words_are_wiped_when_the_phrase_is_dropped() {
    fn wiped_on_drop<T: ZeroizeOnDrop>(_: &T) {}

    wiped_on_drop(&RecoveryPhrase::parse(PHRASE).unwrap().words);
    wiped_on_drop(&RecoveryPhrase::parse(PHRASE).unwrap().canonical());
}
