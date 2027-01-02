use super::{Intent, NamedFriend, Unclear, Understand};

const POLITE: [&str; 4] = ["please", "pls", "пожалуйста", "плиз"];
const CALL: [&str; 9] = [
    "call",
    "ring",
    "dial",
    "phone",
    "позвони",
    "позвонить",
    "набери",
    "вызови",
    "звони",
];
const PING: [&str; 6] = ["ping", "check", "пингани", "пингуй", "пинг", "проверь"];
const HANG_UP: [&str; 9] = [
    "hang up",
    "end the call",
    "end call",
    "stop the call",
    "положи трубку",
    "повесь трубку",
    "сбрось",
    "заверши звонок",
    "отбой",
];
const HELP: [&str; 4] = ["help", "what can you do", "помощь", "что ты умеешь"];
const EDGES: [char; 8] = ['.', ',', '!', '?', ':', ';', '"', '\''];
const SHARED_START: usize = 3;
const ENDING: usize = 2;

/// The first way to understand a request: a verb at the start, in English or in Russian,
/// and then the name of a friend.
///
/// A few words of politeness before the verb are skipped. Everything after the verb is
/// the text of a name, so a name that holds a verb stays a name. A friend fits when the
/// name is the text, starts with it, or differs from it only in an ending of up to two
/// letters of one word after a shared start of three or more. Cyrillic letters are compared as Latin
/// ones, so a name in one script is found by a text in the other.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rules;

fn latin(letter: char) -> &'static str {
    match letter {
        'а' => "a",
        'б' => "b",
        'в' => "v",
        'г' => "g",
        'д' => "d",
        'е' | 'ё' | 'э' => "e",
        'ж' => "zh",
        'з' => "z",
        'и' => "i",
        'й' | 'ы' => "y",
        'к' => "k",
        'л' => "l",
        'м' => "m",
        'н' => "n",
        'о' => "o",
        'п' => "p",
        'р' => "r",
        'с' => "s",
        'т' => "t",
        'у' => "u",
        'ф' => "f",
        'х' => "kh",
        'ц' => "ts",
        'ч' => "ch",
        'ш' => "sh",
        'щ' => "shch",
        'ю' => "yu",
        'я' => "ya",
        _ => "",
    }
}

fn folded(text: &str) -> Vec<String> {
    text.split_whitespace()
        .map(|word| {
            let mut made = String::new();
            for letter in word
                .trim_matches(EDGES)
                .chars()
                .flat_map(char::to_lowercase)
            {
                match letter {
                    'ъ' | 'ь' => {}
                    'а'..='я' | 'ё' => made.push_str(latin(letter)),
                    other => made.push(other),
                }
            }
            made
        })
        .filter(|word| !word.is_empty())
        .collect()
}

fn after<'a>(words: &'a [String], verbs: &[&str]) -> Option<&'a [String]> {
    verbs
        .iter()
        .map(|verb| folded(verb))
        .filter(|verb| words.starts_with(verb))
        .map(|verb| verb.len())
        .max()
        .and_then(|taken| words.get(taken..))
}

fn fits(name: &str, typed: &str) -> bool {
    if name.starts_with(typed) {
        return true;
    }
    let shared = name
        .chars()
        .zip(typed.chars())
        .take_while(|(of_name, of_typed)| of_name == of_typed)
        .count();
    let ending = |text: &str| {
        let rest = text.chars().skip(shared);
        rest.clone().count() <= ENDING && !rest.clone().any(char::is_whitespace)
    };
    shared >= SHARED_START && ending(name) && ending(typed)
}

fn friend(typed: &[String], friends: &[NamedFriend]) -> Result<crate::PersonId, Unclear> {
    let typed = typed.join(" ");
    if typed.is_empty() {
        return Err(Unclear::NoFriend);
    }
    let names: Vec<(crate::PersonId, String)> = friends
        .iter()
        .map(|friend| (friend.person, folded(&friend.name).join(" ")))
        .collect();
    let chosen = |fit: &dyn Fn(&str) -> bool| -> Vec<crate::PersonId> {
        names
            .iter()
            .filter(|(_, name)| fit(name))
            .map(|(person, _)| *person)
            .collect()
    };
    let equal = chosen(&|name| name == typed);
    let found = if equal.is_empty() {
        chosen(&|name| fits(name, &typed))
    } else {
        equal
    };
    match found.as_slice() {
        [] => Err(Unclear::NoFriend),
        [one] => Ok(*one),
        _ => Err(Unclear::Several(found)),
    }
}

impl Understand for Rules {
    fn understand(&self, words: &str, friends: &[NamedFriend]) -> Intent {
        let words = folded(words);
        let polite: Vec<String> = POLITE.iter().flat_map(|word| folded(word)).collect();
        let skipped = words
            .iter()
            .take_while(|word| polite.contains(word))
            .count();
        let words = words.get(skipped..).unwrap_or_default();
        let alone = |verbs: &[&str]| after(words, verbs).is_some_and(<[String]>::is_empty);
        if alone(&HANG_UP) {
            return Intent::HangUp;
        }
        if alone(&HELP) {
            return Intent::Help;
        }
        let asked = [
            (after(words, &CALL), Intent::Call as fn(_) -> _),
            (after(words, &PING), Intent::Ping as fn(_) -> _),
        ];
        for (name, intent) in asked {
            if let Some(name) = name {
                return friend(name, friends).map_or_else(Intent::NotUnderstood, intent);
            }
        }
        Intent::NotUnderstood(Unclear::NoRequest)
    }
}
