use super::{AssistantAction, AssistantAnswer, Intent, NamedFriend, Rules, Unclear, Understand};
use crate::person::PersonId;

fn person(number: u8) -> PersonId {
    PersonId::from_bytes([number; 32])
}

fn friends(names: &[&str]) -> Vec<NamedFriend> {
    names
        .iter()
        .zip(1..)
        .map(|(name, number)| NamedFriend {
            person: person(number),
            name: (*name).to_string(),
        })
        .collect()
}

fn understood(words: &str, names: &[&str]) -> Intent {
    Rules.understand(words, &friends(names))
}

const NO_REQUEST: Intent = Intent::NotUnderstood(Unclear::NoRequest);
const NO_FRIEND: Intent = Intent::NotUnderstood(Unclear::NoFriend);

#[test]
fn each_verb_of_a_call_in_english_and_in_russian_calls_the_friend() {
    for verb in [
        "call",
        "ring",
        "dial",
        "phone",
        "позвони",
        "позвонить",
        "набери",
        "вызови",
        "звони",
    ] {
        let words = format!("{verb} Igor");
        assert_eq!(
            understood(&words, &["Anna", "Igor"]),
            Intent::Call(person(2)),
            "{words}"
        );
    }
}

#[test]
fn each_verb_of_a_ping_in_english_and_in_russian_pings_the_friend() {
    for verb in ["ping", "check", "пингани", "пингуй", "пинг", "проверь"] {
        let words = format!("{verb} Anna");
        assert_eq!(
            understood(&words, &["Anna", "Igor"]),
            Intent::Ping(person(1)),
            "{words}"
        );
    }
}

#[test]
fn each_way_to_say_hang_up_and_help_is_understood_alone_and_not_with_more_words() {
    for words in [
        "hang up",
        "end the call",
        "end call",
        "stop the call",
        "положи трубку",
        "повесь трубку",
        "сбрось",
        "заверши звонок",
        "отбой",
        "Hang up.",
    ] {
        assert_eq!(understood(words, &["Igor"]), Intent::HangUp, "{words}");
    }
    for words in [
        "help",
        "what can you do",
        "помощь",
        "что ты умеешь",
        "Что ты умеешь?",
    ] {
        assert_eq!(understood(words, &["Igor"]), Intent::Help, "{words}");
    }
    assert_eq!(understood("hang up Igor", &["Igor"]), NO_REQUEST);
    assert_eq!(understood("help me with this", &["Igor"]), NO_REQUEST);
}

#[test]
fn the_case_of_the_letters_and_the_marks_at_the_end_change_nothing() {
    for words in [
        "CALL IGOR",
        "Call igor!",
        "  call   Igor. ",
        "ПОЗВОНИ IGOR",
        "call iGoR?",
    ] {
        assert_eq!(
            understood(words, &["Igor"]),
            Intent::Call(person(1)),
            "{words}"
        );
    }
}

#[test]
fn a_friend_is_found_by_the_start_of_the_name_and_a_name_that_is_equal_wins() {
    assert_eq!(
        understood("call ig", &["Anna", "Igor"]),
        Intent::Call(person(2))
    );
    assert_eq!(
        understood("call anna", &["Anna", "Anna Maria", "Annabel"]),
        Intent::Call(person(1))
    );
    assert_eq!(
        understood("call anna m", &["Anna", "Anna Maria"]),
        Intent::Call(person(2))
    );
}

#[test]
fn several_friends_that_fit_are_all_given_and_no_friend_that_fits_is_said() {
    assert_eq!(
        understood("call an", &["Anna", "Igor", "Andrey"]),
        Intent::NotUnderstood(Unclear::Several(vec![person(1), person(3)]))
    );
    assert_eq!(understood("call Oleg", &["Anna", "Igor"]), NO_FRIEND);
    assert_eq!(understood("call", &["Anna", "Igor"]), NO_FRIEND);
    assert_eq!(understood("ping Igor", &[]), NO_FRIEND);
}

#[test]
fn a_name_in_cyrillic_finds_a_friend_stored_in_latin_and_the_other_way_round() {
    assert_eq!(
        understood("позвони Игорю", &["Anna", "Igor"]),
        Intent::Call(person(2))
    );
    assert_eq!(
        understood("позвони Игорь", &["Anna", "Igor"]),
        Intent::Call(person(2))
    );
    assert_eq!(
        understood("call Игорь", &["Anna", "Igor"]),
        Intent::Call(person(2))
    );
    assert_eq!(
        understood("call Igor", &["Анна", "Игорь"]),
        Intent::Call(person(2))
    );
    assert_eq!(
        understood("пингани Анну", &["Anna", "Igor"]),
        Intent::Ping(person(1))
    );
    assert_eq!(
        understood("позвони Игорю", &["Игорь"]),
        Intent::Call(person(1))
    );
    assert_eq!(
        understood("позвони Игорю", &["Igor", "Игорь", "Anna"]),
        Intent::NotUnderstood(Unclear::Several(vec![person(1), person(2)]))
    );
}

#[test]
fn an_ending_of_up_to_two_letters_fits_and_a_longer_difference_or_a_short_start_does_not() {
    assert_eq!(
        understood("call Igoryu", &["Igor"]),
        Intent::Call(person(1))
    );
    assert_eq!(understood("call Igorevich", &["Igor"]), NO_FRIEND);
    assert_eq!(understood("call Igla", &["Igor"]), NO_FRIEND);
    assert_eq!(understood("call Ida", &["Ian"]), NO_FRIEND);
}

#[test]
fn a_name_that_holds_a_verb_or_a_whole_request_stays_a_name() {
    let names = ["Igor", "Igor and hang up", "Call", "ping Anna"];

    assert_eq!(understood("call Igor", &names), Intent::Call(person(1)));
    assert_eq!(
        understood("call Igor and hang up", &names),
        Intent::Call(person(2))
    );
    assert_eq!(understood("ping call", &names), Intent::Ping(person(3)));
    assert_eq!(
        understood("call ping Anna", &names),
        Intent::Call(person(4))
    );
    assert_eq!(understood("Igor and hang up", &names), NO_REQUEST);
    assert_eq!(understood("hang up", &names), Intent::HangUp);
}

#[test]
fn a_few_words_of_politeness_before_the_verb_are_skipped_and_nothing_more() {
    for words in [
        "please call Igor",
        "pls call Igor",
        "Пожалуйста, позвони Игорю",
        "плиз позвони Игорю",
        "please, pls call Igor",
    ] {
        assert_eq!(
            understood(words, &["Igor"]),
            Intent::Call(person(1)),
            "{words}"
        );
    }
    assert_eq!(understood("please hang up", &["Igor"]), Intent::HangUp);
    assert_eq!(understood("can you call Igor", &["Igor"]), NO_REQUEST);
    assert_eq!(understood("call Igor please", &["Igor"]), NO_FRIEND);
    assert_eq!(understood("please", &["Igor"]), NO_REQUEST);
}

#[test]
fn a_text_that_is_no_request_is_not_understood() {
    for words in [
        "",
        "   ",
        "Igor",
        "hello",
        "what is the weather",
        "remove Igor",
        "calling Igor",
        "recall Igor",
        "!!!",
    ] {
        assert_eq!(understood(words, &["Igor"]), NO_REQUEST, "{words:?}");
    }
    let long = "call ".repeat(10_000);
    assert_eq!(understood(&long, &["Igor"]), NO_FRIEND);
}

#[test]
fn an_intent_names_its_action_and_its_friend() {
    let friend = person(7);
    assert_eq!(Intent::Ping(friend).action(), Some(AssistantAction::Ping));
    assert_eq!(Intent::Call(friend).action(), Some(AssistantAction::Call));
    assert_eq!(Intent::HangUp.action(), Some(AssistantAction::HangUp));
    assert_eq!(Intent::Help.action(), Some(AssistantAction::Help));
    assert_eq!(NO_REQUEST.action(), None);
    assert_eq!(Intent::Call(friend).friend(), Some(friend));
    assert_eq!(Intent::Ping(friend).friend(), Some(friend));
    assert_eq!(Intent::HangUp.friend(), None);
}

#[test]
fn the_sentences_of_the_assistant_are_pinned() {
    let name = || "Igor".to_string();
    let said = |answer: AssistantAnswer| answer.explain();

    assert_eq!(
        said(AssistantAnswer::Help),
        "I can ping a friend, call a friend and hang up. Write, for example: ping Igor, call Igor, hang up."
    );
    assert_eq!(
        said(AssistantAnswer::NotUnderstood),
        "I did not understand this. I can ping a friend, call a friend and hang up."
    );
    assert_eq!(
        said(AssistantAnswer::NoFriend),
        "You have no friend with this name."
    );
    assert_eq!(
        said(AssistantAnswer::WhichOne {
            names: vec![name(), "Igor B".to_string()]
        }),
        "Which one: Igor, Igor B? Write the name in full."
    );
    assert_eq!(
        said(AssistantAnswer::Pinged {
            name: name(),
            result: "Answered in 12 ms".to_string()
        }),
        "Igor: Answered in 12 ms."
    );
    assert_eq!(
        said(AssistantAnswer::Calling { name: name() }),
        "Igor answered the ping. The call starts."
    );
    assert_eq!(
        said(AssistantAnswer::NoAnswer { name: name() }),
        "Igor did not answer the ping, so I did not call."
    );
    assert_eq!(
        said(AssistantAnswer::InACall),
        "This device is in another call. End that call before you start a new one."
    );
    assert_eq!(said(AssistantAnswer::HungUp), "The call is ended.");
    assert_eq!(said(AssistantAnswer::NoCall), "No call goes on now.");
    assert_eq!(
        said(AssistantAnswer::Ringing),
        "A friend is calling you. Answer or decline on the call bar: I do not do that."
    );
    assert_eq!(
        said(AssistantAnswer::NotAllowed),
        "The app does not let me do this."
    );
    assert_eq!(
        said(AssistantAnswer::Failed("It failed.".to_string())),
        "It failed."
    );
}
