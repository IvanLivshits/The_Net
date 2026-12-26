use super::{
    ACCEPT, BUSY, Call, CallEnd, DECLINE, ELSEWHERE, ENDED, HANGUP, NO_ANSWER, OFFER, RINGING,
    Seen, TOO_SOON, datagram, frame_of, loses,
};
use crate::{service::CALL, short_input::each_proper_prefix_is_refused};

#[test]
fn the_bytes_of_the_signals_of_a_call_are_pinned() {
    assert_eq!(CALL, 0x0C);
    assert_eq!(
        [OFFER, RINGING, ACCEPT, DECLINE, BUSY, HANGUP],
        [0x01, 0x02, 0x03, 0x04, 0x05, 0x06]
    );
    assert_eq!(
        [ENDED, ELSEWHERE, NO_ANSWER, TOO_SOON],
        [0x01, 0x02, 0x03, 0x04]
    );
}

#[test]
fn the_bytes_of_a_frame_of_sound_are_pinned() {
    let bytes = datagram(0x0102_0304, b"abc");

    assert_eq!(bytes, [0x0C, 1, 2, 3, 4, b'a', b'b', b'c']);
    assert_eq!(frame_of(&bytes), Some((0x0102_0304, &b"abc"[..])));
}

#[test]
fn a_datagram_that_is_cut_or_is_of_another_service_or_is_too_long_is_no_frame() {
    each_proper_prefix_is_refused(&datagram(7, &[]), |prefix| frame_of(prefix).is_none());
    assert_eq!(frame_of(&datagram(7, &[])), Some((7, &[][..])));

    let mut other = datagram(7, b"abc");
    other[0] = 0x0B;
    assert_eq!(frame_of(&other), None);

    let longest = vec![1u8; Call::MAX_FRAME];
    assert!(frame_of(&datagram(7, &longest)).is_some());
    let too_long = vec![1u8; Call::MAX_FRAME + 1];
    assert_eq!(frame_of(&datagram(7, &too_long)), None);
}

#[test]
fn the_loss_for_the_checks_drops_about_the_given_share_and_none_at_zero() {
    let dropped = |percent| (0..10_000).filter(|seq| loses(*seq, percent)).count();

    assert_eq!(dropped(0), 0);
    assert_eq!(dropped(100), 10_000);
    for percent in [1u8, 5, 20] {
        let share = dropped(percent) as f64 / 100.0;
        assert!(
            (share - f64::from(percent)).abs() < 1.0,
            "{percent}: {share}"
        );
    }
}

#[test]
fn a_call_that_rang_somewhere_ends_with_no_answer_and_else_with_the_best_known_reason() {
    let seen = |rang, busy, too_soon| {
        Seen {
            rang,
            busy,
            too_soon,
        }
        .end()
    };

    assert_eq!(seen(true, true, true), CallEnd::NoAnswer);
    assert_eq!(seen(false, true, true), CallEnd::Busy);
    assert_eq!(seen(false, false, true), CallEnd::TooSoon);
    assert_eq!(seen(false, false, false), CallEnd::Unreachable);
}

#[test]
fn each_end_of_a_call_has_a_sentence_of_its_own_that_names_no_command() {
    let ends = [
        CallEnd::Declined,
        CallEnd::Busy,
        CallEnd::NoAnswer,
        CallEnd::Missed,
        CallEnd::Unreachable,
        CallEnd::TooSoon,
        CallEnd::Cancelled,
        CallEnd::Elsewhere,
        CallEnd::HungUp,
        CallEnd::PeerHungUp,
        CallEnd::Lost,
        CallEnd::NotAFriend,
        CallEnd::Revoked,
    ];
    let sentences: std::collections::BTreeSet<&str> = ends.iter().map(CallEnd::explain).collect();

    assert_eq!(sentences.len(), ends.len());
    for sentence in sentences {
        assert!(
            sentence.ends_with('.') && !sentence.contains('`'),
            "{sentence}"
        );
    }
}
