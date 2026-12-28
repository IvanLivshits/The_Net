use std::time::Duration;

use super::{CallNumbers, CallPath, CallSecond, CallTrouble};

const OWN_PATH: Duration = Duration::from_millis(24);

#[derive(Clone, Copy)]
struct Made {
    trip: Option<u64>,
    path: Option<CallPath>,
    played: u64,
    recovered: u64,
    concealed: u64,
    silent: u64,
    waits: u64,
}

const STEADY: Made = Made {
    trip: Some(12),
    path: Some(CallPath::Direct),
    played: 100,
    recovered: 0,
    concealed: 0,
    silent: 0,
    waits: 15,
};

#[derive(Default)]
struct Line {
    numbers: CallNumbers,
    total: CallSecond,
}

impl Line {
    fn second(&mut self, made: Made) -> &mut Self {
        let total = &mut self.total;
        total.there_and_back = made.trip.map(Duration::from_millis);
        total.path = made.path;
        total.played += made.played;
        total.recovered += made.recovered;
        total.concealed += made.concealed;
        total.silence += Duration::from_millis(made.silent * 10);
        total.waited += Duration::from_millis(made.waits * made.played);
        total.sent_bytes += 4000;
        total.own_path = OWN_PATH;
        self.numbers.second(*total);
        self
    }

    fn seconds(&mut self, count: usize, made: Made) -> &mut Self {
        for _ in 0..count {
            self.second(made);
        }
        self
    }

    fn troubles(&mut self, seconds: &[Made]) -> Vec<Option<CallTrouble>> {
        seconds
            .iter()
            .map(|made| self.second(*made).numbers.trouble())
            .collect()
    }
}

fn waiting(waits: u64) -> Made {
    Made { waits, ..STEADY }
}

fn losing(recovered: u64, concealed: u64) -> Made {
    Made {
        played: 100 - recovered - concealed,
        recovered,
        concealed,
        ..STEADY
    }
}

struct Dice(u64);

impl Dice {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % limit
    }
}

fn a_second_of(lost: impl FnMut() -> bool) -> Made {
    let came: Vec<bool> = std::iter::repeat_with(lost)
        .take(101)
        .map(|lost| !lost)
        .collect();
    let recovered = came.windows(2).filter(|pair| !pair[0] && pair[1]).count() as u64;
    let concealed = came.windows(2).filter(|pair| !pair[0] && !pair[1]).count() as u64;
    losing(recovered, concealed)
}

#[test]
fn there_and_back_is_the_value_now_with_the_lowest_and_the_highest_of_the_last_minute() {
    let mut line = Line::default();
    assert_eq!(line.numbers.shown().now, "-");
    assert_eq!(line.numbers.shown().minute, "last minute: -");
    assert_eq!(line.numbers.there_and_back(), None);

    line.second(Made {
        trip: Some(3),
        ..STEADY
    });
    line.second(Made {
        trip: Some(40),
        ..STEADY
    });
    line.second(Made {
        trip: Some(12),
        ..STEADY
    });

    let shown = line.numbers.shown();
    assert_eq!(shown.now, "12 ms");
    assert_eq!(shown.minute, "last minute: 3 to 40 ms");
    assert_eq!(shown.graph, [Some(3), Some(40), Some(12)]);
    assert_eq!(
        shown.graph_text,
        "There and back in the last minute: from 3 to 40 ms."
    );
    assert_eq!(
        line.numbers.there_and_back().unwrap(),
        "12 ms there and back"
    );

    line.seconds(
        60,
        Made {
            trip: Some(20),
            ..STEADY
        },
    );
    let shown = line.numbers.shown();
    assert_eq!(shown.minute, "last minute: 20 to 20 ms");
    assert_eq!(shown.graph, vec![Some(20); 60]);
}

#[test]
fn a_second_with_no_value_of_the_connection_leaves_a_hole_in_the_graph() {
    let mut line = Line::default();

    line.second(STEADY).second(Made {
        trip: None,
        ..STEADY
    });

    let shown = line.numbers.shown();
    assert_eq!(shown.graph, [Some(12), None]);
    assert_eq!(shown.now, "-");
    assert_eq!(shown.mouth_to_ear, "-");
}

#[test]
fn the_sound_lost_is_the_share_of_the_last_minute_that_did_not_come_in_time() {
    let mut line = Line::default();
    assert_eq!(line.numbers.shown().lost, "-");

    line.seconds(9, STEADY).second(losing(8, 2));
    assert_eq!(line.numbers.shown().lost, "1.0 %");

    line.seconds(50, STEADY);
    assert_eq!(line.numbers.shown().lost, "0.1 %");
    line.second(STEADY);
    assert_eq!(line.numbers.shown().lost, "0.1 %");
    line.seconds(9, STEADY);
    assert_eq!(line.numbers.shown().lost, "0.0 %");
}

#[test]
fn the_sound_waits_as_long_as_the_frames_of_the_last_second_waited() {
    let mut line = Line::default();

    line.second(STEADY).second(waiting(80));

    assert_eq!(line.numbers.shown().waits, "80 ms");
    line.second(Made {
        played: 0,
        silent: 100,
        ..STEADY
    });
    assert_eq!(line.numbers.shown().waits, "-");
}

#[test]
fn mouth_to_ear_is_half_of_there_and_back_with_the_wait_and_the_own_path_and_says_about() {
    let mut line = Line::default();

    line.second(Made {
        trip: Some(41),
        waits: 15,
        ..STEADY
    });

    assert_eq!(line.numbers.shown().mouth_to_ear, "about 59 ms");
}

#[test]
fn the_sentence_of_a_slow_network_comes_after_3_seconds_of_long_waits_and_goes_after_5_of_calm() {
    let mut line = Line::default();
    line.seconds(10, STEADY);
    let slow = Some(CallTrouble::Slow);

    let came = line.troubles(&[waiting(60), waiting(90), waiting(60), waiting(200)]);
    assert_eq!(came, [None, None, slow, slow]);

    let went = line.troubles(&[waiting(40); 6]);
    assert_eq!(went, [slow, slow, slow, slow, None, None]);
}

#[test]
fn the_sentence_of_a_slow_network_does_not_flicker() {
    let mut line = Line::default();
    let slow = Some(CallTrouble::Slow);

    let short = line.troubles(&[
        waiting(80),
        waiting(80),
        waiting(15),
        waiting(80),
        waiting(80),
    ]);
    assert_eq!(short, [None; 5]);

    line.seconds(3, waiting(80));
    let between = line.troubles(&[waiting(50); 30]);
    assert_eq!(between, [slow; 30]);
    let mixed = [
        waiting(15),
        waiting(15),
        waiting(15),
        waiting(15),
        waiting(70),
    ]
    .repeat(6);
    assert_eq!(line.troubles(&mixed), [slow; 30]);

    line.seconds(5, STEADY);
    assert_eq!(line.numbers.trouble(), None);
    assert_eq!(line.troubles(&[waiting(50); 30]), [None; 30]);
}

#[test]
fn the_sentence_of_lost_sound_follows_what_was_not_recovered_and_not_what_was_lost() {
    let mut line = Line::default();
    line.seconds(10, STEADY);
    let loses = Some(CallTrouble::Loses);

    assert_eq!(line.troubles(&[losing(10, 0); 20]), [None; 20]);
    assert_eq!(line.numbers.shown().lost, "6.6 %");

    let came = line.troubles(&[losing(2, 8); 6]);
    assert_eq!(came, [None, None, None, None, None, loses]);

    let went = line.troubles(&[STEADY; 10]);
    assert_eq!(went[..7], [loses; 7]);
    assert_eq!(went[7..], [None; 3]);
}

#[test]
fn silence_counts_as_sound_that_was_not_heard() {
    let mut line = Line::default();
    line.seconds(10, STEADY);
    let hole = Made {
        played: 70,
        concealed: 6,
        silent: 24,
        ..STEADY
    };

    let came = line.troubles(&[hole, STEADY, STEADY, STEADY]);

    assert_eq!(
        came,
        [
            None,
            None,
            Some(CallTrouble::Loses),
            Some(CallTrouble::Loses)
        ]
    );
    assert_eq!(line.numbers.not_heard(), Some(60));
}

#[test]
fn random_loss_of_10_percent_brings_no_sentence_and_bursts_of_loss_bring_it() {
    let mut dice = Dice(11);
    let mut line = Line::default();
    let (mut most, mut sum) = (0, 0);
    for _ in 0..600 {
        line.second(a_second_of(|| dice.below(100) < 10));
        assert_eq!(line.numbers.trouble(), None);
        most = most.max(line.numbers.not_heard().unwrap());
        sum += line.numbers.not_heard().unwrap();
    }
    eprintln!(
        "10 % of random loss, 600 s: not heard {} per mille on average, {most} at most, sound lost {}",
        sum / 600,
        line.numbers.shown().lost
    );
    assert!(sum / 600 <= 15, "{}", sum / 600);

    let mut dice = Dice(11);
    let mut line = Line::default();
    let (mut most, mut sum, mut said) = (0, 0, 0);
    let mut in_a_burst = false;
    for _ in 0..600 {
        line.second(a_second_of(|| {
            in_a_burst = match in_a_burst {
                true => dice.below(100) >= 30,
                false => dice.below(100) < 3,
            };
            in_a_burst || dice.below(100) < 5
        }));
        said += u64::from(line.numbers.trouble() == Some(CallTrouble::Loses));
        most = most.max(line.numbers.not_heard().unwrap());
        sum += line.numbers.not_heard().unwrap();
    }
    eprintln!(
        "5 % of random loss and bursts, 600 s: not heard {} per mille on average, {most} at most, sound lost {}, the sentence for {said} s",
        sum / 600,
        line.numbers.shown().lost
    );
    assert!(said > 300, "{said}");
}

#[test]
fn lost_sound_is_named_before_a_slow_network_and_the_line_names_the_path() {
    let mut line = Line::default();
    let first = CallSecond {
        path: Some(CallPath::Relay),
        ..CallSecond::default()
    };
    assert_eq!(
        CallNumbers::start(first).line(),
        "Good connection, through a relay"
    );
    assert!(
        CallNumbers::start(first)
            .report("a", "b")
            .contains("Call: 0 s")
    );
    line.second(STEADY);
    assert_eq!(line.numbers.line(), "Good connection, direct");
    line.second(Made {
        path: Some(CallPath::Relay),
        ..STEADY
    });
    assert_eq!(line.numbers.line(), "Good connection, through a relay");
    line.second(Made {
        path: None,
        ..STEADY
    });
    assert_eq!(line.numbers.line(), "Good connection");

    let both = Made {
        waits: 90,
        ..losing(0, 10)
    };
    line.seconds(5, both);

    assert_eq!(line.numbers.trouble(), Some(CallTrouble::Loses));
    assert_eq!(line.numbers.line(), "Direct connection");
    line.second(Made {
        path: Some(CallPath::Relay),
        ..both
    });
    assert_eq!(line.numbers.line(), "Through a relay");
    line.second(Made { path: None, ..both });
    assert_eq!(line.numbers.line(), "");
    assert_eq!(
        CallTrouble::Slow.explain(),
        "The network is slow now: the sound comes late."
    );
    assert_eq!(CallTrouble::Loses.explain(), "The network loses sound now.");
}

#[test]
fn the_text_of_a_call_is_pinned_and_holds_only_what_the_numbers_hold() {
    let mut line = Line::default();
    line.seconds(100, STEADY);
    line.seconds(
        20,
        Made {
            trip: Some(48),
            path: Some(CallPath::Relay),
            ..waiting(80)
        },
    );
    line.seconds(
        10,
        Made {
            trip: Some(3),
            ..losing(4, 6)
        },
    );
    line.second(Made {
        played: 70,
        concealed: 6,
        silent: 24,
        ..STEADY
    });
    line.total.latest = Duration::from_millis(70);
    line.second(STEADY);

    let text = line.numbers.report("The Net 0.1.0", "windows x86_64");

    assert_eq!(
        text,
        "The Net 0.1.0, windows x86_64\n\
         Call: 2 min 12 s\n\
         Path: direct and through a relay\n\
         There and back: 3 to 48 ms, 16 ms on average\n\
         Sound lost: 0.8 %, 1.7 % in the worst minute\n\
         Sound waits: 15 to 80 ms, 24 ms on average\n\
         Mouth to ear, an estimate: 40 to 128 ms, 57 ms on average\n\
         Frames: 13070 played, 40 recovered, 66 concealed\n\
         Silence: 240 ms\n\
         Sent: 4000 bytes each second\n\
         Largest lateness: 70 ms\n\
         The network was slow for 22 s and lost sound for 6 s"
    );
}

#[test]
fn the_text_of_a_call_with_no_second_has_no_number_that_was_not_counted() {
    let text = CallNumbers::default().report("The Net 0.1.0", "linux x86_64");

    assert!(text.contains("Call: 0 s"));
    assert!(text.contains("Path: -"));
    assert!(text.contains("There and back: -"));
    assert!(text.contains("Sound lost: -, 0.0 % in the worst minute"));
}
