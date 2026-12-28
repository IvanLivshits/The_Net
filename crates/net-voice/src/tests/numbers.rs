use std::{collections::BTreeMap, time::Duration};

use super::{CD, Side, line, mouth_to_ear_and_the_wait, with_much_work};
use crate::{
    FRAME, RATE, VoiceNumbers,
    numbers::{Counts, NOT_AT_48, OWN_PATH, own_path},
    worker::{Ear, codec},
};

fn at(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

struct Heard {
    ear: Ear,
    counts: Counts,
    frame: Vec<u8>,
}

impl Heard {
    fn new() -> Self {
        let (mut encoder, decoder) = codec().unwrap();
        let mut packet = [0_u8; 400];
        let size = encoder.encode_float(&[0.0; FRAME], &mut packet).unwrap();
        let counts = Counts::default();
        Self {
            ear: Ear::new(decoder, counts.clone()),
            counts,
            frame: packet[..size].to_vec(),
        }
    }

    fn runs(&mut self, millis: std::ops::Range<u64>, comes: impl FnMut(u32) -> Option<u64>) {
        self.runs_and_looks(millis, comes, |_, _| {});
    }

    fn runs_and_looks(
        &mut self,
        millis: std::ops::Range<u64>,
        mut comes: impl FnMut(u32) -> Option<u64>,
        mut each_second: impl FnMut(u64, VoiceNumbers),
    ) {
        let mut arrivals: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
        for now in millis {
            if now % 10 == 0 {
                let seq = (now / 10) as u32;
                if let Some(late) = comes(seq) {
                    arrivals.entry(now + late).or_default().push(seq);
                }
            }
            for seq in arrivals.remove(&now).unwrap_or_default() {
                self.ear.take(seq, self.frame.clone(), at(now));
            }
            if now % 10 == 5 {
                self.ear.give(at(now));
            }
            if now % 1000 == 999 {
                each_second(now / 1000, self.counts.get());
            }
        }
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

struct Shares {
    not_heard: Vec<u64>,
    lost: u64,
}

impl Shares {
    fn of(seconds: u64, comes: impl FnMut(u32) -> Option<u64>) -> Self {
        let mut heard = Heard::new();
        let mut each = vec![(0_u64, 0_u64)];
        heard.runs_and_looks(0..seconds * 1000, comes, |_, counts| {
            let silent = counts.silence.as_millis() as u64 / 10;
            let all = counts.played + counts.recovered + counts.concealed + silent;
            each.push((counts.concealed + silent, all));
        });
        let not_heard = (5..each.len())
            .map(|at| {
                let (part, whole) = (each[at].0 - each[at - 5].0, each[at].1 - each[at - 5].1);
                part * 1000 / whole.max(1)
            })
            .collect();
        let counts = heard.counts.get();
        let all = counts.played + counts.recovered + counts.concealed;
        Self {
            not_heard,
            lost: (counts.recovered + counts.concealed) * 1000 / all,
        }
    }

    fn mean(&self) -> u64 {
        self.not_heard.iter().sum::<u64>() / self.not_heard.len() as u64
    }

    fn seconds_of_the_sentence(&self) -> u64 {
        let (mut on, mut trouble, mut calm, mut seconds) = (false, 0, 0, 0);
        for share in &self.not_heard {
            trouble = if *share >= LOSES_FROM { trouble + 1 } else { 0 };
            calm = if *share <= HIDDEN_TO { calm + 1 } else { 0 };
            on = (on || trouble >= 3) && calm < 5;
            seconds += u64::from(on);
        }
        seconds
    }
}

const LOSES_FROM: u64 = 50;
const HIDDEN_TO: u64 = 20;

#[test]
fn random_loss_of_10_percent_stays_under_the_share_of_the_sentence_and_a_mixed_network_passes_it() {
    let _alone = with_much_work();
    let random = |seed: u64, percent: u64| {
        let mut dice = Dice(seed);
        Shares::of(1200, |_| (dice.below(100) >= percent).then_some(0))
    };
    let mut dice = Dice(11);
    let mut in_a_burst = false;
    let mixed = Shares::of(1200, |_| {
        in_a_burst = match in_a_burst {
            true => dice.below(100) >= 30,
            false => dice.below(100) < 2,
        };
        let late = dice.below(41);
        (!in_a_burst && dice.below(100) >= 5).then_some(late)
    });
    let said = |name: &str, shares: &Shares| {
        let seconds = shares.seconds_of_the_sentence();
        eprintln!(
            "{name}, 1200 s: sound lost {} per mille; not heard in 5 s: {} per mille on average, {} at most; the sentence for {seconds} s",
            shares.lost,
            shares.mean(),
            shares.not_heard.iter().max().unwrap(),
        );
        seconds
    };

    for seed in [11, 1234, 99_999] {
        assert_eq!(said("5 % of random loss", &random(seed, 5)), 0);
        assert_eq!(said("10 % of random loss", &random(seed, 10)), 0);
        assert!(said("15 % of random loss", &random(seed, 15)) > 0);
    }
    assert!(said("5 % of loss, bursts and 40 ms of jitter", &mixed) > 600);
}

#[test]
fn on_a_steady_network_each_frame_is_played_and_waits_15_ms() {
    let mut heard = Heard::new();

    heard.runs(0..10_000, |_| Some(0));

    let counts = heard.counts.get();
    assert_eq!(counts.played, 999);
    assert_eq!((counts.recovered, counts.concealed), (0, 0));
    assert_eq!(counts.silence, Duration::ZERO);
    assert_eq!(counts.waited, at(15) * 999);
    assert_eq!(counts.latest, Duration::ZERO);
}

#[test]
fn one_frame_that_does_not_come_is_recovered_and_two_in_a_row_are_two_concealed_frames() {
    let mut heard = Heard::new();

    heard.runs(0..2_000, |seq| {
        (![50, 100, 101].contains(&seq)).then_some(0)
    });

    let counts = heard.counts.get();
    assert_eq!((counts.recovered, counts.concealed), (1, 2));
    assert_eq!(counts.played + counts.recovered + counts.concealed, 199);
    assert_eq!(counts.silence, Duration::ZERO);
}

#[test]
fn a_hole_of_300_ms_is_6_concealed_frames_and_then_silence_until_the_sound_is_back() {
    let mut heard = Heard::new();

    heard.runs(0..3_000, |seq| (!(100..130).contains(&seq)).then_some(0));

    let counts = heard.counts.get();
    assert_eq!(counts.concealed, 6);
    assert_eq!(counts.recovered, 0);
    assert!(counts.silence >= at(200), "{:?}", counts.silence);
    assert!(counts.silence <= at(300), "{:?}", counts.silence);
}

#[test]
fn no_silence_is_counted_before_the_first_sound_of_a_call() {
    let mut heard = Heard::new();

    heard.runs(0..1_000, |_| None);

    assert_eq!(heard.counts.get(), Default::default());
}

#[test]
fn the_largest_lateness_is_that_of_the_frame_that_came_latest_after_its_time() {
    let mut heard = Heard::new();

    heard.runs(0..3_000, |seq| match seq {
        100 => Some(40),
        200 => Some(70),
        250 => Some(20),
        _ => Some(0),
    });

    assert_eq!(heard.counts.get().latest, at(70));
}

#[test]
fn the_frames_and_the_bytes_that_a_side_sends_are_counted() {
    let _alone = with_much_work();
    let mut side = Side::new(RATE);
    let mut sizes = Vec::new();

    for millis in 1..=1_000_u64 {
        if millis % 5 == 0 {
            side.tick(Some(0));
        }
        side.work
            .turn(&mut |frame: &[u8]| sizes.push(frame.len() as u64), &|| {
                at(millis)
            });
    }

    let counts = side.counts.get();
    assert_eq!(counts.sent, sizes.len() as u64);
    assert_eq!(counts.sent_bytes, sizes.iter().sum::<u64>());
    assert_eq!(counts.sent_bytes, counts.sent * 40);
    assert!(counts.sent >= 99, "{}", counts.sent);
}

#[test]
fn the_own_path_is_mouth_to_ear_on_the_devices_in_memory_less_the_wait_in_the_buffer_of_that_run() {
    let _alone = with_much_work();
    let mean = |rates: (u32, u32)| {
        let runs: Vec<(u64, u64)> = (0..5)
            .map(|speaker_after| mouth_to_ear_and_the_wait(rates, speaker_after))
            .collect();
        let delay = runs.iter().map(|run| run.0).sum::<u64>() / 5;
        let wait = runs.iter().map(|run| run.1).sum::<u64>() / 5;
        eprintln!(
            "{rates:?}: mouth to ear {delay}, the wait in the buffer {wait}, the own path {} microseconds",
            delay - wait
        );
        Duration::from_micros(delay - wait)
    };
    let near = |measured: Duration, said: Duration| measured.abs_diff(said) <= at(1);

    let same = mean((RATE, RATE));
    let from_cd = mean((CD, RATE));
    let to_cd = mean((RATE, CD));

    assert!(near(same, OWN_PATH), "{same:?}");
    assert!(near(from_cd, OWN_PATH + NOT_AT_48), "{from_cd:?}");
    assert!(near(to_cd, OWN_PATH + NOT_AT_48), "{to_cd:?}");
    assert_eq!(own_path(RATE, RATE), OWN_PATH);
    assert_eq!(own_path(CD, RATE), OWN_PATH + NOT_AT_48);
    assert_eq!(own_path(CD, CD), OWN_PATH + NOT_AT_48 + NOT_AT_48);
}

#[test]
fn a_voice_gives_the_counts_of_its_call_and_the_own_path_of_its_devices() {
    let line = line(0);

    super::after_a_second_of_sound(&line.heard);

    let counts = line._listener.numbers();
    assert!(counts.played >= 50, "{counts:?}");
    assert_eq!(counts.path, OWN_PATH);
    assert!(line.speaker.numbers().sent >= 50);
}
