use std::{collections::BTreeMap, time::Duration};

use crate::{
    FRAME, JITTER_FRAMES,
    jitter::{Jitter, Pulled},
    worker::codec,
};

const CEILING: usize = 20;
const PULL_AT: u64 = 5;

fn at(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

fn frame(seq: u32) -> Vec<u8> {
    seq.to_le_bytes().to_vec()
}

fn seq_of(frame: &[u8]) -> u32 {
    u32::from_le_bytes(frame.try_into().unwrap())
}

#[test]
fn the_buffer_waits_for_its_size_and_then_gives_the_frames_in_order() {
    let mut jitter = Jitter::new(2);

    jitter.push(8, frame(8), at(0));
    assert_eq!(jitter.pull(at(1)), Pulled::Wait);
    jitter.push(7, frame(7), at(2));

    assert_eq!(jitter.pull(at(3)), Pulled::Frame(frame(7)));
    assert_eq!(jitter.pull(at(13)), Pulled::Frame(frame(8)));
}

#[test]
fn a_frame_that_did_not_come_is_missing_when_the_next_one_is_not_there_either() {
    let mut jitter = Jitter::new(2);
    jitter.push(1, frame(1), at(0));
    jitter.push(4, frame(4), at(1));

    assert_eq!(jitter.pull(at(2)), Pulled::Frame(frame(1)));
    assert_eq!(jitter.pull(at(12)), Pulled::Missing);
    assert_eq!(jitter.pull(at(22)), Pulled::Recovered(frame(4)));
    assert_eq!(jitter.pull(at(32)), Pulled::Frame(frame(4)));
}

#[test]
fn a_frame_that_did_not_come_is_recovered_from_the_next_one_and_the_next_one_plays() {
    let mut jitter = Jitter::new(2);
    jitter.push(1, frame(1), at(0));
    jitter.push(3, frame(3), at(1));

    assert_eq!(jitter.pull(at(2)), Pulled::Frame(frame(1)));
    assert_eq!(jitter.pull(at(12)), Pulled::Recovered(frame(3)));
    assert_eq!(jitter.pull(at(22)), Pulled::Frame(frame(3)));
}

#[test]
fn a_frame_that_comes_after_its_turn_is_dropped_and_makes_the_buffer_deeper() {
    let mut jitter = Jitter::new(2);
    jitter.push(1, frame(1), at(0));
    jitter.push(3, frame(3), at(1));
    jitter.pull(at(2));
    jitter.pull(at(12));

    jitter.push(2, frame(2), at(13));

    let mut now = 14;
    let played = loop {
        match jitter.pull(at(now)) {
            Pulled::Frame(frame) => break frame,
            Pulled::Missing => now += 10,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(played, frame(3));
    assert!(jitter.target() > 2);
}

#[test]
fn an_empty_buffer_conceals_one_frame_and_then_fills_again_to_its_size() {
    let mut jitter = Jitter::new(2);
    jitter.push(1, frame(1), at(0));
    jitter.push(2, frame(2), at(1));
    jitter.pull(at(2));
    jitter.pull(at(12));

    assert_eq!(jitter.pull(at(22)), Pulled::Missing);
    assert_eq!(jitter.pull(at(32)), Pulled::Wait);
    jitter.push(5, frame(5), at(33));
    assert_eq!(jitter.pull(at(42)), Pulled::Wait);
    jitter.push(6, frame(6), at(43));
    assert_eq!(jitter.pull(at(52)), Pulled::Frame(frame(5)));
    assert_eq!(jitter.target(), 2);
}

#[test]
fn a_buffer_that_grew_too_long_drops_the_oldest_frames_down_to_its_size() {
    let mut jitter = Jitter::new(2);

    for seq in 0..7 {
        jitter.push(seq, frame(seq), at(0));
    }

    assert_eq!(jitter.pull(at(1)), Pulled::Frame(frame(5)));
    assert_eq!(jitter.pull(at(11)), Pulled::Frame(frame(6)));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Heard {
    Played(u32),
    Recovered,
    Concealed,
    Nothing,
}

struct Pull {
    at: u64,
    heard: Heard,
    target: usize,
    held: usize,
}

struct Run {
    pulls: Vec<Pull>,
    arrived: BTreeMap<u32, u64>,
}

impl Run {
    fn of(arrivals: &[(u64, u32)], millis: u64) -> Self {
        let mut by_time: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
        for (time, seq) in arrivals {
            by_time.entry(*time).or_default().push(*seq);
        }
        let mut jitter = Jitter::new(JITTER_FRAMES);
        let mut pulls = Vec::new();
        for now in 0..millis {
            for seq in by_time.remove(&now).unwrap_or_default() {
                jitter.push(seq, frame(seq), at(now));
            }
            if now % 10 == PULL_AT {
                let heard = match jitter.pull(at(now)) {
                    Pulled::Frame(frame) => Heard::Played(seq_of(&frame)),
                    Pulled::Recovered(_) => Heard::Recovered,
                    Pulled::Missing => Heard::Concealed,
                    Pulled::Wait => Heard::Nothing,
                };
                pulls.push(Pull {
                    at: now,
                    heard,
                    target: jitter.target(),
                    held: jitter.held(),
                });
            }
        }
        Self {
            pulls,
            arrived: arrivals.iter().map(|(time, seq)| (*seq, *time)).collect(),
        }
    }

    fn started(&self) -> usize {
        self.pulls
            .iter()
            .position(|pull| matches!(pull.heard, Heard::Played(_)))
            .unwrap()
    }

    fn gaps(&self, from: u64, to: u64) -> usize {
        self.pulls[self.started()..]
            .iter()
            .filter(|pull| pull.at >= from && pull.at < to)
            .filter(|pull| matches!(pull.heard, Heard::Concealed | Heard::Nothing))
            .count()
    }

    fn count(&self, wanted: Heard) -> usize {
        self.pulls[self.started()..]
            .iter()
            .filter(|pull| pull.heard == wanted)
            .count()
    }

    fn played(&self) -> Vec<u32> {
        self.pulls
            .iter()
            .filter_map(|pull| match pull.heard {
                Heard::Played(seq) => Some(seq),
                _ => None,
            })
            .collect()
    }

    fn deepest(&self) -> usize {
        self.pulls.iter().map(|pull| pull.target).max().unwrap()
    }

    fn waits(&self) -> Vec<u64> {
        self.pulls
            .iter()
            .filter_map(|pull| match pull.heard {
                Heard::Played(seq) => Some(pull.at - self.arrived[&seq]),
                _ => None,
            })
            .collect()
    }
}

fn steady(millis: u64) -> Vec<(u64, u32)> {
    (0..millis / 10).map(|seq| (seq * 10, seq as u32)).collect()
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

fn uneven(millis: u64, spread: u64, seed: u64) -> Vec<(u64, u32)> {
    let mut dice = Dice(seed);
    (0..millis / 10)
        .map(|seq| (seq * 10 + dice.below(spread + 1), seq as u32))
        .collect()
}

#[test]
fn on_a_steady_network_the_depth_stays_at_2_frames_and_a_frame_waits_as_long_as_before() {
    let run = Run::of(&steady(60_000), 60_000);

    let waits = run.waits();
    eprintln!(
        "steady: {} pulls, depth {} to {}, a frame waits {} to {} ms in the buffer, gaps {}",
        run.pulls.len(),
        run.pulls.iter().map(|pull| pull.target).min().unwrap(),
        run.deepest(),
        waits.iter().min().unwrap(),
        waits.iter().max().unwrap(),
        run.gaps(0, 60_000),
    );
    assert!(run.pulls.iter().all(|pull| pull.target == 2));
    assert_eq!(run.gaps(0, 60_000), 0);
    assert!(waits.iter().all(|wait| *wait == 15), "{waits:?}");
}

#[test]
fn a_burst_makes_the_buffer_deeper_at_once_and_a_steady_network_brings_it_back_to_2_frames() {
    let (held_from, released) = (2_000, 2_300);
    let arrivals: Vec<(u64, u32)> = steady(30_000)
        .into_iter()
        .map(|(time, seq)| {
            if time >= held_from && time < released {
                (released, seq)
            } else {
                (time, seq)
            }
        })
        .collect();

    let run = Run::of(&arrivals, 30_000);

    let at_release = run.pulls.iter().find(|pull| pull.at > released).unwrap();
    let back = run
        .pulls
        .iter()
        .rev()
        .take_while(|pull| pull.target == 2)
        .last()
        .unwrap()
        .at;
    eprintln!(
        "burst: depth {} frames right after the release, deepest {}, gaps in the hold {}, gaps after it {}, back at 2 frames {} ms after the release",
        at_release.target,
        run.deepest(),
        run.gaps(held_from, released + 10),
        run.gaps(released + 10, 30_000),
        back - released,
    );
    assert_eq!(run.gaps(0, held_from), 0);
    assert!(at_release.target > 2, "{}", at_release.target);
    assert_eq!(run.gaps(released + 10, 30_000), 0);
    assert_eq!(run.pulls.last().unwrap().target, 2);
    assert!(back - released < 20_000, "{}", back - released);
}

#[test]
fn uneven_arrival_of_40_ms_each_way_has_no_gap_after_the_first_second() {
    let run = Run::of(&uneven(120_000, 80, 7), 120_000);

    let settled: Vec<usize> = run
        .pulls
        .iter()
        .filter(|pull| pull.at >= 1_000)
        .map(|pull| pull.target)
        .collect();
    eprintln!(
        "uneven: gaps in the first second {}, after it {}, recovered after it {}, depth after it {} to {} frames",
        run.gaps(0, 1_000),
        run.gaps(1_000, 120_000),
        run.pulls
            .iter()
            .filter(|pull| pull.at >= 1_000 && pull.heard == Heard::Recovered)
            .count(),
        settled.iter().min().unwrap(),
        settled.iter().max().unwrap(),
    );
    assert_eq!(run.gaps(1_000, 120_000), 0);
}

#[test]
fn of_the_frames_that_a_network_loses_most_are_recovered_and_the_depth_stays_at_2_frames() {
    let mut dice = Dice(11);
    let all = steady(120_000);
    let arrivals: Vec<(u64, u32)> = all
        .iter()
        .copied()
        .filter(|_| dice.below(100) >= 10)
        .collect();
    let lost = all.len() - arrivals.len();

    let run = Run::of(&arrivals, 120_000);

    let (recovered, concealed) = (run.count(Heard::Recovered), run.count(Heard::Concealed));
    eprintln!(
        "loss: {} frames sent, {lost} lost, {recovered} recovered, {concealed} concealed, {} pulls with nothing, deepest {} frames",
        all.len(),
        run.count(Heard::Nothing),
        run.deepest(),
    );
    assert!(recovered > concealed * 3, "{recovered} {concealed}");
    assert!(
        recovered + concealed <= lost + 2,
        "{recovered} {concealed} {lost}"
    );
    assert_eq!(run.deepest(), 2);
}

#[test]
fn two_packets_that_come_in_the_wrong_order_are_both_played_in_the_right_order() {
    let mut arrivals = steady(1_000);
    let (first, second) = (arrivals[40].0, arrivals[41].0);
    arrivals[40].0 = second;
    arrivals[41].0 = first;

    let run = Run::of(&arrivals, 1_000);

    let played = run.played();
    let place = played.iter().position(|seq| *seq == 40).unwrap();
    assert_eq!(played[place..place + 2], [40, 41]);
    assert!(played.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn above_the_ceiling_late_packets_are_dropped_and_the_depth_does_not_pass_200_ms() {
    let run = Run::of(&uneven(60_000, 400, 3), 60_000);

    let sent = 6_000;
    let played = run.played().len();
    eprintln!(
        "ceiling: deepest target {} frames, most frames held {}, {played} of {sent} frames played, {} recovered, {} concealed",
        run.deepest(),
        run.pulls.iter().map(|pull| pull.held).max().unwrap(),
        run.count(Heard::Recovered),
        run.count(Heard::Concealed),
    );
    assert_eq!(run.deepest(), CEILING);
    assert!(run.pulls.iter().all(|pull| pull.held <= CEILING));
    assert!(played < sent);
    assert!(run.played().windows(2).all(|pair| pair[0] < pair[1]));
}

fn voiced(at: usize) -> f32 {
    let time = at as f32 / 48_000.0;
    (1..=12)
        .map(|part| (std::f32::consts::TAU * 140.0 * part as f32 * time).sin() / part as f32)
        .sum::<f32>()
        * 0.25
}

fn loudness(samples: &[f32]) -> f32 {
    (samples.iter().map(|sample| sample * sample).sum::<f32>() / samples.len() as f32).sqrt()
}

#[test]
fn the_first_frame_of_a_voice_comes_back_from_the_next_packet_and_not_from_a_guess() {
    let (mut encoder, _) = codec().unwrap();
    let onset = 60;
    let packets: Vec<Vec<u8>> = (0..onset + 2)
        .map(|number| {
            let samples: Vec<f32> = (0..FRAME)
                .map(|at| {
                    if number >= onset {
                        voiced(number * FRAME + at)
                    } else {
                        0.0
                    }
                })
                .collect();
            let mut packet = [0_u8; 400];
            let size = encoder.encode_float(&samples, &mut packet).unwrap();
            packet[..size].to_vec()
        })
        .collect();
    let heard = |how: &dyn Fn(&mut opus::Decoder, &mut [f32])| {
        let (_, mut decoder) = codec().unwrap();
        let mut samples = [0.0_f32; FRAME];
        for packet in &packets[..onset] {
            decoder.decode_float(packet, &mut samples, false).unwrap();
        }
        how(&mut decoder, &mut samples);
        loudness(&samples)
    };

    let whole = heard(&|decoder, samples| {
        decoder
            .decode_float(&packets[onset], samples, false)
            .unwrap();
    });
    let recovered = heard(&|decoder, samples| {
        decoder
            .decode_float(&packets[onset + 1], samples, true)
            .unwrap();
    });
    let concealed = heard(&|decoder, samples| {
        decoder.decode_float(&[], samples, false).unwrap();
    });

    assert!(packets.iter().all(|packet| packet.len() == 40));
    assert!(whole > 0.05, "{whole}");
    assert!(recovered > whole * 0.7, "{recovered} {whole}");
    assert!(concealed < 0.005, "{concealed}");
}
