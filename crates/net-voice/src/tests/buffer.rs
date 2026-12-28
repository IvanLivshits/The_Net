use std::{collections::BTreeMap, time::Duration};

use crate::{
    FRAME, JITTER_FRAMES,
    jitter::{Jitter, Pulled},
    worker::{Ear, PACKET, codec, encode},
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
fn an_empty_buffer_fades_while_it_fills_again_to_its_size() {
    let mut jitter = Jitter::new(2);
    jitter.push(1, frame(1), at(0));
    jitter.push(2, frame(2), at(1));
    jitter.pull(at(2));
    jitter.pull(at(12));

    assert_eq!(jitter.pull(at(22)), Pulled::Fading(5));
    assert_eq!(jitter.pull(at(32)), Pulled::Fading(4));
    jitter.push(5, frame(5), at(33));
    assert_eq!(jitter.pull(at(42)), Pulled::Fading(3));
    jitter.push(6, frame(6), at(43));
    assert_eq!(jitter.pull(at(52)), Pulled::Frame(frame(5)));
    assert_eq!(jitter.target(), 2);
}

#[test]
fn an_empty_buffer_fades_for_6_frames_and_then_waits() {
    let mut jitter = Jitter::new(2);
    jitter.push(1, frame(1), at(0));
    jitter.push(2, frame(2), at(1));
    jitter.pull(at(2));
    jitter.pull(at(12));

    let pulled: Vec<Pulled> = (0..8).map(|turn| jitter.pull(at(22 + turn * 10))).collect();

    let fading = [5, 4, 3, 2, 1, 0].map(Pulled::Fading);
    assert_eq!(pulled[..6], fading);
    assert_eq!(pulled[6..], [Pulled::Wait, Pulled::Wait]);
}

#[test]
fn a_buffer_that_never_played_waits_and_does_not_fade() {
    let mut jitter = Jitter::new(2);
    jitter.push(1, frame(1), at(0));

    assert_eq!(jitter.pull(at(5)), Pulled::Wait);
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
                    Pulled::Missing | Pulled::Fading(_) => Heard::Concealed,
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

pub(super) struct Dice(pub(super) u64);

impl Dice {
    pub(super) fn below(&mut self, limit: u64) -> u64 {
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

pub(super) fn voiced(at: usize) -> f32 {
    let time = at as f32 / 48_000.0;
    (1..=12)
        .map(|part| (std::f32::consts::TAU * 140.0 * part as f32 * time).sin() / part as f32)
        .sum::<f32>()
        * 0.25
}

pub(super) fn loudness(samples: &[f32]) -> f32 {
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
            let mut packet = [0_u8; PACKET];
            encode(&mut encoder, &samples, &mut packet)
                .unwrap()
                .to_vec()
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

    assert!(packets.iter().all(|packet| packet.len() == PACKET));
    assert!(whole > 0.05, "{whole}");
    assert!(recovered > whole * 0.7, "{recovered} {whole}");
    assert!(concealed < 0.005, "{concealed}");
}

struct Before {
    size: usize,
    frames: BTreeMap<u32, Vec<u8>>,
    next: u32,
    playing: bool,
}

impl Before {
    fn push(&mut self, seq: u32, frame: Vec<u8>) {
        if self.playing && seq < self.next {
            return;
        }
        self.frames.insert(seq, frame);
        if self.frames.len() > self.size + 4 {
            while self.frames.len() > self.size {
                self.frames.pop_first();
            }
            self.start();
        }
    }

    fn pull(&mut self) -> Pulled {
        if !self.playing {
            if self.frames.len() < self.size {
                return Pulled::Wait;
            }
            self.start();
        }
        let frame = self.frames.remove(&self.next);
        if frame.is_none() && self.frames.is_empty() {
            self.playing = false;
            return Pulled::Missing;
        }
        self.next = self.next.wrapping_add(1);
        frame.map_or(Pulled::Missing, Pulled::Frame)
    }

    fn start(&mut self) {
        if let Some(first) = self.frames.keys().next() {
            self.next = *first;
            self.playing = true;
        }
    }
}

trait Buffer {
    fn take(&mut self, seq: u32, now: Duration);
    fn give(&mut self, now: Duration) -> Pulled;
    fn feeds_the_speaker_while_it_waits(&self) -> bool;
    fn depth(&self) -> usize;
}

impl Buffer for Before {
    fn take(&mut self, seq: u32, _: Duration) {
        self.push(seq, frame(seq));
    }

    fn give(&mut self, _: Duration) -> Pulled {
        self.pull()
    }

    fn feeds_the_speaker_while_it_waits(&self) -> bool {
        false
    }

    fn depth(&self) -> usize {
        self.size
    }
}

impl Buffer for Jitter {
    fn take(&mut self, seq: u32, now: Duration) {
        self.push(seq, frame(seq), now);
    }

    fn give(&mut self, now: Duration) -> Pulled {
        self.pull(now)
    }

    fn feeds_the_speaker_while_it_waits(&self) -> bool {
        true
    }

    fn depth(&self) -> usize {
        self.target()
    }
}

const POLL: u64 = 48;
const SAMPLES: u64 = 480;

#[derive(Debug, Default, PartialEq, Eq)]
struct Line {
    waits: usize,
    silent_millis: u64,
    concealed: usize,
    recovered: usize,
    deepest: usize,
    last: usize,
    to_speaker_micros: u64,
}

fn line(
    buffer: &mut impl Buffer,
    (microphone, speaker, offset): (u64, u64, u64),
    seconds: u64,
    mut comes: impl FnMut(u32) -> bool,
) -> Line {
    let mut line = Line::default();
    let (mut captured, mut seq, mut ring) = (0_u64, 0_u32, 0_u64);
    let (mut silent, mut started, mut waiting) = (0_u64, false, false);
    let (mut arrived, mut delays, mut frames) = (BTreeMap::new(), 0_u64, 0_u64);
    for now in 0..seconds * 48_000 {
        if now % microphone == 0 {
            captured += microphone;
        }
        if now % POLL == 0 {
            let time = Duration::from_micros(now * 1_000_000 / 48_000);
            while captured >= SAMPLES {
                captured -= SAMPLES;
                if comes(seq) {
                    arrived.insert(seq, now);
                    buffer.take(seq, time);
                }
                seq += 1;
            }
            while ring < SAMPLES {
                let pulled = buffer.give(time);
                if pulled == Pulled::Wait {
                    line.waits += usize::from(started && !waiting);
                    waiting = true;
                    if !buffer.feeds_the_speaker_while_it_waits() {
                        break;
                    }
                    silent += if started { SAMPLES } else { 0 };
                } else {
                    started = true;
                    waiting = false;
                    if let Pulled::Frame(frame) = &pulled {
                        delays += now - arrived[&seq_of(frame)] + ring;
                        frames += 1;
                    }
                    line.concealed +=
                        usize::from(matches!(pulled, Pulled::Missing | Pulled::Fading(_)));
                    line.recovered += usize::from(matches!(pulled, Pulled::Recovered(_)));
                }
                ring += SAMPLES;
            }
            line.deepest = line.deepest.max(buffer.depth());
        }
        if now % speaker == offset {
            if started {
                silent += speaker.saturating_sub(ring);
            }
            ring = ring.saturating_sub(speaker);
        }
    }
    line.silent_millis = silent / 48;
    line.to_speaker_micros = delays * 1_000_000 / 48_000 / frames.max(1);
    line.last = buffer.depth();
    line
}

fn before() -> Before {
    Before {
        size: JITTER_FRAMES,
        frames: BTreeMap::new(),
        next: 0,
        playing: false,
    }
}

const PIECES: [(u64, u64, u64); 7] = [
    (240, 240, 0),
    (480, 480, 0),
    (256, 256, 0),
    (256, 256, 60),
    (256, 256, 200),
    (960, 256, 0),
    (960, 256, 130),
];

#[test]
fn with_the_pieces_of_a_real_device_and_10_percent_lost_the_buffer_never_waits() {
    for pieces in PIECES {
        let mut dice = Dice(11);
        let old = line(&mut before(), pieces, 120, |_| dice.below(100) >= 10);
        let mut dice = Dice(11);
        let new = line(&mut Jitter::new(JITTER_FRAMES), pieces, 120, |_| {
            dice.below(100) >= 10
        });

        eprintln!(
            "pieces {pieces:?}, 10 % lost, 120 s:\n  before 3.2.3 {old:?}\n  now          {new:?}"
        );
        assert!(old.waits > 0);
        assert_eq!((new.waits, new.silent_millis), (0, 0));
        assert!(new.deepest <= if pieces.0 > SAMPLES { 3 } else { 2 });
        assert_eq!(new.last, 2);
        assert!(new.recovered > new.concealed * 3, "{new:?}");
    }
}

#[test]
fn with_the_pieces_of_a_real_device_a_clean_network_brings_no_wait_and_no_silence() {
    for pieces in PIECES {
        let old = line(&mut before(), pieces, 120, |_| true);
        let new = line(&mut Jitter::new(JITTER_FRAMES), pieces, 120, |_| true);

        eprintln!(
            "pieces {pieces:?}, clean, 120 s:\n  before 3.2.3 {old:?}\n  now          {new:?}"
        );
        assert_eq!((new.waits, new.silent_millis), (0, 0));
        if pieces.0 <= SAMPLES {
            assert_eq!((new.concealed, new.deepest, new.last), (0, 2, 2));
        } else {
            assert!(new.deepest <= 3, "{new:?}");
        }
    }
}

#[test]
fn two_packets_lost_in_a_row_bring_no_silence_and_the_depth_is_2_frames_a_second_later() {
    let arrivals: Vec<(u64, u32)> = steady(3_000)
        .into_iter()
        .filter(|(_, seq)| !(100..102).contains(seq))
        .collect();

    let run = Run::of(&arrivals, 3_000);

    let around: Vec<Heard> = run
        .pulls
        .iter()
        .filter(|pull| (990..1_040).contains(&pull.at))
        .map(|pull| pull.heard)
        .collect();
    eprintln!("two lost in a row: {around:?}");
    assert_eq!(run.count(Heard::Nothing), 0);
    assert_eq!(run.count(Heard::Concealed), 2);
    assert!(run.pulls.iter().all(|pull| pull.target == 2));
    let later = run.pulls.iter().find(|pull| pull.at >= 2_020).unwrap();
    assert_eq!((later.target, later.held), (2, 1));
    assert!(
        run.waits().iter().all(|wait| *wait == 15),
        "{:?}",
        run.waits()
    );
}

#[test]
fn a_hole_of_200_ms_is_60_ms_of_fading_sound_then_silence_then_sound_with_no_click() {
    let (mut encoder, decoder) = codec().unwrap();
    let mut ear = Ear::new(decoder);
    let hole = 100..120_u32;
    let mut heard = Vec::new();
    for seq in 0..300_u32 {
        let samples: Vec<f32> = (0..FRAME)
            .map(|at| voiced(seq as usize * FRAME + at))
            .collect();
        let mut packet = [0_u8; 400];
        let size = encoder.encode_float(&samples, &mut packet).unwrap();
        let now = at(u64::from(seq) * 10);
        if !hole.contains(&seq) {
            ear.take(seq, packet[..size].to_vec(), now);
        }
        heard.push(ear.give(now + at(5)));
    }

    let level: Vec<f32> = heard.iter().map(|frame| loudness(frame)).collect();
    let step = |frames: &[[f32; FRAME]]| {
        let flat: Vec<f32> = frames.iter().flatten().copied().collect();
        flat.windows(2)
            .map(|pair| (pair[1] - pair[0]).abs())
            .fold(0.0_f32, f32::max)
    };
    let fading: Vec<usize> = (0..300)
        .filter(|at| level[*at] > 0.0 && level[*at] < 0.1)
        .collect();
    let silent: Vec<usize> = (0..300)
        .filter(|at| *at > 50 && level[*at] == 0.0)
        .collect();
    eprintln!(
        "hole of 200 ms: sound {:.3}; frames {:?} fade {:?}; frames {} to {} are silence; first frame after it starts at {:.5} and has level {:.3}; largest step in steady sound {:.4}, around the hole {:.4}",
        level[90],
        (hole.start as usize - 1..hole.start as usize + 6).collect::<Vec<_>>(),
        level[hole.start as usize - 1..hole.start as usize + 6]
            .iter()
            .map(|level| (level * 1000.0).round() / 1000.0)
            .collect::<Vec<_>>(),
        silent.first().unwrap(),
        silent.last().unwrap(),
        heard[silent.last().unwrap() + 1][0],
        level[silent.last().unwrap() + 1],
        step(&heard[50..95]),
        step(&heard[95..130]),
    );
    let first = *silent.first().unwrap();
    let last = *silent.last().unwrap();
    assert_eq!(silent, (first..=last).collect::<Vec<_>>());
    assert!((104..=107).contains(&first), "{first}");
    assert!(
        level[first - 6..first]
            .windows(2)
            .all(|pair| pair[1] < pair[0]),
        "{fading:?}"
    );
    assert!(level[first - 1] < level[90] * 0.2);
    assert!(heard[first - 1][FRAME - 1].abs() < 0.01);
    assert!(heard[last + 1][0].abs() < 0.01);
    assert!(level[last + 6] > level[last + 2]);
    assert!(level[last + 20] > level[90] * 0.7, "{}", level[last + 20]);
    assert!(step(&heard[95..130]) <= step(&heard[50..95]) * 1.1);
}

#[test]
fn after_a_hole_of_200_ms_the_depth_is_what_it_was_and_a_frame_waits_as_long_as_before() {
    let arrivals: Vec<(u64, u32)> = steady(3_000)
        .into_iter()
        .filter(|(_, seq)| !(100..120).contains(seq))
        .collect();

    let run = Run::of(&arrivals, 3_000);

    let hole: Vec<Heard> = run
        .pulls
        .iter()
        .filter(|pull| (1_000..1_230).contains(&pull.at))
        .map(|pull| pull.heard)
        .collect();
    eprintln!(
        "hole of 200 ms: {} concealed, {} of nothing, deepest {} frames, a frame waits {:?} ms after it",
        run.count(Heard::Concealed),
        run.count(Heard::Nothing),
        run.deepest(),
        run.waits().last().unwrap(),
    );
    assert_eq!(
        hole.iter()
            .filter(|heard| **heard == Heard::Concealed)
            .count(),
        6
    );
    assert_eq!(run.count(Heard::Concealed), 6);
    assert_eq!(run.count(Heard::Nothing), 14);
    assert!(run.pulls.iter().all(|pull| pull.target == 2));
    assert!(
        run.waits().iter().all(|wait| *wait == 15),
        "{:?}",
        run.waits()
    );
}

#[test]
fn packets_held_for_200_ms_make_the_buffer_as_deep_as_the_hold_and_no_deeper() {
    let arrivals: Vec<(u64, u32)> = steady(30_000)
        .into_iter()
        .map(|(time, seq)| {
            if (1_000..1_200).contains(&time) {
                (1_200, seq)
            } else {
                (time, seq)
            }
        })
        .collect();

    let run = Run::of(&arrivals, 30_000);

    eprintln!(
        "held for 200 ms: deepest {} frames, {} concealed, {} of nothing, depth at the end {}",
        run.deepest(),
        run.count(Heard::Concealed),
        run.count(Heard::Nothing),
        run.pulls.last().unwrap().target,
    );
    assert!(run.deepest() <= 21, "{}", run.deepest());
    assert_eq!(run.pulls.last().unwrap().target, 2);
    assert_eq!(*run.waits().last().unwrap(), 15);
}

#[test]
fn on_a_clean_network_with_pieces_of_256_samples_the_depth_is_exactly_2_frames_all_the_time() {
    for offset in (0..256).step_by(16) {
        let old = line(&mut before(), (256, 256, offset), 60, |_| true);
        let new = line(
            &mut Jitter::new(JITTER_FRAMES),
            (256, 256, offset),
            60,
            |_| true,
        );

        assert_eq!((new.deepest, new.last), (2, 2), "{offset}");
        assert_eq!((new.waits, new.concealed), (0, 0), "{offset}");
        if offset % 64 == 0 {
            eprintln!(
                "pieces of 256, speaker {offset} samples after the microphone: from the arrival to the speaker {:.1} ms before, {:.1} ms now",
                old.to_speaker_micros as f64 / 1000.0,
                new.to_speaker_micros as f64 / 1000.0,
            );
        }
    }
}
