use opus::Decoder;

use super::buffer::{Dice, loudness, voiced};
use crate::{
    FRAME,
    worker::{PACKET, codec, encode},
};

const LOUD: f32 = 0.5;
const SILENT: f32 = 0.002;

fn tone(start: usize, hertz: f32, millis: usize) -> Vec<f32> {
    (0..millis * 48)
        .map(|at| {
            if at < start {
                0.0
            } else {
                LOUD * (std::f32::consts::TAU * hertz * (at - start) as f32 / 48_000.0).sin()
            }
        })
        .collect()
}

fn bench(seconds: usize) -> Vec<f32> {
    (0..seconds * 48_000)
        .map(|at| {
            let marker = if at % 48_000 < 1_440 {
                0.25 * (std::f32::consts::TAU * 3000.0 * at as f32 / 48_000.0).sin()
            } else {
                0.0
            };
            voiced(at) + marker
        })
        .collect()
}

fn packets(sound: &[f32]) -> Vec<Vec<u8>> {
    let (mut encoder, _) = codec().unwrap();
    sound
        .as_chunks::<FRAME>()
        .0
        .iter()
        .map(|samples| {
            let mut packet = [0_u8; PACKET];
            encode(&mut encoder, samples, &mut packet).unwrap().to_vec()
        })
        .collect()
}

fn decoder() -> Decoder {
    codec().unwrap().1
}

fn whole(packets: &[Vec<u8>]) -> Vec<[f32; FRAME]> {
    let mut decoder = decoder();
    packets
        .iter()
        .map(|packet| {
            let mut samples = [0.0; FRAME];
            decoder.decode_float(packet, &mut samples, false).unwrap();
            samples
        })
        .collect()
}

fn peak(frames: &[[f32; FRAME]]) -> f32 {
    frames
        .iter()
        .flatten()
        .fold(0.0, |peak, sample| peak.max(sample.abs()))
}

fn has_5_ms_of_zeros(frame: &[f32]) -> bool {
    let mut run = 0;
    frame.iter().any(|sample| {
        run = if sample.abs() < SILENT { run + 1 } else { 0 };
        run >= 240
    })
}

#[test]
fn a_tone_of_1_khz_keeps_its_level_at_each_of_90_places_of_its_start() {
    let peaks: Vec<f32> = (0..90)
        .map(|place| peak(&whole(&packets(&tone(28_800 + place * 16, 1000.0, 1_200)))))
        .collect();

    let highest = peaks
        .iter()
        .fold(0.0_f32, |highest, peak| highest.max(*peak));
    eprintln!("tone of 1 kHz at {LOUD}, 90 starts: highest peak {highest:.2}");
    assert!(peaks.iter().all(|peak| *peak < 0.7), "{peaks:?}");
}

#[test]
fn a_tone_of_each_of_9_pitches_keeps_its_level_at_each_of_10_places_of_its_start() {
    for hertz in [
        300.0_f32, 500.0, 800.0, 1000.0, 1300.0, 1600.0, 2000.0, 2500.0, 3000.0,
    ] {
        let peaks: Vec<f32> = (0..10)
            .map(|place| peak(&whole(&packets(&tone(28_800 + place * 48, hertz, 1_200)))))
            .collect();

        assert!(peaks.iter().all(|peak| *peak < 0.7), "{hertz} {peaks:?}");
    }
}

#[test]
fn each_packet_has_80_bytes_for_silence_for_a_tone_for_a_voice_and_for_noise() {
    let mut dice = Dice(3);
    let noise: Vec<f32> = (0..48_000)
        .map(|_| dice.below(2_000) as f32 / 2_000.0 - 0.5)
        .collect();

    for sound in [vec![0.0; 48_000], tone(0, 1000.0, 1_000), bench(1), noise] {
        assert!(packets(&sound).iter().all(|packet| packet.len() == 80));
    }
}

#[test]
fn the_receiver_reads_a_padded_packet_as_the_same_packet_without_its_padding() {
    let sound = bench(2);
    let (mut encoder, _) = codec().unwrap();
    let mut padded = 0;
    let (mut plain, mut with_padding, mut copies) = (decoder(), decoder(), decoder());
    let mut copies_of_padded = decoder();
    for samples in sound.as_chunks::<FRAME>().0 {
        let mut short = [0_u8; PACKET];
        let size = encoder.encode_float(samples, &mut short).unwrap();
        let mut long = [0_u8; PACKET];
        long[..size].copy_from_slice(&short[..size]);
        opus::packet::pad(&mut long, size).unwrap();
        padded += usize::from(size < PACKET);

        let (mut left, mut right) = ([0.0_f32; FRAME], [0.0_f32; FRAME]);
        plain
            .decode_float(&short[..size], &mut left, false)
            .unwrap();
        with_padding.decode_float(&long, &mut right, false).unwrap();
        assert_eq!(left, right);
        copies
            .decode_float(&short[..size], &mut left, true)
            .unwrap();
        copies_of_padded
            .decode_float(&long, &mut right, true)
            .unwrap();
        assert_eq!(left, right);
    }
    assert!(padded > 100, "{padded}");
}

#[test]
fn on_the_signal_of_the_bench_no_frame_after_a_lost_one_holds_5_ms_of_zeros() {
    let packets = packets(&bench(30));
    let clean = whole(&packets);
    let mut dice = Dice(5);
    let lost: Vec<bool> = (0..packets.len())
        .map(|seq| seq > 100 && seq + 1 < packets.len() && dice.below(100) < 10)
        .collect();
    let mut decoder = decoder();
    let mut holes = Vec::new();
    for seq in 0..packets.len() {
        let mut samples = [0.0_f32; FRAME];
        if !lost[seq] {
            decoder
                .decode_float(&packets[seq], &mut samples, false)
                .unwrap();
        } else if !lost[seq + 1] {
            decoder
                .decode_float(&packets[seq + 1], &mut samples, true)
                .unwrap();
        } else {
            decoder.decode_float(&[], &mut samples, false).unwrap();
        }
        if seq > 0 && lost[seq - 1] && !lost[seq] && has_5_ms_of_zeros(&samples) {
            holes.push(seq);
        }
    }

    let after = (1..packets.len())
        .filter(|seq| lost[seq - 1] && !lost[*seq])
        .count();
    eprintln!(
        "bench signal: {} frames lost, {after} frames after a lost one, {} of them with 5 ms of zeros, level of the clean sound {:.2}",
        lost.iter().filter(|lost| **lost).count(),
        holes.len(),
        loudness(&clean[200]),
    );
    assert!(holes.is_empty(), "{holes:?}");
    assert!(clean[100..].iter().all(|frame| !has_5_ms_of_zeros(frame)));
}
