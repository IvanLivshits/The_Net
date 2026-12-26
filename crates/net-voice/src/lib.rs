//! The sound of a call: the devices, Opus and the buffers between them.
//!
//! This is the check of the dependencies only. It shows that the three crates build,
//! link and work on each system of the workflows.

use opus::{Application, Bitrate, Channels, Decoder, Encoder};
use rtrb::{Consumer, Producer, RingBuffer};

pub const RATE: u32 = 48_000;
pub const FRAME: usize = 480;
pub const BITRATE: i32 = 24_000;

pub fn encoder() -> Result<Encoder, opus::Error> {
    let mut encoder = Encoder::new(RATE, Channels::Mono, Application::Voip)?;
    encoder.set_bitrate(Bitrate::Bits(BITRATE))?;
    encoder.set_vbr(false)?;
    Ok(encoder)
}

pub fn decoder() -> Result<Decoder, opus::Error> {
    Decoder::new(RATE, Channels::Mono)
}

pub fn ring(samples: usize) -> (Producer<f32>, Consumer<f32>) {
    RingBuffer::new(samples)
}

pub fn host() -> String {
    format!("{:?}", cpal::default_host().id())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(frame: usize) -> Vec<f32> {
        (0..FRAME)
            .map(|at| {
                let time = (frame * FRAME + at) as f32 / RATE as f32;
                0.5 * (std::f32::consts::TAU * 1000.0 * time).sin()
            })
            .collect()
    }

    #[test]
    fn each_frame_of_10_ms_has_the_same_size_and_the_decoder_conceals_a_missing_one() {
        let mut encoder = encoder().unwrap();
        let mut decoder = decoder().unwrap();
        let mut heard = vec![0.0; FRAME];
        let mut sizes = Vec::new();
        let mut loud = 0;

        for frame in 0..50 {
            let silent = frame >= 25;
            let samples = if silent {
                vec![0.0; FRAME]
            } else {
                tone(frame)
            };
            let packet = encoder.encode_vec_float(&samples, 400).unwrap();
            sizes.push(packet.len());
            let lost = frame == 10;
            let input: &[u8] = if lost { &[] } else { &packet };
            assert_eq!(
                decoder.decode_float(input, &mut heard, false).unwrap(),
                FRAME
            );
            if (5..25).contains(&frame) && heard.iter().any(|sample| sample.abs() > 0.2) {
                loud += 1;
            }
        }

        assert_eq!(sizes, vec![30; 50]);
        assert_eq!(loud, 20);
    }

    #[test]
    fn a_sample_that_goes_into_the_ring_comes_out_in_order() {
        let (mut filling, mut draining) = ring(4);

        for sample in [0.1, 0.2, 0.3] {
            filling.push(sample).unwrap();
        }

        let drained: Vec<f32> = std::iter::from_fn(|| draining.pop().ok()).collect();
        assert_eq!(drained, [0.1, 0.2, 0.3]);
    }

    #[test]
    fn the_sound_host_of_the_system_has_a_name() {
        assert!(!host().is_empty());
    }
}
