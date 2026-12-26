use std::{env, error::Error, thread, time::Duration};

use cpal::{
    BufferSize, StreamConfig,
    traits::{DeviceTrait, HostTrait, StreamTrait},
};
use rtrb::RingBuffer;

const RATE: u32 = 48_000;
const RING: usize = 9_600;

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let frames: u32 = args.next().map_or(Ok(240), |text| text.parse())?;
    let seconds: u64 = args.next().map_or(Ok(35), |text| text.parse())?;
    let channels: u16 = args.next().map_or(Ok(1), |text| text.parse())?;
    let host = cpal::default_host();
    let input = host.default_input_device().ok_or("no input device")?;
    let output = host.default_output_device().ok_or("no output device")?;
    let config = StreamConfig {
        channels,
        sample_rate: RATE,
        buffer_size: BufferSize::Fixed(frames),
    };
    let step = usize::from(channels);
    let (mut filling, mut draining) = RingBuffer::<f32>::new(RING);
    let capture = input.build_input_stream(
        config,
        move |samples: &[f32], _: &cpal::InputCallbackInfo| {
            for sample in samples.iter().step_by(step) {
                let _ = filling.push(*sample);
            }
        },
        |_| {},
        None,
    )?;
    let playback = output.build_output_stream(
        config,
        move |samples: &mut [f32], _: &cpal::OutputCallbackInfo| {
            let wanted = samples.len() / step;
            while draining.slots() > wanted * 2 {
                let _ = draining.pop();
            }
            for frame in samples.chunks_mut(step) {
                frame.fill(draining.pop().unwrap_or(0.0));
            }
        },
        |_| {},
        None,
    )?;
    capture.play()?;
    playback.play()?;
    println!("host {:?}, {frames} frames, {channels} channels", host.id());
    thread::sleep(Duration::from_secs(seconds));
    Ok(())
}
