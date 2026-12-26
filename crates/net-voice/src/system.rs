use std::{
    sync::mpsc::{Receiver, Sender, channel},
    thread::{self, JoinHandle},
    time::Duration,
};

use cpal::{
    BufferSize, Device, StreamConfig, SupportedBufferSize, SupportedStreamConfig,
    traits::{DeviceTrait, HostTrait, StreamTrait},
};
use rtrb::{Consumer, Producer};

use crate::{Devices, RATE, Stream, VoiceError};

const DEVICE_FRAMES: u32 = 256;
const OPEN_LIMIT: Duration = Duration::from_secs(10);

/// The default microphone and the default speaker of the system.
#[derive(Debug, Clone, Copy, Default)]
pub struct System;

struct Running {
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Stream for Running {}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Devices for System {
    fn open(
        &self,
        captured: Producer<f32>,
        played: Consumer<f32>,
    ) -> Result<Box<dyn Stream>, VoiceError> {
        let (stop, stopped) = channel::<()>();
        let (ready, opened) = channel();
        let thread = thread::Builder::new()
            .name("net-voice-devices".into())
            .spawn(move || hold(captured, played, &ready, &stopped))
            .map_err(|_| VoiceError::Start)?;
        let running = Running {
            stop: Some(stop),
            thread: Some(thread),
        };
        opened
            .recv_timeout(OPEN_LIMIT)
            .map_err(|_| VoiceError::Device)??;
        Ok(Box::new(running))
    }
}

fn hold(
    captured: Producer<f32>,
    played: Consumer<f32>,
    ready: &Sender<Result<(), VoiceError>>,
    stopped: &Receiver<()>,
) {
    match open(captured, played) {
        Ok(streams) => {
            let _ = ready.send(Ok(()));
            let _ = stopped.recv();
            drop(streams);
        }
        Err(error) => {
            let _ = ready.send(Err(error));
        }
    }
}

fn config(
    supported: Result<SupportedStreamConfig, cpal::Error>,
) -> Result<StreamConfig, VoiceError> {
    let supported = supported.map_err(|_| VoiceError::Device)?;
    let buffer_size = match supported.buffer_size() {
        SupportedBufferSize::Range { min, max } if (*min..=*max).contains(&DEVICE_FRAMES) => {
            BufferSize::Fixed(DEVICE_FRAMES)
        }
        _ => BufferSize::Default,
    };
    Ok(StreamConfig {
        channels: supported.channels(),
        sample_rate: RATE,
        buffer_size,
    })
}

fn open(
    captured: Producer<f32>,
    played: Consumer<f32>,
) -> Result<(cpal::Stream, cpal::Stream), VoiceError> {
    let host = cpal::default_host();
    let microphone = host
        .default_input_device()
        .ok_or(VoiceError::NoMicrophone)?;
    let speaker = host.default_output_device().ok_or(VoiceError::NoSpeaker)?;
    let capture = capture(&microphone, captured)?;
    let playback = playback(&speaker, played)?;
    capture.play().map_err(|_| VoiceError::Device)?;
    playback.play().map_err(|_| VoiceError::Device)?;
    Ok((capture, playback))
}

fn capture(microphone: &Device, mut captured: Producer<f32>) -> Result<cpal::Stream, VoiceError> {
    let config = config(microphone.default_input_config())?;
    let step = usize::from(config.channels).max(1);
    microphone
        .build_input_stream(
            config,
            move |samples: &[f32], _: &cpal::InputCallbackInfo| {
                for sample in samples.iter().step_by(step) {
                    let _ = captured.push(*sample);
                }
            },
            |_| {},
            None,
        )
        .map_err(|_| VoiceError::Device)
}

fn playback(speaker: &Device, mut played: Consumer<f32>) -> Result<cpal::Stream, VoiceError> {
    let config = config(speaker.default_output_config())?;
    let step = usize::from(config.channels).max(1);
    speaker
        .build_output_stream(
            config,
            move |samples: &mut [f32], _: &cpal::OutputCallbackInfo| {
                for frame in samples.chunks_mut(step) {
                    frame.fill(played.pop().unwrap_or(0.0));
                }
            },
            |_| {},
            None,
        )
        .map_err(|_| VoiceError::Device)
}
