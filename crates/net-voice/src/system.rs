use std::{
    sync::mpsc::{Receiver, Sender, channel},
    thread::{self, JoinHandle},
    time::Duration,
};

use cpal::{
    BufferSize, Device, ErrorKind, FromSample, I24, Sample, SampleFormat, SizedSample,
    StreamConfig, SupportedBufferSize, SupportedStreamConfig, U24,
    traits::{DeviceTrait, HostTrait, StreamTrait},
};
use rtrb::{Consumer, Producer};

use crate::{Devices, Lost, Stream, VoiceError};

const DEVICE_FRAMES: u32 = 256;
const OPEN_LIMIT: Duration = Duration::from_secs(10);

/// The default microphone and the default speaker of the system.
#[derive(Debug, Clone, Copy, Default)]
pub struct System;

struct Running {
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
    rates: (u32, u32),
}

impl Stream for Running {
    fn rates(&self) -> (u32, u32) {
        self.rates
    }
}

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
        lost: Lost,
    ) -> Result<Box<dyn Stream>, VoiceError> {
        let (stop, stopped) = channel::<()>();
        let (ready, opened) = channel();
        let thread = thread::Builder::new()
            .name("net-voice-devices".into())
            .spawn(move || hold(captured, played, lost, &ready, &stopped))
            .map_err(|_| VoiceError::Start)?;
        let mut running = Running {
            stop: Some(stop),
            thread: Some(thread),
            rates: (0, 0),
        };
        running.rates = opened
            .recv_timeout(OPEN_LIMIT)
            .map_err(|_| VoiceError::Device)??;
        Ok(Box::new(running))
    }
}

fn hold(
    captured: Producer<f32>,
    played: Consumer<f32>,
    lost: Lost,
    ready: &Sender<Result<(u32, u32), VoiceError>>,
    stopped: &Receiver<()>,
) {
    match open(captured, played, lost) {
        Ok((streams, rates)) => {
            let _ = ready.send(Ok(rates));
            let _ = stopped.recv();
            drop(streams);
        }
        Err(error) => {
            let _ = ready.send(Err(error));
        }
    }
}

fn config(supported: &SupportedStreamConfig) -> StreamConfig {
    let buffer_size = match supported.buffer_size() {
        SupportedBufferSize::Range { min, max } if (*min..=*max).contains(&DEVICE_FRAMES) => {
            BufferSize::Fixed(DEVICE_FRAMES)
        }
        _ => BufferSize::Default,
    };
    StreamConfig {
        channels: supported.channels(),
        sample_rate: supported.sample_rate(),
        buffer_size,
    }
}

fn is_the_end(error: &cpal::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::DeviceNotAvailable | ErrorKind::StreamInvalidated | ErrorKind::HostUnavailable
    )
}

fn gone(lost: Lost) -> impl FnMut(cpal::Error) + Send + 'static {
    move |error| {
        if is_the_end(&error) {
            lost.report();
        }
    }
}

fn failed(lost: Lost) -> impl FnMut(cpal::Error) + Send + 'static {
    move |error| {
        if is_the_end(&error) {
            lost.report_microphone();
        }
    }
}

type Streams = (Option<cpal::Stream>, cpal::Stream);

fn listen(
    host: &cpal::Host,
    captured: Producer<f32>,
    lost: Lost,
) -> Result<(cpal::Stream, u32), VoiceError> {
    let microphone = host.default_input_device().ok_or(VoiceError::Device)?;
    let heard = microphone
        .default_input_config()
        .map_err(|_| VoiceError::Device)?;
    let stream = capture(&microphone, &heard, captured, lost)?;
    stream.play().map_err(|_| VoiceError::Device)?;
    Ok((stream, heard.sample_rate()))
}

fn open(
    captured: Producer<f32>,
    played: Consumer<f32>,
    lost: Lost,
) -> Result<(Streams, (u32, u32)), VoiceError> {
    let host = cpal::default_host();
    let speaker = host.default_output_device().ok_or(VoiceError::NoSpeaker)?;
    let said = speaker
        .default_output_config()
        .map_err(|_| VoiceError::Device)?;
    let (capture, heard) = match listen(&host, captured, lost.clone()) {
        Ok((stream, rate)) => (Some(stream), rate),
        Err(_) => {
            lost.report_microphone();
            (None, said.sample_rate())
        }
    };
    let playback = playback(&speaker, &said, played, lost)?;
    playback.play().map_err(|_| VoiceError::Device)?;
    Ok(((capture, playback), (heard, said.sample_rate())))
}

fn capture(
    microphone: &Device,
    supported: &SupportedStreamConfig,
    captured: Producer<f32>,
    lost: Lost,
) -> Result<cpal::Stream, VoiceError> {
    let config = config(supported);
    match supported.sample_format() {
        SampleFormat::F32 => input::<f32>(microphone, config, captured, lost),
        SampleFormat::F64 => input::<f64>(microphone, config, captured, lost),
        SampleFormat::I8 => input::<i8>(microphone, config, captured, lost),
        SampleFormat::I16 => input::<i16>(microphone, config, captured, lost),
        SampleFormat::I24 => input::<I24>(microphone, config, captured, lost),
        SampleFormat::I32 => input::<i32>(microphone, config, captured, lost),
        SampleFormat::I64 => input::<i64>(microphone, config, captured, lost),
        SampleFormat::U8 => input::<u8>(microphone, config, captured, lost),
        SampleFormat::U16 => input::<u16>(microphone, config, captured, lost),
        SampleFormat::U24 => input::<U24>(microphone, config, captured, lost),
        SampleFormat::U32 => input::<u32>(microphone, config, captured, lost),
        SampleFormat::U64 => input::<u64>(microphone, config, captured, lost),
        _ => Err(VoiceError::Device),
    }
}

fn input<T>(
    microphone: &Device,
    config: StreamConfig,
    mut captured: Producer<f32>,
    lost: Lost,
) -> Result<cpal::Stream, VoiceError>
where
    T: SizedSample,
    f32: FromSample<T>,
{
    let step = usize::from(config.channels).max(1);
    microphone
        .build_input_stream(
            config,
            move |samples: &[T], _: &cpal::InputCallbackInfo| {
                for sample in samples.iter().step_by(step) {
                    let _ = captured.push(f32::from_sample(*sample));
                }
            },
            failed(lost),
            None,
        )
        .map_err(|_| VoiceError::Device)
}

fn playback(
    speaker: &Device,
    supported: &SupportedStreamConfig,
    played: Consumer<f32>,
    lost: Lost,
) -> Result<cpal::Stream, VoiceError> {
    let config = config(supported);
    match supported.sample_format() {
        SampleFormat::F32 => output::<f32>(speaker, config, played, lost),
        SampleFormat::F64 => output::<f64>(speaker, config, played, lost),
        SampleFormat::I8 => output::<i8>(speaker, config, played, lost),
        SampleFormat::I16 => output::<i16>(speaker, config, played, lost),
        SampleFormat::I24 => output::<I24>(speaker, config, played, lost),
        SampleFormat::I32 => output::<i32>(speaker, config, played, lost),
        SampleFormat::I64 => output::<i64>(speaker, config, played, lost),
        SampleFormat::U8 => output::<u8>(speaker, config, played, lost),
        SampleFormat::U16 => output::<u16>(speaker, config, played, lost),
        SampleFormat::U24 => output::<U24>(speaker, config, played, lost),
        SampleFormat::U32 => output::<u32>(speaker, config, played, lost),
        SampleFormat::U64 => output::<u64>(speaker, config, played, lost),
        _ => Err(VoiceError::Device),
    }
}

fn output<T>(
    speaker: &Device,
    config: StreamConfig,
    mut played: Consumer<f32>,
    lost: Lost,
) -> Result<cpal::Stream, VoiceError>
where
    T: SizedSample + FromSample<f32>,
{
    let step = usize::from(config.channels).max(1);
    speaker
        .build_output_stream(
            config,
            move |samples: &mut [T], _: &cpal::OutputCallbackInfo| {
                for frame in samples.chunks_mut(step) {
                    frame.fill(T::from_sample(played.pop().unwrap_or(0.0)));
                }
            },
            gone(lost),
            None,
        )
        .map_err(|_| VoiceError::Device)
}
