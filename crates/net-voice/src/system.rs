use std::{
    str::FromStr,
    sync::mpsc::{Receiver, Sender, channel},
    thread::{self, JoinHandle},
    time::Duration,
};

use cpal::{
    BufferSize, Device, DeviceId, ErrorKind, FromSample, I24, Sample, SampleFormat, SizedSample,
    StreamConfig, SupportedBufferSize, SupportedStreamConfig, U24,
    traits::{DeviceTrait, HostTrait, StreamTrait},
};
use rtrb::{Consumer, Producer};

use crate::{Chosen, DeviceList, Devices, Lost, Missing, RATE, SoundDevice, Stream, VoiceError};

const DEVICE_FRAMES: u32 = 256;
const OPEN_LIMIT: Duration = Duration::from_secs(10);

/// The default microphone and the default speaker of the system.
#[derive(Debug, Clone, Copy, Default)]
pub struct System;

struct Running {
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
    opened: Opened,
}

#[derive(Debug, Clone, Copy)]
struct Opened {
    rates: (u32, u32),
    missing: Missing,
}

impl Stream for Running {
    fn rates(&self) -> (u32, u32) {
        self.opened.rates
    }

    fn missing(&self) -> Missing {
        self.opened.missing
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

fn named(device: &Device) -> Option<SoundDevice> {
    let id = device.id().ok()?.to_string();
    let name = device.description().ok()?.name().to_string();
    Some(SoundDevice { id, name })
}

impl Devices for System {
    fn list(&self) -> DeviceList {
        let host = cpal::default_host();
        let microphones = host.input_devices().ok();
        let speakers = host.output_devices().ok();
        DeviceList {
            microphones: microphones
                .into_iter()
                .flatten()
                .filter_map(|device| named(&device))
                .collect(),
            speakers: speakers
                .into_iter()
                .flatten()
                .filter_map(|device| named(&device))
                .collect(),
        }
    }

    fn open(
        &self,
        chosen: &Chosen,
        captured: Option<Producer<f32>>,
        played: Option<Consumer<f32>>,
        lost: Lost,
    ) -> Result<Box<dyn Stream>, VoiceError> {
        let (stop, stopped) = channel::<()>();
        let (ready, opened) = channel();
        let chosen = chosen.clone();
        let thread = thread::Builder::new()
            .name("net-voice-devices".into())
            .spawn(move || hold(&chosen, (captured, played), lost, &ready, &stopped))
            .map_err(|_| VoiceError::Start)?;
        let mut running = Running {
            stop: Some(stop),
            thread: Some(thread),
            opened: Opened {
                rates: (RATE, RATE),
                missing: Missing::default(),
            },
        };
        running.opened = opened
            .recv_timeout(OPEN_LIMIT)
            .map_err(|_| VoiceError::Device)??;
        Ok(Box::new(running))
    }
}

type Wires = (Option<Producer<f32>>, Option<Consumer<f32>>);

fn hold(
    chosen: &Chosen,
    wires: Wires,
    lost: Lost,
    ready: &Sender<Result<Opened, VoiceError>>,
    stopped: &Receiver<()>,
) {
    match open(chosen, wires, lost) {
        Ok((streams, opened)) => {
            let _ = ready.send(Ok(opened));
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

type Streams = (Option<cpal::Stream>, Option<cpal::Stream>);

fn chosen_device(host: &cpal::Host, id: Option<&String>) -> Option<Device> {
    host.device_by_id(&DeviceId::from_str(id?).ok()?)
}

fn listen(
    host: &cpal::Host,
    chosen: Option<&String>,
    captured: Producer<f32>,
    lost: Lost,
) -> (Result<(cpal::Stream, u32), VoiceError>, bool) {
    let found = chosen_device(host, chosen).filter(|device| device.default_input_config().is_ok());
    let missing = chosen.is_some() && found.is_none();
    let opened = (|| {
        let microphone = found
            .or_else(|| host.default_input_device())
            .ok_or(VoiceError::Device)?;
        let heard = microphone
            .default_input_config()
            .map_err(|_| VoiceError::Device)?;
        let stream = capture(&microphone, &heard, captured, lost)?;
        stream.play().map_err(|_| VoiceError::Device)?;
        Ok((stream, heard.sample_rate()))
    })();
    (opened, missing)
}

fn sound(
    host: &cpal::Host,
    chosen: Option<&String>,
    played: Consumer<f32>,
    lost: Lost,
) -> Result<(cpal::Stream, u32, bool), VoiceError> {
    let found = chosen_device(host, chosen).filter(|device| device.default_output_config().is_ok());
    let missing = chosen.is_some() && found.is_none();
    let speaker = found
        .or_else(|| host.default_output_device())
        .ok_or(VoiceError::NoSpeaker)?;
    let said = speaker
        .default_output_config()
        .map_err(|_| VoiceError::Device)?;
    let stream = playback(&speaker, &said, played, lost)?;
    stream.play().map_err(|_| VoiceError::Device)?;
    Ok((stream, said.sample_rate(), missing))
}

fn open(
    chosen: &Chosen,
    (captured, played): Wires,
    lost: Lost,
) -> Result<(Streams, Opened), VoiceError> {
    let host = cpal::default_host();
    let mut missing = Missing::default();
    let (playback, said) = match played {
        Some(played) => {
            let (stream, rate, absent) =
                sound(&host, chosen.speaker.as_ref(), played, lost.clone())?;
            missing.speaker = absent;
            (Some(stream), rate)
        }
        None => (None, RATE),
    };
    let (capture, heard) = match captured {
        Some(captured) => {
            let (opened, absent) =
                listen(&host, chosen.microphone.as_ref(), captured, lost.clone());
            missing.microphone = absent;
            match opened {
                Ok((stream, rate)) => (Some(stream), rate),
                Err(_) => {
                    lost.report_microphone();
                    (None, said)
                }
            }
        }
        None => (None, said),
    };
    let rates = (heard, said);
    Ok(((capture, playback), Opened { rates, missing }))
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
