use rubato::{
    Async, FixedAsync, Resampler, SincInterpolationParameters, SincInterpolationType,
    WindowFunction, audioadapter_buffers::direct::InterleavedSlice,
};

use crate::VoiceError;

const SINC: usize = 64;

pub(crate) struct Rate {
    inner: Option<Async<f32>>,
    chunk: usize,
    made: Vec<f32>,
}

impl Rate {
    pub(crate) fn to_frames(from: u32, to: u32, frame: usize) -> Result<Self, VoiceError> {
        Self::new(from, to, frame, FixedAsync::Output)
    }

    pub(crate) fn from_frames(from: u32, to: u32, frame: usize) -> Result<Self, VoiceError> {
        Self::new(from, to, frame, FixedAsync::Input)
    }

    fn new(from: u32, to: u32, chunk: usize, fixed: FixedAsync) -> Result<Self, VoiceError> {
        if from == to {
            return Ok(Self {
                inner: None,
                chunk,
                made: Vec::new(),
            });
        }
        if from == 0 || to == 0 {
            return Err(VoiceError::Device);
        }
        let parameters = SincInterpolationParameters::new(SINC, WindowFunction::BlackmanHarris2)
            .interpolation(SincInterpolationType::Linear);
        let ratio = f64::from(to) / f64::from(from);
        let inner = Async::<f32>::new_sinc(ratio, 1.0, &parameters, chunk, 1, fixed)
            .map_err(|_| VoiceError::Start)?;
        let made = vec![0.0; inner.output_frames_max()];
        Ok(Self {
            inner: Some(inner),
            chunk,
            made,
        })
    }

    pub(crate) fn needs(&self) -> usize {
        self.inner
            .as_ref()
            .map_or(self.chunk, Resampler::input_frames_next)
    }

    #[cfg(test)]
    pub(crate) fn delay(&self) -> usize {
        self.inner.as_ref().map_or(0, Resampler::output_delay)
    }

    pub(crate) fn run<'a>(&'a mut self, samples: &'a [f32]) -> &'a [f32] {
        let Some(inner) = &mut self.inner else {
            return samples;
        };
        let room = self.made.len();
        let (Ok(input), Ok(mut output)) = (
            InterleavedSlice::new(samples, 1, samples.len()),
            InterleavedSlice::new_mut(&mut self.made, 1, room),
        ) else {
            return &[];
        };
        let written = match inner.process_into_buffer(&input, &mut output, None) {
            Ok((_, written)) => written,
            Err(_) => 0,
        };
        self.made.get(..written).unwrap_or(&[])
    }
}
