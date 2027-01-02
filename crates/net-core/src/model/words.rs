use std::time::Duration;

use super::Model;

const MB: u64 = 1_000_000;
const GB: u64 = 1_000_000_000;

/// Something that the screen of the assistant says about a model. The core has the
/// sentence, and the app only shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelNote {
    /// The program with the engine stopped while a model was loaded.
    EngineStopped,
    /// The program with the engine is not in this build of the app.
    EngineMissing,
    /// The processor of the machine cannot run the engine.
    ProcessorTooOld,
    /// The host or the network ended the download before the last byte.
    DownloadCut,
    /// The host refused the download or answered with something that is not the file.
    HostRefused,
    /// The download is paused.
    Paused,
    /// The model was deleted from this machine.
    Deleted,
    /// The engine could not load the file of the model.
    EngineFailed,
    /// The engine could not answer a request.
    RequestRefused,
    /// The file of the model is not on this machine.
    NotThere,
    /// The download is complete, and the app compares the file with the list.
    Checking,
}

impl ModelNote {
    /// One sentence for the person. It names no command and no button.
    pub fn explain(self) -> &'static str {
        match self {
            Self::EngineStopped => "The model stopped. The rest of the app goes on.",
            Self::EngineMissing => "This build of the app has no program that runs a model.",
            Self::ProcessorTooOld => {
                "The processor of this machine is too old to run a model: it has no AVX2."
            }
            Self::DownloadCut => {
                "The connection ended before the file was complete. \
                 The part that arrived is kept, and the download can go on from it."
            }
            Self::HostRefused => "The host did not give the file. Nothing was stored.",
            Self::Paused => "The download is paused. The part that arrived is kept.",
            Self::Deleted => "The model was deleted from this machine.",
            Self::EngineFailed => "The engine could not load the model.",
            Self::RequestRefused => {
                "The model could not answer this request. A request can be too long."
            }
            Self::NotThere => "The file of the model is not on this machine.",
            Self::Checking => "The app checks that the file is the file of its list.",
        }
    }
}

impl Model {
    /// The request that the trial field holds before the person writes one.
    pub const TRIAL_REQUEST: &'static str = "Say in two sentences why the sky is blue.";

    /// One line for the person: the size of the file and the memory that the model needs.
    pub fn size_line(&self) -> String {
        format!(
            "File: {}. Memory: about {}.",
            amount(self.bytes),
            amount(self.memory)
        )
    }
}

/// How far a download is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelProgress {
    /// The bytes that are on this machine.
    pub fetched: u64,
    /// The size of the whole file in bytes.
    pub total: u64,
    /// The bytes that arrived in the last second.
    pub per_second: u64,
}

impl ModelProgress {
    /// The part of the file that is on this machine, from 0 to 100.
    pub fn percent(&self) -> u8 {
        let percent = if self.total == 0 {
            0
        } else {
            u128::from(self.fetched.min(self.total)) * 100 / u128::from(self.total)
        };
        u8::try_from(percent).unwrap_or(100)
    }

    /// One line for the person: the bytes, the percent and the speed.
    pub fn line(&self) -> String {
        format!("{}, {} per second", self.kept(), amount(self.per_second))
    }

    /// One line for the person about a download that does not run: the bytes and the
    /// percent.
    pub fn kept(&self) -> String {
        format!(
            "{} of {}, {} %",
            amount(self.fetched),
            amount(self.total),
            self.percent()
        )
    }
}

/// The three numbers of a trial answer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrialNumbers {
    /// The time that the engine needed to load the model.
    pub load: Duration,
    /// The memory in bytes that the program with the engine holds.
    pub memory: u64,
    /// The tokens of the answer for each second.
    pub tokens_per_second: f64,
}

impl TrialNumbers {
    /// The label of the load time.
    pub const LOAD: &'static str = "Load time";
    /// The label of the memory.
    pub const MEMORY: &'static str = "Memory of the engine";
    /// The label of the speed.
    pub const SPEED: &'static str = "Speed";

    /// The three numbers as a label and a value for each.
    pub fn lines(&self) -> [(&'static str, String); 3] {
        [
            (Self::LOAD, format!("{:.1} s", self.load.as_secs_f64())),
            (Self::MEMORY, amount(self.memory)),
            (
                Self::SPEED,
                format!("{:.1} tokens per second", self.tokens_per_second),
            ),
        ]
    }
}

pub(crate) fn amount(bytes: u64) -> String {
    if bytes >= GB {
        format!("{}.{} GB", bytes / GB, bytes % GB / (GB / 10))
    } else if bytes >= MB {
        format!("{} MB", bytes / MB)
    } else {
        format!("{} kB", bytes / 1000)
    }
}
