use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, UNIX_EPOCH},
};

use sha2::{Digest, Sha256};

use crate::{
    error::{Error, Result},
    fs,
    locations::Locations,
};

mod consent;
mod list;
mod words;

pub(crate) use words::amount;

pub use consent::{ModelDownloads, ModelDownloadsNotice};
pub use words::{ModelNote, ModelProgress, TrialNumbers};

pub(crate) const MODELS: &str = "models";

const MODELS_DIR: &str = "NET_MODELS_DIR";
const DIR: &str = ".thenet-models";
const PART: &str = "part";
const CHECKED: &str = "checked";
const CHECKED_HEADER: &str = "thenet-model v1";
const CHECKED_LIMIT: u64 = 256;
const BLOCK: usize = 1 << 20;
const GIB: u64 = 1 << 30;

/// One model that the app can fetch and run on this machine.
///
/// The app loads only a file of its built-in list, and only after the file gave the
/// SHA-256 of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Model {
    /// A short name that the app uses for this model. It never changes.
    pub id: String,
    /// The name for the person.
    pub name: String,
    /// The name of the file in the directory of the models.
    pub file: String,
    /// The size of the file in bytes.
    pub bytes: u64,
    /// The memory in bytes that the engine holds with this model, as an estimate.
    pub memory: u64,
    /// The smallest memory of a machine that this model is recommended for, in bytes.
    pub from_memory: u64,
    /// The licence of the model.
    pub licence: String,
    /// One line for the person: what the model is good for.
    pub good_for: String,
    /// The address of the file.
    pub url: String,
    /// The SHA-256 of the file, in small hexadecimal letters.
    pub sha256: String,
    /// The text that follows the request in the trial. It turns the thinking of the model
    /// off, in the way that the card of the model gives.
    pub after_request: String,
}

/// How a model fits a machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelFit {
    /// The largest model that this machine runs with ease.
    Recommended,
    /// The machine runs the model.
    Fits,
    /// The model needs more than half of the memory of the machine.
    TooLarge,
}

impl ModelFit {
    /// One short text for the person. A model that only fits has none.
    pub fn explain(self) -> Option<&'static str> {
        match self {
            Self::Recommended => Some("Recommended for this machine."),
            Self::Fits => None,
            Self::TooLarge => Some("Too large for this machine. It can be very slow."),
        }
    }
}

/// What the app sees of this machine: its memory and its processor cores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Machine {
    /// The memory of the machine in bytes.
    pub memory: u64,
    /// The processor cores of the machine.
    pub cores: usize,
}

impl Machine {
    /// One line for the person.
    pub fn line(&self) -> String {
        let memory = (self.memory + GIB / 2) / GIB;
        let cores = match self.cores {
            1 => "1 processor core".to_string(),
            cores => format!("{cores} processor cores"),
        };
        format!("This machine has {memory} GB of memory and {cores}.")
    }

    /// The threads that the engine may use: half of the cores, and at least one. The other
    /// half stays for the rest of the machine, so a call keeps its sound while a model
    /// answers.
    pub fn engine_threads(&self) -> usize {
        (self.cores / 2).max(1)
    }
}

/// The models that the app knows. The list is part of the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelList {
    models: Vec<Model>,
}

impl ModelList {
    /// The list of the app.
    pub fn built_in() -> Self {
        Self {
            models: list::built_in(),
        }
    }

    /// A list for a test. It exists only in a debug build.
    #[cfg(debug_assertions)]
    pub fn of(models: Vec<Model>) -> Self {
        Self { models }
    }

    /// The models, the smallest first.
    pub fn models(&self) -> &[Model] {
        &self.models
    }

    /// The model with this short name. A name that is not in the list is an
    /// [`Error::ModelNotListed`].
    pub fn find(&self, id: &str) -> Result<&Model> {
        self.models
            .iter()
            .find(|model| model.id == id)
            .ok_or_else(|| Error::ModelNotListed { id: id.to_string() })
    }

    /// How each model fits the machine, in the order of the list. One model at most is
    /// recommended: the largest one that is made for a machine of this memory.
    pub fn fits(&self, machine: &Machine) -> Vec<ModelFit> {
        let recommended = self
            .models
            .iter()
            .rposition(|model| model.from_memory <= machine.memory && !too_large(model, machine));
        self.models
            .iter()
            .enumerate()
            .map(|(place, model)| {
                if too_large(model, machine) {
                    ModelFit::TooLarge
                } else if Some(place) == recommended {
                    ModelFit::Recommended
                } else {
                    ModelFit::Fits
                }
            })
            .collect()
    }
}

fn too_large(model: &Model, machine: &Machine) -> bool {
    model.memory > machine.memory / 2
}

impl Model {
    /// The file of the model in a directory of models.
    pub fn path(&self, dir: &Path) -> PathBuf {
        dir.join(&self.file)
    }

    /// The file that a download of this model grows in.
    pub fn part(&self, dir: &Path) -> PathBuf {
        dir.join(format!("{}.{PART}", self.file))
    }

    fn checked_file(&self, dir: &Path) -> PathBuf {
        dir.join(format!("{}.{CHECKED}", self.file))
    }

    /// Says if the file of the model is in the directory and is the file of the list.
    ///
    /// The first call after a download reads the whole file. Later calls read a small note
    /// that the check left, and read the whole file again only when its size or its time
    /// changed. A file with another SHA-256 is deleted, and the result is an
    /// [`Error::ModelHashMismatch`]. The call reads a large file: do not make it on an
    /// async thread.
    pub fn is_there(&self, dir: &Path) -> Result<bool> {
        let path = self.path(dir);
        let Some(seen) = seen(&path)? else {
            return Ok(false);
        };
        if self.note_of(dir) == Some(seen) {
            return Ok(true);
        }
        self.check(&path, dir)?;
        Ok(true)
    }

    /// Takes a finished download: checks the SHA-256 of the part file and gives it the
    /// name of the model. A file with another SHA-256 is deleted, and the result is an
    /// [`Error::ModelHashMismatch`]. The call reads a large file: do not make it on an
    /// async thread.
    pub fn accept(&self, dir: &Path) -> Result<()> {
        let part = self.part(dir);
        if let Err(error) = self.matches(&part) {
            let _ = fs::remove_if_present(&part);
            return Err(error);
        }
        let path = self.path(dir);
        std::fs::rename(&part, &path).map_err(|source| Error::WriteFile {
            path: path.clone(),
            source,
        })?;
        self.leave_note(&path, dir)
    }

    /// Deletes the file of the model, a download that did not finish and the note of the
    /// check.
    pub fn delete(&self, dir: &Path) -> Result<()> {
        for path in [self.path(dir), self.part(dir), self.checked_file(dir)] {
            fs::remove_if_present(&path).map_err(|source| Error::WriteFile { path, source })?;
        }
        Ok(())
    }

    /// The bytes of a download that did not finish.
    pub fn fetched(&self, dir: &Path) -> u64 {
        std::fs::metadata(self.part(dir)).map_or(0, |part| part.len())
    }

    /// Checks that the place of the models has room for the rest of the file. `free` is the
    /// free space of that place in bytes. Too little room is an [`Error::ModelNoRoom`].
    pub fn room(&self, dir: &Path, free: u64) -> Result<()> {
        let needed = self.bytes.saturating_sub(self.fetched(dir));
        if needed <= free {
            Ok(())
        } else {
            Err(Error::ModelNoRoom { needed, free })
        }
    }

    /// The request of the trial as the engine gets it: the words of the person, then the
    /// text that turns the thinking of the model off.
    pub fn trial_request(&self, request: &str) -> String {
        format!("{}{}", request.trim(), self.after_request)
    }

    fn check(&self, path: &Path, dir: &Path) -> Result<()> {
        if let Err(error) = self.matches(path) {
            let _ = self.delete(dir);
            return Err(error);
        }
        self.leave_note(path, dir)
    }

    fn matches(&self, path: &Path) -> Result<()> {
        let failed = |source| Error::ReadFile {
            path: path.to_path_buf(),
            source,
        };
        let mut file = File::open(path).map_err(failed)?;
        let mut hasher = Sha256::new();
        let mut block = vec![0_u8; BLOCK];
        loop {
            let read = file.read(&mut block).map_err(failed)?;
            let Some(bytes) = block.get(..read).filter(|bytes| !bytes.is_empty()) else {
                break;
            };
            hasher.update(bytes);
        }
        if hex(hasher.finalize().as_slice()) == self.sha256 {
            Ok(())
        } else {
            Err(Error::ModelHashMismatch {
                path: path.to_path_buf(),
            })
        }
    }

    fn leave_note(&self, path: &Path, dir: &Path) -> Result<()> {
        let Some(seen) = seen(path)? else {
            return Ok(());
        };
        let note = self.checked_file(dir);
        let failed = |source| Error::WriteFile {
            path: note.clone(),
            source,
        };
        let tmp = fs::stage(&note, self.note_bytes(seen).as_bytes()).map_err(failed)?;
        fs::promote(&tmp, &note).map_err(failed)
    }

    fn note_bytes(&self, seen: Seen) -> String {
        format!(
            "{CHECKED_HEADER}\nsha256: {}\nbytes: {}\nmodified: {}\n",
            self.sha256, seen.bytes, seen.modified
        )
    }

    fn note_of(&self, dir: &Path) -> Option<Seen> {
        let bytes = fs::read_limited(&self.checked_file(dir), CHECKED_LIMIT).ok()?;
        let text = std::str::from_utf8(&bytes).ok()?;
        let mut lines = text.lines();
        let header = lines.next()?;
        let sha256 = lines.next()?.strip_prefix("sha256: ")?;
        let bytes = lines.next()?.strip_prefix("bytes: ")?.parse().ok()?;
        let modified = lines.next()?.strip_prefix("modified: ")?.parse().ok()?;
        let whole = header == CHECKED_HEADER && sha256 == self.sha256 && lines.next().is_none();
        whole.then_some(Seen { bytes, modified })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    bytes: u64,
    modified: u128,
}

fn seen(path: &Path) -> Result<Option<Seen>> {
    let file = match std::fs::metadata(path) {
        Ok(file) if file.is_file() => file,
        Ok(_) => {
            return Err(Error::ModelFile {
                path: path.to_path_buf(),
            });
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(Error::ReadFile {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let modified = file
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .unwrap_or(Duration::ZERO);
    Ok(Some(Seen {
        bytes: file.len(),
        modified: modified.as_nanos(),
    }))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl Locations {
    /// The directory of the models. It is outside the directory of the identity.
    ///
    /// `NET_MODELS_DIR` names it. Without the variable it is `.thenet-models` in the home
    /// directory: `HOME`, then `USERPROFILE`, then the current directory.
    pub fn models_dir() -> PathBuf {
        models_dir(
            std::env::var_os(MODELS_DIR),
            std::env::var_os("HOME"),
            std::env::var_os("USERPROFILE"),
        )
    }

    /// The file that says that the person agreed to the download of a model on this
    /// device: the name of [`Locations::proof_file`] with the extension `models`.
    pub fn model_downloads_file(&self) -> PathBuf {
        self.proof_file().with_extension(MODELS)
    }

    /// Says if the person agreed to the download of a model on this device. The call reads
    /// a file: do not make it on an async thread.
    pub fn model_downloads(&self) -> Result<Option<ModelDownloads>> {
        ModelDownloads::load(&self.model_downloads_file())
    }

    /// Stores that the person agreed to the download of a model on this device.
    pub fn allow_model_downloads(&self) -> Result<()> {
        ModelDownloads::Allowed.store(&self.model_downloads_file())
    }
}

fn models_dir(
    named: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
    profile: Option<std::ffi::OsString>,
) -> PathBuf {
    named.map(PathBuf::from).unwrap_or_else(|| {
        home.or(profile)
            .map(PathBuf::from)
            .unwrap_or_else(|| ".".into())
            .join(DIR)
    })
}

#[cfg(test)]
mod tests;
