use std::{io, path::Path};

use crate::{
    error::{Error, Result},
    fs,
};

const HEADER: &str = "thenet-models v1";
const ALLOWED: &str = "download: allowed";
const LIMIT: u64 = 256;

/// The answer of the person for this device: the app may fetch a model from its host.
///
/// Another party runs that host, so the app fetches a file only after the person said yes.
/// The answer is stored in a small text file next to the node key, and the person is asked
/// one time. The file is not a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelDownloads {
    /// The person agreed to the download of a model.
    Allowed,
}

impl ModelDownloads {
    /// Reads the answer from its file. A file that does not exist is `None`: nobody asked
    /// the person yet.
    ///
    /// A file with any other content is an [`Error::ModelDownloadsFile`]. It is never read
    /// as an answer.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match fs::read_limited(path, LIMIT) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                return Err(damaged(path));
            }
            Err(source) => {
                return Err(Error::ReadFile {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| damaged(path))?;
        let mut lines = text.lines();
        match (lines.next(), lines.next(), lines.next()) {
            (Some(HEADER), Some(ALLOWED), None) => Ok(Some(Self::Allowed)),
            _ => Err(damaged(path)),
        }
    }

    /// Writes the answer to its file.
    pub fn store(self, path: &Path) -> Result<()> {
        let text = format!("{HEADER}\n{ALLOWED}\n");
        let failed = |source| Error::WriteFile {
            path: path.to_path_buf(),
            source,
        };
        let tmp = fs::stage(path, text.as_bytes()).map_err(failed)?;
        fs::promote(&tmp, path).map_err(failed)
    }

    /// What a person must know before they answer: where the file comes from, what the
    /// hosts see and what happens after the download.
    pub fn notice() -> ModelDownloadsNotice {
        NOTICE
    }
}

/// What a person is told before the first download of a model.
///
/// Each field is plain text for the person. No text names a command or a button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelDownloadsNotice {
    /// Where the file comes from.
    pub source: &'static str,
    /// The hosts that the app contacts.
    pub hosts: &'static [&'static str],
    /// What the hosts see, one sentence for each thing.
    pub sees: &'static [&'static str],
    /// What the hosts do not get, one sentence for each thing.
    pub cannot_see: &'static [&'static str],
    /// What happens after the download.
    pub after: &'static str,
    /// How long the answer holds.
    pub asked_once: &'static str,
}

const NOTICE: ModelDownloadsNotice = ModelDownloadsNotice {
    source: "The file of a model comes from Hugging Face, another party. \
             Its site passes the download on to its file network.",
    hosts: &["huggingface.co", "cdn.hf.co"],
    sees: &[
        "The internet address of this machine.",
        "Which file this machine fetches, and when.",
    ],
    cannot_see: &[
        "Who you are. The app sends no key, no name and no identity.",
        "What you ask the model. A request never leaves this machine.",
    ],
    after: "After the download the model works without any network.",
    asked_once: "The answer is stored on this device. The app asks one time.",
};

fn damaged(path: &Path) -> Error {
    Error::ModelDownloadsFile {
        path: path.to_path_buf(),
    }
}
