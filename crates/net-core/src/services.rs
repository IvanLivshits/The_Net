use std::{io, path::Path};

use crate::{
    error::{Error, Result},
    fs,
};

const HEADER: &str = "thenet-services v1";
const ON: &str = "public: on";
const OFF: &str = "public: off";
const LIMIT: u64 = 256;

/// The choice of the person for this device: use the public relays and the public lookup
/// service, or not.
///
/// Another party runs these servers, so a device uses them only after the person said yes.
/// The choice is stored in a small text file next to the node key. The file is not a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicServices {
    /// The device uses the public relays and the public lookup service.
    On,
    /// The device contacts no server of another party.
    Off,
}

impl PublicServices {
    /// Reads the choice from its file. A file that does not exist is `None`: nobody asked
    /// the person yet.
    ///
    /// A file with any other content is an [`Error::ServicesFile`]. It is never read as a
    /// choice.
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
        let (header, choice, rest) = (lines.next(), lines.next(), lines.next());
        match (header, choice, rest) {
            (Some(HEADER), Some(ON), None) => Ok(Some(Self::On)),
            (Some(HEADER), Some(OFF), None) => Ok(Some(Self::Off)),
            _ => Err(damaged(path)),
        }
    }

    /// Writes the choice to its file and replaces an older choice.
    pub fn store(self, path: &Path) -> Result<()> {
        let line = match self {
            Self::On => ON,
            Self::Off => OFF,
        };
        let text = format!("{HEADER}\n{line}\n");
        let failed = |source| Error::WriteFile {
            path: path.to_path_buf(),
            source,
        };
        let tmp = fs::stage(path, text.as_bytes()).map_err(failed)?;
        fs::promote(&tmp, path).map_err(failed)
    }

    /// Returns `true` for [`PublicServices::On`].
    pub fn is_on(self) -> bool {
        self == Self::On
    }

    /// What a person must know before they answer: who runs the servers, what the servers
    /// see and what they cannot see.
    pub fn notice() -> PublicServicesNotice {
        NOTICE
    }

    /// One sentence that says what a choice means for this device. `None` is a device whose
    /// person did not answer yet.
    pub fn explain(choice: Option<Self>) -> &'static str {
        match choice {
            Some(Self::On) => "This device uses the public relays.",
            Some(Self::Off) | None => "No relay: your devices cannot reach each other.",
        }
    }
}

/// What a person is told about the public relays and the public lookup service.
///
/// Each field is plain text for the person. No text names a command or a button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicServicesNotice {
    /// Who runs the servers.
    pub operator: &'static str,
    /// What the servers see, one sentence for each thing.
    pub sees: &'static [&'static str],
    /// What the servers cannot see, one sentence for each thing.
    pub cannot_see: &'static [&'static str],
    /// What the device can do without the servers.
    pub without: &'static str,
}

const NOTICE: PublicServicesNotice = PublicServicesNotice {
    operator: "The public relays and the lookup service belong to n0, another party. \
               Your devices use them to find and to reach each other.",
    sees: &[
        "The internet address of this device, and the times when it is online.",
        "The key of this device.",
        "Which of your devices talk to each other, and when.",
        "The size of each packet that a relay passes on.",
        "Anyone who knows the key of this device can ask which relay it uses.",
    ],
    cannot_see: &[
        "The content. Your devices encrypt it from end to end.",
        "Who you are. The identity of the person does not go to these servers.",
        "The names of your devices.",
    ],
    without: "Without these servers your devices cannot reach each other. \
              A relay of your own is not possible yet.",
};

fn damaged(path: &Path) -> Error {
    Error::ServicesFile {
        path: path.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use std::fs::write;

    use super::PublicServices;
    use crate::{error::Error, fs::testing::TempDir};

    #[test]
    fn a_missing_file_is_no_answer() {
        let dir = TempDir::new("services-missing");

        assert_eq!(
            PublicServices::load(&dir.file("node.services")).unwrap(),
            None
        );
    }

    #[test]
    fn each_choice_comes_back_from_its_file() {
        let dir = TempDir::new("services-round-trip");
        let path = dir.file("node.services");

        for choice in [PublicServices::On, PublicServices::Off, PublicServices::On] {
            choice.store(&path).unwrap();
            assert_eq!(PublicServices::load(&path).unwrap(), Some(choice));
        }
    }

    #[test]
    fn the_file_is_two_lines_of_text() {
        let dir = TempDir::new("services-text");
        let path = dir.file("node.services");

        PublicServices::On.store(&path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "thenet-services v1\npublic: on\n"
        );
        PublicServices::Off.store(&path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "thenet-services v1\npublic: off\n"
        );
    }

    #[test]
    fn a_damaged_file_is_an_error_and_never_a_choice() {
        let dir = TempDir::new("services-damaged");
        let path = dir.file("node.services");
        let long = "x".repeat(300);

        for text in [
            "",
            "public: on\n",
            "thenet-services v1\n",
            "thenet-services v2\npublic: on\n",
            "thenet-services v1\npublic: yes\n",
            "thenet-services v1\npublic: on\npublic: off\n",
            "thenet-services v1\n\npublic: on\n",
            " thenet-services v1\npublic: on\n",
            long.as_str(),
        ] {
            write(&path, text).unwrap();
            assert!(
                matches!(PublicServices::load(&path), Err(Error::ServicesFile { path: found }) if found == path),
                "{text:?}"
            );
        }
        write(&path, [0xff, 0xfe]).unwrap();
        assert!(matches!(
            PublicServices::load(&path),
            Err(Error::ServicesFile { .. })
        ));
    }

    #[test]
    fn a_directory_in_the_place_of_the_file_is_an_error() {
        let dir = TempDir::new("services-directory");
        let path = dir.file("node.services");
        std::fs::create_dir(&path).unwrap();

        assert!(matches!(
            PublicServices::load(&path),
            Err(Error::ReadFile { .. } | Error::ServicesFile { .. })
        ));
    }

    #[test]
    fn the_notice_says_who_runs_the_servers_and_what_they_see() {
        let notice = PublicServices::notice();

        assert!(notice.operator.contains("n0"));
        assert!(notice.sees.iter().any(|line| line.contains("address")));
        assert!(notice.sees.iter().any(|line| line.contains("key")));
        assert!(
            notice
                .cannot_see
                .iter()
                .any(|line| line.contains("content"))
        );
        assert!(notice.cannot_see.iter().any(|line| line.contains("names")));
    }

    #[test]
    fn no_text_for_the_person_names_a_command() {
        let notice = PublicServices::notice();
        let mut texts = vec![notice.operator, notice.without];
        texts.extend(notice.sees);
        texts.extend(notice.cannot_see);
        texts.push(PublicServices::explain(None));
        texts.push(PublicServices::explain(Some(PublicServices::On)));
        texts.push(PublicServices::explain(Some(PublicServices::Off)));

        for text in texts {
            assert!(!text.split_whitespace().any(|word| word == "net"), "{text}");
            assert!(!text.contains('`'), "{text}");
            assert!(text.ends_with('.'), "{text}");
        }
    }

    #[test]
    fn no_answer_reads_as_off() {
        assert_eq!(
            PublicServices::explain(None),
            PublicServices::explain(Some(PublicServices::Off))
        );
        assert_ne!(
            PublicServices::explain(Some(PublicServices::On)),
            PublicServices::explain(Some(PublicServices::Off))
        );
    }
}
