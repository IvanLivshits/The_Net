use std::{io, path::Path};

use crate::{
    error::{Error, Result},
    fs,
};

const HEADER: &str = "thenet-sound v1";
const MICROPHONE_ID: &str = "microphone-id: ";
const MICROPHONE_NAME: &str = "microphone-name: ";
const SPEAKER_ID: &str = "speaker-id: ";
const SPEAKER_NAME: &str = "speaker-name: ";
const CALL_NUMBERS: &str = "call-numbers: ";
const ON: &str = "on";
const OFF: &str = "off";
const SOUND_RING: &str = "sound-ring: ";
const SOUND_WAITING: &str = "sound-waiting: ";
const SOUND_ENDED: &str = "sound-ended: ";
const NOISE: &str = "noise-suppression: ";
const STRONG: &str = "strong";
const LIMIT: u64 = 8192;
const LONGEST: usize = 1024;

/// A sound device that the person chose: the identifier that the system gave and the name
/// that the person saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChosenDevice {
    /// The identifier of the system.
    pub id: String,
    /// The name, for showing. It is stored so that a device that is not there now still
    /// has a name.
    pub name: String,
}

impl ChosenDevice {
    /// The mark of a chosen device that the system does not give now.
    pub const NOT_THERE: &'static str = "not connected now";
}

/// Which sounds the app makes around a call on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppSounds {
    /// The ring when a friend calls. It is on until the person turns it off.
    pub ring: bool,
    /// The tone while the person calls and waits for the answer. It is on until the person
    /// turns it off.
    pub waiting: bool,
    /// The two tones when a call ends. It is off until the person turns it on.
    pub ended: bool,
}

impl Default for AppSounds {
    fn default() -> Self {
        Self {
            ring: true,
            waiting: true,
            ended: false,
        }
    }
}

/// How much of the noise of the room the microphone of a call loses before its sound goes
/// to the friend. The friend needs nothing for it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum NoiseSuppression {
    /// The sound goes out as the microphone gives it.
    Off,
    /// Steady noise goes, and the sound between the words is turned down.
    #[default]
    Light,
    /// Much more noise goes, short sounds too. No build has it yet, and the light one
    /// runs in its place.
    Strong,
}

impl NoiseSuppression {
    /// The name of the setting, for a label.
    pub const LABEL: &'static str = "Noise suppression";

    /// What the value does and what it costs, in words for the person. It names no
    /// command and no button.
    pub fn explain(self) -> &'static str {
        match self {
            Self::Off => {
                "Your friend hears everything that the microphone hears. No delay is added."
            }
            Self::Light => {
                "Takes steady noise out of your sound, as a fan or a hum, and turns the room down while you do not speak. Adds about 10 ms of delay and almost no processor work."
            }
            Self::Strong => {
                "Takes much more noise out of your sound, keyboard clicks too. Adds about 30 ms of delay and uses more of the processor."
            }
        }
    }

    /// One sentence for the person when `runs` is lighter than this value, because this
    /// one did not start. `None` when the wanted value runs.
    pub fn instead(self, runs: Self) -> Option<&'static str> {
        match (self, runs) {
            (Self::Strong, Self::Light) => {
                Some("The strong noise suppression did not start, so the light one runs.")
            }
            (Self::Strong | Self::Light, Self::Off) => Some(
                "The noise suppression did not start, so your friend hears everything that the microphone hears.",
            ),
            _ => None,
        }
    }
}

/// The microphone and the speaker that the person chose for calls on this device. `None`
/// is the default of the system. The file also holds whether the screens of a call show
/// its numbers and which sounds the app makes. A line of a sound is there only for a value
/// that is not the default, so a file of an older version reads as the defaults.
///
/// The choice is stored in a small text file next to the node key. It is not a secret, it
/// is no part of the identity, and no other device and no other person gets it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SoundChoice {
    /// The microphone.
    pub microphone: Option<ChosenDevice>,
    /// The speaker.
    pub speaker: Option<ChosenDevice>,
    /// Whether the screens of a call show its numbers. They show only words when it is
    /// `false`.
    pub call_numbers: bool,
    /// The sounds of the app.
    pub sounds: AppSounds,
    /// The noise suppression of the microphone. A file with no line for it reads as
    /// [`NoiseSuppression::Light`].
    pub suppression: NoiseSuppression,
}

fn fits(text: &str) -> bool {
    !text.is_empty() && text.len() <= LONGEST && !text.chars().any(char::is_control)
}

fn device(id: Option<&str>, name: Option<&str>) -> Option<Option<ChosenDevice>> {
    match (id, name) {
        (None, None) => Some(None),
        (Some(id), Some(name)) if fits(id) && fits(name) => Some(Some(ChosenDevice {
            id: id.to_string(),
            name: name.to_string(),
        })),
        _ => None,
    }
}

impl SoundChoice {
    /// Reads the choice from its file. A file that does not exist is the default of the
    /// system for both devices.
    ///
    /// A file with any other content is an [`Error::SoundFile`]. It is never read as a
    /// choice.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = match fs::read_limited(path, LIMIT) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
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
        if lines.next() != Some(HEADER) {
            return Err(damaged(path));
        }
        let mut found: [Option<&str>; 9] = [None; 9];
        let keys = [
            MICROPHONE_ID,
            MICROPHONE_NAME,
            SPEAKER_ID,
            SPEAKER_NAME,
            CALL_NUMBERS,
            SOUND_RING,
            SOUND_WAITING,
            SOUND_ENDED,
            NOISE,
        ];
        for line in lines {
            let place = keys
                .iter()
                .zip(found.iter_mut())
                .find_map(|(key, slot)| Some((line.strip_prefix(key)?, slot)));
            match place {
                Some((value, slot)) if slot.is_none() => *slot = Some(value),
                _ => return Err(damaged(path)),
            }
        }
        let [
            microphone_id,
            microphone_name,
            speaker_id,
            speaker_name,
            numbers,
            ring,
            waiting,
            ended,
            noise,
        ] = found;
        let suppression = match noise {
            None => NoiseSuppression::Light,
            Some(OFF) => NoiseSuppression::Off,
            Some(STRONG) => NoiseSuppression::Strong,
            Some(_) => return Err(damaged(path)),
        };
        let only = |line: Option<&str>, value: &str| line.is_none_or(|line| line == value);
        if !(only(numbers, ON) && only(ring, OFF) && only(waiting, OFF) && only(ended, ON)) {
            return Err(damaged(path));
        }
        Ok(Self {
            sounds: AppSounds {
                ring: ring.is_none(),
                waiting: waiting.is_none(),
                ended: ended.is_some(),
            },
            call_numbers: numbers.is_some(),
            suppression,
            microphone: device(microphone_id, microphone_name).ok_or_else(|| damaged(path))?,
            speaker: device(speaker_id, speaker_name).ok_or_else(|| damaged(path))?,
        })
    }

    /// Writes the choice to its file and replaces an older choice.
    ///
    /// An identifier or a name that is empty, longer than 1024 bytes or holds a control
    /// character is an [`Error::SoundFile`], and the file stays as it was.
    pub fn store(&self, path: &Path) -> Result<()> {
        let mut text = format!("{HEADER}\n");
        let lines = [
            (&self.microphone, MICROPHONE_ID, MICROPHONE_NAME),
            (&self.speaker, SPEAKER_ID, SPEAKER_NAME),
        ];
        for (chosen, id, name) in lines {
            if let Some(chosen) = chosen {
                if !fits(&chosen.id) || !fits(&chosen.name) {
                    return Err(damaged(path));
                }
                text.push_str(&format!("{id}{}\n{name}{}\n", chosen.id, chosen.name));
            }
        }
        if self.call_numbers {
            text.push_str(&format!("{CALL_NUMBERS}{ON}\n"));
        }
        for (differs, key, value) in [
            (!self.sounds.ring, SOUND_RING, OFF),
            (!self.sounds.waiting, SOUND_WAITING, OFF),
            (self.sounds.ended, SOUND_ENDED, ON),
            (self.suppression == NoiseSuppression::Off, NOISE, OFF),
            (self.suppression == NoiseSuppression::Strong, NOISE, STRONG),
        ] {
            if differs {
                text.push_str(&format!("{key}{value}\n"));
            }
        }
        let failed = |source| Error::WriteFile {
            path: path.to_path_buf(),
            source,
        };
        let tmp = fs::stage(path, text.as_bytes()).map_err(failed)?;
        fs::promote(&tmp, path).map_err(failed)
    }
}

fn damaged(path: &Path) -> Error {
    Error::SoundFile {
        path: path.to_path_buf(),
    }
}

/// The chosen sound devices that the system does not give now. The default of the system
/// runs in place of each, and the stored choice stays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SoundFallback {
    /// The chosen microphone is not there.
    Microphone,
    /// The chosen speaker is not there.
    Speaker,
    /// Neither of the two is there.
    Both,
}

impl SoundFallback {
    /// The fallback for the devices that are missing, or `None` when each one is there.
    pub fn of(microphone_missing: bool, speaker_missing: bool) -> Option<Self> {
        match (microphone_missing, speaker_missing) {
            (true, true) => Some(Self::Both),
            (true, false) => Some(Self::Microphone),
            (false, true) => Some(Self::Speaker),
            (false, false) => None,
        }
    }

    /// One sentence for the person. It names no command and no button.
    pub fn explain(&self) -> &'static str {
        match self {
            Self::Microphone => {
                "The chosen microphone is not connected, so the microphone of the system is used."
            }
            Self::Speaker => {
                "The chosen speaker is not connected, so the speaker of the system is used."
            }
            Self::Both => {
                "The chosen microphone and the chosen speaker are not connected, so those of the system are used."
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{read, write};

    use super::{AppSounds, ChosenDevice, NoiseSuppression, SoundChoice, SoundFallback};
    use crate::{error::Error, fs::testing::TempDir};

    fn chosen(id: &str, name: &str) -> Option<ChosenDevice> {
        Some(ChosenDevice {
            id: id.into(),
            name: name.into(),
        })
    }

    #[test]
    fn the_bytes_of_the_file_of_the_choice_are_pinned() {
        let dir = TempDir::new("sound-1");
        let path = dir.file("node.sound");
        let choice = SoundChoice {
            microphone: chosen("wasapi:{0.0.1}", "Headset (USB)"),
            speaker: chosen("wasapi:{0.0.0}", "Screen"),
            call_numbers: true,
            sounds: AppSounds {
                ring: false,
                waiting: false,
                ended: true,
            },
            suppression: NoiseSuppression::Off,
        };

        choice.store(&path).unwrap();

        assert_eq!(
            read(&path).unwrap(),
            b"thenet-sound v1\nmicrophone-id: wasapi:{0.0.1}\nmicrophone-name: Headset (USB)\nspeaker-id: wasapi:{0.0.0}\nspeaker-name: Screen\ncall-numbers: on\nsound-ring: off\nsound-waiting: off\nsound-ended: on\nnoise-suppression: off\n"
        );
        assert_eq!(SoundChoice::load(&path).unwrap(), choice);
    }

    #[test]
    fn a_file_with_no_line_of_the_noise_suppression_reads_as_light_and_each_other_value_has_its_line()
     {
        let dir = TempDir::new("sound-noise");
        let path = dir.file("node.sound");
        write(&path, "thenet-sound v1\ncall-numbers: on\n").unwrap();
        let old = SoundChoice::load(&path).unwrap();
        assert_eq!(old.suppression, NoiseSuppression::Light);
        assert_eq!(SoundChoice::default().suppression, NoiseSuppression::Light);

        for (suppression, bytes) in [
            (
                NoiseSuppression::Light,
                &b"thenet-sound v1\ncall-numbers: on\n"[..],
            ),
            (
                NoiseSuppression::Off,
                b"thenet-sound v1\ncall-numbers: on\nnoise-suppression: off\n",
            ),
            (
                NoiseSuppression::Strong,
                b"thenet-sound v1\ncall-numbers: on\nnoise-suppression: strong\n",
            ),
        ] {
            let choice = SoundChoice {
                suppression,
                ..old.clone()
            };
            choice.store(&path).unwrap();
            assert_eq!(read(&path).unwrap(), bytes);
            assert_eq!(SoundChoice::load(&path).unwrap(), choice);
        }
        for damaged in ["light", "on", "", "Off"] {
            write(
                &path,
                format!("thenet-sound v1\nnoise-suppression: {damaged}\n"),
            )
            .unwrap();
            assert!(matches!(
                SoundChoice::load(&path),
                Err(Error::SoundFile { .. })
            ));
        }
    }

    #[test]
    fn each_value_of_the_noise_suppression_says_its_cost_and_a_lighter_one_that_runs_is_said() {
        use NoiseSuppression::{Light, Off, Strong};
        assert!(Light.explain().contains("about 10 ms"));
        assert!(Strong.explain().contains("about 30 ms"));
        assert!(Off.explain().contains("No delay"));
        for (wanted, runs) in [(Off, Off), (Light, Light), (Strong, Strong), (Off, Light)] {
            assert_eq!(wanted.instead(runs), None);
        }
        assert_eq!(
            Strong.instead(Light),
            Some("The strong noise suppression did not start, so the light one runs.")
        );
        assert_eq!(Light.instead(Off), Strong.instead(Off));
        assert!(Light.instead(Off).is_some());
    }

    #[test]
    fn no_file_is_the_default_of_the_system_and_a_choice_of_one_device_keeps_the_other_default() {
        let dir = TempDir::new("sound-2");
        let path = dir.file("node.sound");
        assert_eq!(SoundChoice::load(&path).unwrap(), SoundChoice::default());

        let choice = SoundChoice {
            microphone: None,
            speaker: chosen("alsa:hw:0,0", "Card"),
            call_numbers: false,
            sounds: AppSounds::default(),
            suppression: NoiseSuppression::Light,
        };
        choice.store(&path).unwrap();

        assert_eq!(
            read(&path).unwrap(),
            b"thenet-sound v1\nspeaker-id: alsa:hw:0,0\nspeaker-name: Card\n"
        );
        assert_eq!(SoundChoice::load(&path).unwrap(), choice);
        SoundChoice::default().store(&path).unwrap();
        assert_eq!(SoundChoice::load(&path).unwrap(), SoundChoice::default());
        assert_eq!(read(&path).unwrap(), b"thenet-sound v1\n");
        let sounds = SoundChoice::default().sounds;
        assert_eq!(
            (sounds.ring, sounds.waiting, sounds.ended),
            (true, true, false)
        );
        write(&path, "thenet-sound v1\nsound-ended: on\n").unwrap();
        let read_back = SoundChoice::load(&path).unwrap().sounds;
        assert_eq!(
            (read_back.ring, read_back.waiting, read_back.ended),
            (true, true, true)
        );
    }

    #[test]
    fn a_file_with_anything_else_is_an_error_and_never_a_choice() {
        let dir = TempDir::new("sound-3");
        let path = dir.file("node.sound");
        let whole = "thenet-sound v1\nmicrophone-id: a\nmicrophone-name: b\n";
        let damaged = [
            "",
            "thenet-sound v2\n",
            "thenet-sound v1\nmicrophone-id: a\n",
            "thenet-sound v1\nmicrophone-name: b\n",
            "thenet-sound v1\nmicrophone-id: a\nmicrophone-name: b\nmicrophone-id: c\n",
            "thenet-sound v1\nvolume: 3\n",
            "thenet-sound v1\ncall-numbers: off\n",
            "thenet-sound v1\nsound-ring: on\n",
            "thenet-sound v1\nsound-waiting: on\n",
            "thenet-sound v1\nsound-ended: off\n",
            "thenet-sound v1\nsound-ended: on\nsound-ended: on\n",
            "thenet-sound v1\ncall-numbers: on\ncall-numbers: on\n",
            "thenet-sound v1\nmicrophone-id: \nmicrophone-name: b\n",
            "thenet-sound v1\nmicrophone-id: a\tb\nmicrophone-name: b\n",
        ];

        write(&path, whole).unwrap();
        assert!(SoundChoice::load(&path).is_ok());
        for text in damaged {
            write(&path, text).unwrap();
            assert!(
                matches!(SoundChoice::load(&path), Err(Error::SoundFile { .. })),
                "{text:?}"
            );
        }
        write(&path, [0xff, 0xfe]).unwrap();
        assert!(matches!(
            SoundChoice::load(&path),
            Err(Error::SoundFile { .. })
        ));
        write(&path, vec![b'a'; 9000]).unwrap();
        assert!(matches!(
            SoundChoice::load(&path),
            Err(Error::SoundFile { .. })
        ));
    }

    #[test]
    fn a_name_with_a_line_break_is_not_stored_and_the_file_stays_as_it_was() {
        let dir = TempDir::new("sound-4");
        let path = dir.file("node.sound");
        let good = SoundChoice {
            microphone: chosen("a", "b"),
            speaker: None,
            call_numbers: false,
            sounds: AppSounds::default(),
            suppression: NoiseSuppression::Light,
        };
        good.store(&path).unwrap();

        for (id, name) in [
            ("a", "b\nspeaker-id: x"),
            ("a\n", "b"),
            ("", "b"),
            ("a", ""),
        ] {
            let bad = SoundChoice {
                microphone: chosen(id, name),
                speaker: None,
                call_numbers: false,
                sounds: AppSounds::default(),
                suppression: NoiseSuppression::Light,
            };
            assert!(matches!(bad.store(&path), Err(Error::SoundFile { .. })));
        }
        let long = SoundChoice {
            microphone: chosen(&"a".repeat(1025), "b"),
            speaker: None,
            call_numbers: false,
            sounds: AppSounds::default(),
            suppression: NoiseSuppression::Light,
        };
        assert!(matches!(long.store(&path), Err(Error::SoundFile { .. })));

        assert_eq!(SoundChoice::load(&path).unwrap(), good);
    }

    #[test]
    fn the_fallback_names_the_devices_that_are_missing_in_one_sentence() {
        assert_eq!(SoundFallback::of(false, false), None);
        let texts = [
            (SoundFallback::of(true, false), "microphone of the system"),
            (SoundFallback::of(false, true), "speaker of the system"),
            (SoundFallback::of(true, true), "those of the system"),
        ];
        for (fallback, part) in texts {
            let text = fallback.unwrap().explain();
            assert!(text.contains(part), "{text}");
            assert_eq!(text.matches('.').count(), 1);
            assert!(text.ends_with('.'));
        }
    }
}
