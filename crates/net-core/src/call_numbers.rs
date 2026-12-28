use std::{collections::VecDeque, time::Duration};

const MINUTE: usize = 60;
const SHORT: usize = 5;
const TROUBLE_AFTER: u32 = 3;
const CALM_AFTER: u32 = 5;
const SLOW_FROM_MS: u64 = 60;
const STEADY_TO_MS: u64 = 40;
const LOSES_FROM_PER_MILLE: u64 = 50;
const HIDDEN_TO_PER_MILLE: u64 = 20;
const FRAME_MS: u64 = 10;

/// The path that the sound of a call takes, with no address and no name of a machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallPath {
    /// Straight between the two devices.
    Direct,
    /// Through a relay.
    Relay,
}

impl CallPath {
    /// The words for the person.
    pub fn explain(self) -> &'static str {
        match self {
            Self::Direct => "Direct connection",
            Self::Relay => "Through a relay",
        }
    }
}

/// What the network does to the sound of a call now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallTrouble {
    /// The sound waits in the buffer much longer than on a steady network.
    Slow,
    /// More sound is lost than the recovery hides, so the person hears it.
    Loses,
}

impl CallTrouble {
    /// One sentence for the person. It names no command and no button.
    pub fn explain(self) -> &'static str {
        match self {
            Self::Slow => "The network is slow now: the sound comes late.",
            Self::Loses => "The network loses sound now.",
        }
    }
}

/// What one side knows about its call at the end of a second. Each count is the count from
/// the start of the call, as the sound path gives it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CallSecond {
    /// The time of a round trip on the connection now.
    pub there_and_back: Option<Duration>,
    /// The path of the sound now.
    pub path: Option<CallPath>,
    /// Frames that came in time and were played.
    pub played: u64,
    /// Frames that did not come in time and were made from the frame after them.
    pub recovered: u64,
    /// Frames that did not come in time and were filled by the codec.
    pub concealed: u64,
    /// Silence that was played because no frame was there.
    pub silence: Duration,
    /// The sum of the times that the played frames waited in the buffer.
    pub waited: Duration,
    /// The largest lateness of a frame.
    pub latest: Duration,
    /// The bytes of sound that this side sent.
    pub sent_bytes: u64,
    /// What the own sound path adds between mouth and ear.
    pub own_path: Duration,
}

#[derive(Debug, Clone, Copy, Default)]
struct Second {
    there_and_back: Option<u64>,
    expected: u64,
    lost: u64,
    not_heard: u64,
    waits: Option<u64>,
    mouth_to_ear: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Rule {
    on: bool,
    trouble: u32,
    calm: u32,
}

impl Rule {
    fn take(&mut self, trouble: bool, calm: bool) {
        self.trouble = if trouble { self.trouble + 1 } else { 0 };
        self.calm = if calm { self.calm + 1 } else { 0 };
        if self.trouble >= TROUBLE_AFTER {
            self.on = true;
        }
        if self.calm >= CALM_AFTER {
            self.on = false;
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Span {
    lowest: Option<u64>,
    highest: Option<u64>,
    sum: u64,
    count: u64,
}

impl Span {
    fn take(&mut self, value: u64) {
        self.lowest = Some(self.lowest.map_or(value, |lowest| lowest.min(value)));
        self.highest = Some(self.highest.map_or(value, |highest| highest.max(value)));
        self.sum = self.sum.saturating_add(value);
        self.count += 1;
    }

    fn mean(&self) -> Option<u64> {
        self.sum.checked_div(self.count)
    }
}

/// The numbers of one call for the screens: each value as a text with its unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownNumbers {
    /// There and back now, for example `12 ms`.
    pub now: String,
    /// The lowest and the highest value of the last minute, for example
    /// `last minute: 3 to 40 ms`.
    pub minute: String,
    /// There and back in milliseconds for each second of the last minute, oldest first.
    pub graph: Vec<Option<u64>>,
    /// The graph in one sentence, for a screen reader.
    pub graph_text: String,
    /// The share of the sound of the last minute that did not come in time.
    pub lost: String,
    /// How long a frame waits in the buffer now.
    pub waits: String,
    /// The estimate of the time from mouth to ear.
    pub mouth_to_ear: String,
}

/// The numbers of one call, second by second. They hold no name, no person, no key and no
/// address, and they stay in memory.
///
/// The owner calls [`CallNumbers::second`] one time each second: that is the clock.
#[derive(Debug, Clone, Default)]
pub struct CallNumbers {
    last: CallSecond,
    minute: VecDeque<Second>,
    seconds: u64,
    there_and_back: Span,
    waits: Span,
    mouth_to_ear: Span,
    worst_minute: u64,
    direct: bool,
    relay: bool,
    slow: Rule,
    loses: Rule,
    slow_seconds: u64,
    losing_seconds: u64,
}

fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

fn per_mille(part: u64, whole: u64) -> Option<u64> {
    part.saturating_mul(1000).checked_div(whole)
}

fn percent(per_mille: u64) -> String {
    format!("{}.{} %", per_mille / 10, per_mille % 10)
}

fn ms(value: Option<u64>) -> String {
    value.map_or_else(
        || CallNumbers::NO_VALUE.to_string(),
        |ms| format!("{ms} ms"),
    )
}

fn length(seconds: u64) -> String {
    match (seconds / 60, seconds % 60) {
        (0, seconds) => format!("{seconds} s"),
        (minutes, seconds) => format!("{minutes} min {seconds} s"),
    }
}

impl CallNumbers {
    /// The label of there and back now.
    pub const NOW: &'static str = "There and back, now";
    /// The label of the share of lost sound.
    pub const LOST: &'static str = "Sound lost";
    /// The label of the wait in the buffer.
    pub const WAITS: &'static str = "Sound waits";
    /// The label of the estimate from mouth to ear.
    pub const MOUTH_TO_EAR: &'static str = "Mouth to ear";
    /// The text in the place of a value that is not known yet.
    pub const NO_VALUE: &'static str = "-";
    /// The label of the switch that shows the numbers.
    pub const SWITCH: &'static str = "Show the numbers of a call";
    /// The label of the button that copies the numbers.
    pub const COPY: &'static str = "Copy the numbers of the last call";
    /// The sentence after a copy.
    pub const COPIED: &'static str = "The numbers are on the clipboard.";
    /// The sentence when there is no call to copy.
    pub const NO_CALL: &'static str = "No call was made since the app started.";

    /// The numbers of a call that starts now, with what is known at its start.
    pub fn start(now: CallSecond) -> Self {
        Self {
            last: now,
            ..Self::default()
        }
    }

    /// Takes the counts at the end of one more second of the call.
    pub fn second(&mut self, now: CallSecond) {
        let before = std::mem::replace(&mut self.last, now);
        let grew = |now: u64, before: u64| now.saturating_sub(before);
        let played = grew(now.played, before.played);
        let recovered = grew(now.recovered, before.recovered);
        let concealed = grew(now.concealed, before.concealed);
        let silent = grew(millis(now.silence), millis(before.silence)) / FRAME_MS;
        let waited = grew(millis(now.waited), millis(before.waited));
        let there_and_back = now.there_and_back.map(millis);
        let waits = waited.checked_div(played);
        let mouth_to_ear = there_and_back
            .zip(waits)
            .map(|(trip, waits)| trip / 2 + waits + millis(now.own_path));
        let second = Second {
            there_and_back,
            expected: played + recovered + concealed + silent,
            lost: recovered + concealed,
            not_heard: concealed + silent,
            waits,
            mouth_to_ear,
        };
        if self.minute.len() == MINUTE {
            self.minute.pop_front();
        }
        self.minute.push_back(second);
        self.seconds += 1;
        for (span, value) in [
            (&mut self.there_and_back, there_and_back),
            (&mut self.waits, waits),
            (&mut self.mouth_to_ear, mouth_to_ear),
        ] {
            if let Some(value) = value {
                span.take(value);
            }
        }
        self.worst_minute = self
            .worst_minute
            .max(self.lost_of_the_minute().unwrap_or(0));
        self.direct |= now.path == Some(CallPath::Direct);
        self.relay |= now.path == Some(CallPath::Relay);
        self.rules(waits);
    }

    fn rules(&mut self, waits: Option<u64>) {
        self.slow.take(
            waits.is_some_and(|waits| waits >= SLOW_FROM_MS),
            waits.is_some_and(|waits| waits <= STEADY_TO_MS),
        );
        let not_heard = self.not_heard_now();
        self.loses.take(
            not_heard.is_some_and(|share| share >= LOSES_FROM_PER_MILLE),
            not_heard.is_some_and(|share| share <= HIDDEN_TO_PER_MILLE),
        );
        self.slow_seconds += u64::from(self.slow.on);
        self.losing_seconds += u64::from(self.loses.on);
    }

    fn not_heard_now(&self) -> Option<u64> {
        let last = self.minute.iter().rev().take(SHORT);
        let (part, whole) = last.fold((0, 0), |(part, whole), second| {
            (part + second.not_heard, whole + second.expected)
        });
        per_mille(part, whole)
    }

    fn lost_of_the_minute(&self) -> Option<u64> {
        let (part, whole) = self.minute.iter().fold((0, 0), |(part, whole), second| {
            (part + second.lost, whole + second.expected)
        });
        per_mille(part, whole)
    }

    /// The share of the sound of the last 5 seconds that the person did not hear, in parts
    /// of 1000: concealed frames and silence. The sentence about lost sound follows it.
    pub fn not_heard(&self) -> Option<u64> {
        self.not_heard_now()
    }

    /// What the network does to the sound now, if the person hears it. A sentence comes
    /// after 3 seconds of trouble and goes after 5 seconds of calm.
    pub fn trouble(&self) -> Option<CallTrouble> {
        match (self.loses.on, self.slow.on) {
            (true, _) => Some(CallTrouble::Loses),
            (false, true) => Some(CallTrouble::Slow),
            (false, false) => None,
        }
    }

    /// The words about the connection, for every person: a good connection with its path,
    /// or only the path while the network is in trouble.
    pub fn line(&self) -> &'static str {
        match (self.trouble(), self.last.path) {
            (None, Some(CallPath::Direct)) => "Good connection, direct",
            (None, Some(CallPath::Relay)) => "Good connection, through a relay",
            (None, None) => "Good connection",
            (Some(_), Some(path)) => path.explain(),
            (Some(_), None) => "",
        }
    }

    /// There and back now as a few words, for example `12 ms there and back`.
    pub fn there_and_back(&self) -> Option<String> {
        let now = self.last.there_and_back.map(millis)?;
        Some(format!("{now} ms there and back"))
    }

    /// The numbers for the screens.
    pub fn shown(&self) -> ShownNumbers {
        let graph: Vec<Option<u64>> = self
            .minute
            .iter()
            .map(|second| second.there_and_back)
            .collect();
        let lowest = graph.iter().flatten().min();
        let highest = graph.iter().flatten().max();
        let (minute, graph_text) = match lowest.zip(highest) {
            Some((lowest, highest)) => (
                format!("last minute: {lowest} to {highest} ms"),
                format!("There and back in the last minute: from {lowest} to {highest} ms."),
            ),
            None => (
                format!("last minute: {}", Self::NO_VALUE),
                "There and back in the last minute: no value yet.".to_string(),
            ),
        };
        let last = self.minute.back();
        ShownNumbers {
            now: ms(self.last.there_and_back.map(millis)),
            minute,
            graph,
            graph_text,
            lost: self
                .lost_of_the_minute()
                .map_or_else(|| Self::NO_VALUE.to_string(), percent),
            waits: ms(last.and_then(|second| second.waits)),
            mouth_to_ear: last
                .and_then(|second| second.mouth_to_ear)
                .map_or_else(|| Self::NO_VALUE.to_string(), |ms| format!("about {ms} ms")),
        }
    }

    /// The numbers of the whole call as a plain text, for a person who asks for help. `app`
    /// and `system` are the first line. The text holds no name, no person, no key, no
    /// address and no name of a relay: the numbers do not hold them.
    pub fn report(&self, app: &str, system: &str) -> String {
        let last = &self.last;
        let span = |span: &Span| match (span.lowest, span.highest, span.mean()) {
            (Some(lowest), Some(highest), Some(mean)) => {
                format!("{lowest} to {highest} ms, {mean} ms on average")
            }
            _ => Self::NO_VALUE.to_string(),
        };
        let path = match (self.direct, self.relay) {
            (true, true) => "direct and through a relay",
            (true, false) => "direct",
            (false, true) => "through a relay",
            (false, false) => Self::NO_VALUE,
        };
        let frames =
            last.played + last.recovered + last.concealed + millis(last.silence) / FRAME_MS;
        let lost = per_mille(last.recovered + last.concealed, frames)
            .map_or_else(|| Self::NO_VALUE.to_string(), percent);
        let sent = last.sent_bytes.checked_div(self.seconds).unwrap_or(0);
        [
            format!("{app}, {system}"),
            format!("Call: {}", length(self.seconds)),
            format!("Path: {path}"),
            format!("There and back: {}", span(&self.there_and_back)),
            format!(
                "Sound lost: {lost}, {} in the worst minute",
                percent(self.worst_minute)
            ),
            format!("Sound waits: {}", span(&self.waits)),
            format!("Mouth to ear, an estimate: {}", span(&self.mouth_to_ear)),
            format!(
                "Frames: {} played, {} recovered, {} concealed",
                last.played, last.recovered, last.concealed
            ),
            format!("Silence: {} ms", millis(last.silence)),
            format!("Sent: {sent} bytes each second"),
            format!("Largest lateness: {} ms", millis(last.latest)),
            format!(
                "The network was slow for {} and lost sound for {}",
                length(self.slow_seconds),
                length(self.losing_seconds)
            ),
        ]
        .join("\n")
    }
}

#[cfg(test)]
mod tests;
