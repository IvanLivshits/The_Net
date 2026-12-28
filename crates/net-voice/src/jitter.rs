use std::{
    collections::{BTreeMap, VecDeque},
    time::Duration,
};

const SLACK: usize = 4;
const FRAME_MICROS: i64 = 10_000;
const WINDOW: Duration = Duration::from_secs(4);
const STEP_DOWN: Duration = Duration::from_millis(500);
const LATE_AGAIN: Duration = Duration::from_millis(100);
const SPARE: i64 = 2;

const CEILING: usize = 20;
pub(crate) const CONCEALED: usize = 6;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Pulled {
    Frame(Vec<u8>),
    Recovered(Vec<u8>),
    Missing,
    Fading(usize),
    Wait,
}

struct Arrival {
    at: Duration,
    offset: i64,
    ahead: Option<i64>,
}

pub(crate) struct Jitter {
    floor: usize,
    target: usize,
    frames: BTreeMap<u32, (Duration, Vec<u8>)>,
    next: u32,
    playing: bool,
    starved: bool,
    concealed: usize,
    arrivals: VecDeque<Arrival>,
    grow: usize,
    skip: bool,
    troubled: Option<Duration>,
    since: Duration,
    lowered: Duration,
    waited: Duration,
    latest: Duration,
}

fn micros(time: Duration) -> i64 {
    i64::try_from(time.as_micros()).unwrap_or(i64::MAX)
}

impl Jitter {
    pub(crate) fn new(floor: usize) -> Self {
        Self {
            floor,
            target: floor,
            frames: BTreeMap::new(),
            next: 0,
            playing: false,
            starved: false,
            concealed: 0,
            arrivals: VecDeque::new(),
            grow: 0,
            skip: false,
            troubled: None,
            since: Duration::ZERO,
            lowered: Duration::ZERO,
            waited: Duration::ZERO,
            latest: Duration::ZERO,
        }
    }

    #[cfg(test)]
    pub(crate) fn target(&self) -> usize {
        self.target
    }

    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.frames.len()
    }

    pub(crate) fn push(&mut self, seq: u32, frame: Vec<u8>, now: Duration) {
        self.note(seq, now);
        let late = if self.playing {
            seq < self.next
        } else {
            self.starved && seq <= self.next
        };
        if late
            && self
                .troubled
                .is_none_or(|at| now.saturating_sub(at) >= LATE_AGAIN)
        {
            self.trouble(now);
        }
        if self.playing && seq < self.next {
            return;
        }
        self.frames.insert(seq, (now, frame));
        if self.frames.len() > (self.target + SLACK).min(CEILING) {
            while self.frames.len() > self.target {
                self.frames.pop_first();
            }
            self.start(now);
        }
    }

    pub(crate) fn pull(&mut self, now: Duration) -> Pulled {
        if !self.playing {
            if self.frames.len() < self.target {
                return self.fade();
            }
            self.start(now);
        }
        self.forget(now);
        self.settle(now);
        if self.grow > 0 {
            self.grow -= 1;
            self.shift(1);
            return Pulled::Missing;
        }
        if self.skip {
            self.skip = false;
            self.frames.remove(&self.next);
            self.next = self.next.wrapping_add(1);
            self.shift(-1);
        }
        let frame = self.frames.remove(&self.next);
        if frame.is_none() && self.frames.is_empty() {
            self.playing = false;
            self.starved = true;
            self.concealed = 0;
            return self.fade();
        }
        self.next = self.next.wrapping_add(1);
        match (frame, self.frames.get(&self.next)) {
            (Some((came, frame)), _) => {
                self.waited = now.saturating_sub(came);
                Pulled::Frame(frame)
            }
            (None, Some((_, following))) => Pulled::Recovered(following.clone()),
            (None, None) => Pulled::Missing,
        }
    }

    fn fade(&mut self) -> Pulled {
        if !self.starved || self.concealed >= CONCEALED {
            return Pulled::Wait;
        }
        self.concealed += 1;
        Pulled::Fading(CONCEALED - self.concealed)
    }

    pub(crate) fn waited(&self) -> Duration {
        self.waited
    }

    pub(crate) fn latest(&self) -> Duration {
        self.latest
    }

    fn note(&mut self, seq: u32, now: Duration) {
        let ahead = self.playing.then(|| i64::from(seq) - i64::from(self.next));
        let offset = micros(now) - i64::from(seq) * FRAME_MICROS;
        self.forget(now);
        let earliest = self.arrivals.iter().map(|arrival| arrival.offset).min();
        let late = earliest.map_or(0, |earliest| offset.saturating_sub(earliest));
        self.latest = self
            .latest
            .max(Duration::from_micros(u64::try_from(late).unwrap_or(0)));
        self.arrivals.push_back(Arrival {
            at: now,
            offset,
            ahead,
        });
    }

    fn forget(&mut self, now: Duration) {
        while self
            .arrivals
            .front()
            .is_some_and(|arrival| now.saturating_sub(arrival.at) > WINDOW)
        {
            self.arrivals.pop_front();
        }
    }

    fn shift(&mut self, frames: i64) {
        for arrival in &mut self.arrivals {
            arrival.ahead = arrival.ahead.map(|ahead| ahead + frames);
        }
    }

    fn measured(&self) -> usize {
        let offsets = || self.arrivals.iter().map(|arrival| arrival.offset);
        let (Some(least), Some(most)) = (offsets().min(), offsets().max()) else {
            return self.floor;
        };
        let frames = (most - least + FRAME_MICROS - 1) / FRAME_MICROS + 1;
        usize::try_from(frames)
            .unwrap_or(CEILING)
            .clamp(self.floor, CEILING)
    }

    fn trouble(&mut self, now: Duration) {
        let wanted = (self.target + 1).max(self.measured()).min(CEILING);
        if self.playing {
            self.grow = (self.grow + wanted - self.target).min(CEILING);
        }
        self.target = wanted;
        self.skip = false;
        self.troubled = Some(now);
        self.since = now;
    }

    fn settle(&mut self, now: Duration) {
        if self.target <= self.floor
            || self.grow > 0
            || now.saturating_sub(self.since) < WINDOW
            || now.saturating_sub(self.lowered) < STEP_DOWN
        {
            return;
        }
        let spare = self
            .arrivals
            .iter()
            .map(|arrival| arrival.ahead.unwrap_or(0))
            .min();
        if spare.is_some_and(|spare| spare >= SPARE) {
            self.target -= 1;
            self.skip = true;
            self.lowered = now;
        }
    }

    fn start(&mut self, now: Duration) {
        if let Some(first) = self.frames.keys().next() {
            self.next = *first;
            self.playing = true;
            self.starved = false;
            self.grow = 0;
            self.skip = false;
            self.since = now;
            for arrival in &mut self.arrivals {
                arrival.ahead = None;
            }
        }
    }
}
