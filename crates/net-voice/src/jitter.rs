use std::collections::BTreeMap;

const SLACK: usize = 4;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Pulled {
    Frame(Vec<u8>),
    Missing,
    Wait,
}

pub(crate) struct Jitter {
    size: usize,
    frames: BTreeMap<u32, Vec<u8>>,
    next: u32,
    playing: bool,
}

impl Jitter {
    pub(crate) fn new(size: usize) -> Self {
        Self {
            size,
            frames: BTreeMap::new(),
            next: 0,
            playing: false,
        }
    }

    pub(crate) fn push(&mut self, seq: u32, frame: Vec<u8>) {
        if self.playing && seq < self.next {
            return;
        }
        self.frames.insert(seq, frame);
        if self.frames.len() > self.size + SLACK {
            while self.frames.len() > self.size {
                self.frames.pop_first();
            }
            self.start();
        }
    }

    pub(crate) fn pull(&mut self) -> Pulled {
        if !self.playing {
            if self.frames.len() < self.size {
                return Pulled::Wait;
            }
            self.start();
        }
        let frame = self.frames.remove(&self.next);
        if frame.is_none() && self.frames.is_empty() {
            self.playing = false;
            return Pulled::Missing;
        }
        self.next = self.next.wrapping_add(1);
        frame.map_or(Pulled::Missing, Pulled::Frame)
    }

    fn start(&mut self) {
        if let Some(first) = self.frames.keys().next() {
            self.next = *first;
            self.playing = true;
        }
    }
}
