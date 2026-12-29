//! The model of the app outside the core: the download of its file, the look at the
//! machine and the client of the program with the engine.
//!
//! This crate has no dependency on `net-core`. It gets an address, a path and a size, and
//! it knows no list of models and no sentence for the person.

mod download;
mod engine;
mod machine;
#[cfg(debug_assertions)]
pub mod testing;
mod think;

pub use download::{DownloadError, Fetched, client, fetch};
pub use engine::{Answer, Engine, EngineError};
pub use machine::{cores, free_space, memory, memory_of};
pub use reqwest::Client;
