//! The program with the engine of a model.
//!
//! It gets the path of one model file as its one argument. It reads requests as lines of
//! JSON from its standard input and writes the answer as lines of JSON to its standard
//! output. It opens no socket and reads no other file.

use std::{
    io::{BufRead, Write},
    num::NonZeroU32,
    path::Path,
    process::ExitCode,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use llama_cpp_2::{
    context::params::LlamaContextParams,
    llama_backend::LlamaBackend,
    llama_batch::LlamaBatch,
    model::{LlamaChatMessage, LlamaModel, params::LlamaModelParams},
    sampling::LlamaSampler,
};
use serde::{Deserialize, Serialize};

const CONTEXT: u32 = 2048;
const BATCH: u32 = 512;
const TEMPERATURE: f32 = 0.7;
const TOP_P: f32 = 0.8;
const TOP_K: i32 = 20;

#[derive(Deserialize)]
struct Ask {
    request: String,
    threads: i32,
    limit: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Said<'a> {
    Loaded { micros: u64 },
    Piece(&'a str),
    Done { tokens: u32, micros: u64 },
    Failed(Failure),
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Failure {
    Processor,
    Model,
    Request,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            let _ = say(&Said::Failed(failure));
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Failure> {
    let path = std::env::args_os().nth(1).ok_or(Failure::Model)?;
    if !Path::new(&path).is_file() {
        return Err(Failure::Model);
    }
    if !processor_is_enough() {
        return Err(Failure::Processor);
    }
    let started = Instant::now();
    let mut backend = LlamaBackend::init().map_err(|_| Failure::Model)?;
    backend.void_logs();
    let params = LlamaModelParams::default().with_n_gpu_layers(0);
    let model = LlamaModel::load_from_file(&backend, Path::new(&path), &params)
        .map_err(|_| Failure::Model)?;
    say(&Said::Loaded {
        micros: micros_since(started),
    })
    .map_err(|_| Failure::Request)?;
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else {
            break;
        };
        let answered = serde_json::from_str::<Ask>(&line)
            .map_err(|_| Failure::Request)
            .and_then(|ask| answer(&backend, &model, &ask));
        let said = match answered {
            Ok((tokens, micros)) => say(&Said::Done { tokens, micros }),
            Err(failure) => say(&Said::Failed(failure)),
        };
        if said.is_err() {
            break;
        }
    }
    Ok(())
}

fn answer(backend: &LlamaBackend, model: &LlamaModel, ask: &Ask) -> Result<(u32, u64), Failure> {
    let failed = |_| Failure::Request;
    let threads = ask.threads.max(1);
    let size = NonZeroU32::new(CONTEXT.min(model.n_ctx_train()).max(1));
    let params = LlamaContextParams::default()
        .with_n_ctx(size)
        .with_n_batch(BATCH)
        .with_n_threads(threads)
        .with_n_threads_batch(threads);
    let mut context = model
        .new_context(backend, params)
        .map_err(|_| Failure::Request)?;
    let room = usize::try_from(context.n_ctx()).map_err(failed)?;
    let vocab = model.vocab();
    let tokens = vocab.tokenize(prompt(model, &ask.request).as_bytes(), true, true);
    if tokens.is_empty() || tokens.len() >= room {
        return Err(Failure::Request);
    }
    let mut batch = LlamaBatch::new(BATCH as usize, 1);
    let mut place = 0_i32;
    for block in tokens.chunks(BATCH as usize) {
        batch.clear();
        for token in block {
            let last = usize::try_from(place).map_err(failed)? + 1 == tokens.len();
            batch
                .add(*token, place, &[0], last)
                .map_err(|_| Failure::Request)?;
            place += 1;
        }
        context.decode(&mut batch).map_err(|_| Failure::Request)?;
    }
    let mut sampler = LlamaSampler::chain_simple([
        LlamaSampler::top_k(TOP_K),
        LlamaSampler::top_p(TOP_P, 1),
        LlamaSampler::temp(TEMPERATURE),
        LlamaSampler::dist(seed()),
    ]);
    let free = u32::try_from(room - tokens.len()).map_err(failed)?;
    let started = Instant::now();
    let mut pieces = Pieces::default();
    let mut made = 0_u32;
    while made < ask.limit.min(free) {
        let token = sampler.sample(&context, batch.n_tokens() - 1);
        sampler.accept(token);
        made += 1;
        if vocab.is_eog(token) {
            break;
        }
        let text = pieces.push(&vocab.token_to_piece(token, false, None));
        if !text.is_empty() {
            say(&Said::Piece(&text)).map_err(|_| Failure::Request)?;
        }
        batch.clear();
        batch
            .add(token, place, &[0], true)
            .map_err(|_| Failure::Request)?;
        place += 1;
        context.decode(&mut batch).map_err(|_| Failure::Request)?;
    }
    Ok((made, micros_since(started)))
}

fn prompt(model: &LlamaModel, request: &str) -> String {
    let with_template = || {
        let template = model.chat_template(None).ok()?;
        let message = LlamaChatMessage::new("user".to_string(), request.to_string()).ok()?;
        model.apply_chat_template(&template, &[message], true).ok()
    };
    with_template().unwrap_or_else(|| request.to_string())
}

#[derive(Default)]
struct Pieces {
    held: Vec<u8>,
}

impl Pieces {
    fn push(&mut self, bytes: &[u8]) -> String {
        self.held.extend_from_slice(bytes);
        let whole = match std::str::from_utf8(&self.held) {
            Ok(text) => text.len(),
            Err(error) if error.error_len().is_none() => error.valid_up_to(),
            Err(_) => self.held.len(),
        };
        let text = String::from_utf8_lossy(&self.held[..whole]).into_owned();
        self.held.drain(..whole);
        text
    }
}

fn say(said: &Said) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, said)?;
    out.write_all(b"\n")?;
    out.flush()
}

fn micros_since(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn seed() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.subsec_nanos())
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn processor_is_enough() -> bool {
    std::arch::is_x86_feature_detected!("avx2")
        && std::arch::is_x86_feature_detected!("fma")
        && std::arch::is_x86_feature_detected!("f16c")
        && std::arch::is_x86_feature_detected!("bmi2")
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
fn processor_is_enough() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::Pieces;

    #[test]
    fn a_letter_that_comes_in_two_pieces_is_written_whole() {
        let mut pieces = Pieces::default();
        let letter = "é".as_bytes();

        assert_eq!(pieces.push(b"caf"), "caf");
        assert_eq!(pieces.push(&letter[..1]), "");
        assert_eq!(pieces.push(&letter[1..]), "é");
    }

    #[test]
    fn bytes_that_are_no_text_do_not_hold_the_answer() {
        let mut pieces = Pieces::default();

        assert_eq!(pieces.push(&[b'a', 0xff, b'b']), "a\u{fffd}b");
        assert_eq!(pieces.push(b"c"), "c");
    }
}
