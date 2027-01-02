use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout, Command},
    time::timeout,
};

use crate::think::WithoutThinking;

const LOAD_LIMIT: Duration = Duration::from_secs(180);
const SILENCE_LIMIT: Duration = Duration::from_secs(120);
const EXIT_LIMIT: Duration = Duration::from_secs(5);

/// Why the program with the engine gave no answer.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// The program is not at its path.
    #[error("the program with the engine is not at {}", .program.display())]
    Missing {
        /// The path where the program was expected.
        program: PathBuf,
    },
    /// The system did not start the program.
    #[error("the program with the engine did not start: {0}")]
    Start(std::io::Error),
    /// The program ended, or its output was not a line of the engine.
    #[error("the program with the engine stopped")]
    Stopped,
    /// The processor of the machine cannot run the engine.
    #[error("the processor of this machine cannot run the engine")]
    Processor,
    /// The engine could not load the file of the model.
    #[error("the engine could not load the model")]
    Model,
    /// The engine could not answer this request.
    #[error("the engine could not answer the request")]
    Request,
    /// The program wrote nothing for too long. It was stopped.
    #[error("the program with the engine was silent for too long")]
    Silent,
}

/// One answer of the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The whole text of the answer, without the thinking of the model.
    pub text: String,
    /// The tokens that the engine made.
    pub tokens: u32,
    /// The time that the engine needed for them.
    pub time: Duration,
}

impl Answer {
    /// The tokens of the answer for each second.
    pub fn tokens_per_second(&self) -> f64 {
        let seconds = self.time.as_secs_f64();
        if seconds > 0.0 {
            f64::from(self.tokens) / seconds
        } else {
            0.0
        }
    }
}

/// The program with the engine, started with one model.
///
/// The program gets the path of the model as its one argument and an empty environment.
/// It talks only over its standard input and output. A drop of this value stops it.
#[derive(Debug)]
pub struct Engine {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Lines<BufReader<ChildStdout>>,
    load: Duration,
}

#[derive(Serialize)]
struct Ask<'a> {
    request: &'a str,
    threads: usize,
    limit: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Said {
    Loaded { micros: u64 },
    Piece(String),
    Done { tokens: u32, micros: u64 },
    Failed(Failure),
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Failure {
    Processor,
    Model,
    Request,
}

impl From<Failure> for EngineError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Processor => Self::Processor,
            Failure::Model => Self::Model,
            Failure::Request => Self::Request,
        }
    }
}

impl Engine {
    /// Starts the program and waits until it loaded the model.
    pub async fn start(program: &Path, model: &Path) -> Result<Self, EngineError> {
        let mut command = Command::new(program);
        command
            .arg(model)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(windows)]
        command.creation_flags(NO_WINDOW);
        let mut child = command.spawn().map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => EngineError::Missing {
                program: program.to_path_buf(),
            },
            _ => EngineError::Start(error),
        })?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(EngineError::Stopped);
        };
        let mut engine = Self {
            child,
            stdin: Some(stdin),
            lines: BufReader::new(stdout).lines(),
            load: Duration::ZERO,
        };
        match engine.said(LOAD_LIMIT).await? {
            Said::Loaded { micros } => {
                engine.load = Duration::from_micros(micros);
                Ok(engine)
            }
            Said::Failed(failure) => Err(failure.into()),
            Said::Piece(_) | Said::Done { .. } => Err(EngineError::Stopped),
        }
    }

    /// The time that the engine needed to load the model.
    pub fn load_time(&self) -> Duration {
        self.load
    }

    /// The memory in bytes that the program holds now.
    pub fn memory(&self) -> Option<u64> {
        self.child.id().and_then(crate::machine::memory_of)
    }

    /// Asks the engine and gives each piece of the answer to `piece` as it comes.
    ///
    /// `threads` is the count of threads that the engine may use, and `limit` is the most
    /// tokens of an answer.
    pub async fn ask(
        &mut self,
        request: &str,
        threads: usize,
        limit: u32,
        mut piece: impl FnMut(&str),
    ) -> Result<Answer, EngineError> {
        let ask = Ask {
            request,
            threads,
            limit,
        };
        let mut line = serde_json::to_string(&ask).map_err(|_| EngineError::Request)?;
        line.push('\n');
        let stdin = self.stdin.as_mut().ok_or(EngineError::Stopped)?;
        let sent = async {
            stdin.write_all(line.as_bytes()).await?;
            stdin.flush().await
        };
        sent.await.map_err(|_| EngineError::Stopped)?;
        let mut answer = String::new();
        let mut filter = WithoutThinking::default();
        loop {
            match self.said(SILENCE_LIMIT).await? {
                Said::Piece(text) => {
                    let shown = filter.push(&text);
                    if !shown.is_empty() {
                        piece(&shown);
                        answer.push_str(&shown);
                    }
                }
                Said::Done { tokens, micros } => {
                    return Ok(Answer {
                        text: answer,
                        tokens,
                        time: Duration::from_micros(micros),
                    });
                }
                Said::Failed(failure) => return Err(failure.into()),
                Said::Loaded { .. } => return Err(EngineError::Stopped),
            }
        }
    }

    /// The identifier of the process of the program, while it runs.
    pub fn id(&self) -> Option<u32> {
        self.child.id()
    }

    /// Ends the program as a fault would. It exists only in a debug build, for tests.
    #[cfg(debug_assertions)]
    pub fn kill_for_a_test(&mut self) {
        let _ = self.child.start_kill();
    }

    /// Closes the input of the program. It exists only in a debug build, for tests.
    #[cfg(debug_assertions)]
    pub fn close_input_for_a_test(&mut self) {
        self.stdin = None;
    }

    /// Waits until the program ended by itself.
    pub async fn ended(&mut self) {
        let _ = self.child.wait().await;
    }

    /// Stops the program and waits until the system took it away, so its memory is free
    /// when the call returns.
    pub async fn stop(mut self) {
        let _ = self.child.start_kill();
        let _ = timeout(EXIT_LIMIT, self.child.wait()).await;
    }

    async fn said(&mut self, limit: Duration) -> Result<Said, EngineError> {
        let line = match timeout(limit, self.lines.next_line()).await {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None) | Err(_)) => return Err(EngineError::Stopped),
            Err(_) => {
                let _ = self.child.start_kill();
                return Err(EngineError::Silent);
            }
        };
        serde_json::from_str(&line).map_err(|_| EngineError::Stopped)
    }
}

#[cfg(windows)]
const NO_WINDOW: u32 = 0x0800_0000;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Answer, Engine, EngineError};

    #[test]
    fn the_speed_of_an_answer_is_its_tokens_for_each_second() {
        let answer = Answer {
            text: String::new(),
            tokens: 50,
            time: Duration::from_millis(2500),
        };
        let at_once = Answer {
            time: Duration::ZERO,
            ..answer.clone()
        };

        assert!((answer.tokens_per_second() - 20.0).abs() < 1e-9);
        assert!(at_once.tokens_per_second().abs() < 1e-9);
    }

    #[tokio::test]
    async fn a_program_that_is_not_there_is_named() {
        let program = std::env::temp_dir().join("net-model-no-such-engine");

        let missing = Engine::start(&program, &program).await.unwrap_err();

        assert!(matches!(missing, EngineError::Missing { program: named } if named == program));
    }
}
