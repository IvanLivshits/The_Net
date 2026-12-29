#![expect(clippy::unwrap_used, reason = "a helper of a test may stop the test")]

use std::path::{Path, PathBuf};

use net_model::{Engine, EngineError};

const PROGRAM: &str = env!("CARGO_BIN_EXE_the-net-engine");

fn tiny_model() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/stories260K.gguf")
}

async fn started() -> Engine {
    Engine::start(Path::new(PROGRAM), &tiny_model())
        .await
        .unwrap()
}

#[tokio::test]
async fn the_engine_loads_a_model_and_streams_an_answer() {
    let mut engine = started().await;
    let mut pieces = Vec::new();

    let answer = engine
        .ask("Once upon a time", 1, 24, |piece| {
            pieces.push(piece.to_string())
        })
        .await
        .unwrap();

    assert!(!answer.text.trim().is_empty());
    assert_eq!(pieces.concat(), answer.text);
    assert!(pieces.len() > 1);
    assert!(answer.tokens > 0 && answer.tokens <= 24);
    assert!(answer.tokens_per_second() > 0.0);
    assert!(engine.memory().is_some_and(|bytes| bytes > 0));
    engine.stop().await;
}

#[tokio::test]
async fn the_engine_answers_a_second_request() {
    let mut engine = started().await;

    let first = engine.ask("The little dog", 1, 8, |_| {}).await.unwrap();
    let second = engine.ask("One day a girl", 2, 8, |_| {}).await.unwrap();

    assert!(first.tokens > 0);
    assert!(second.tokens > 0);
    engine.stop().await;
}

#[tokio::test]
async fn a_request_longer_than_the_room_of_the_model_is_refused_and_the_engine_goes_on() {
    let mut engine = started().await;
    let long = "word ".repeat(4000);

    let refused = engine.ask(&long, 1, 8, |_| {}).await;
    let next = engine.ask("Once", 1, 4, |_| {}).await;

    assert!(matches!(refused, Err(EngineError::Request)));
    assert!(next.is_ok());
    engine.stop().await;
}

#[tokio::test]
async fn a_file_that_is_no_model_is_refused() {
    let no_model = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/stories260K.md");

    let refused = Engine::start(Path::new(PROGRAM), &no_model).await;

    assert!(matches!(refused, Err(EngineError::Model)));
}

#[tokio::test]
async fn a_file_that_is_not_there_is_refused() {
    let missing = std::env::temp_dir().join("net-engine-no-such-model.gguf");

    let refused = Engine::start(Path::new(PROGRAM), &missing).await;

    assert!(matches!(refused, Err(EngineError::Model)));
}

#[tokio::test]
async fn a_stopped_engine_is_gone_when_the_stop_returns() {
    let engine = started().await;
    let pid = engine.id().unwrap();

    engine.stop().await;

    assert_eq!(net_model::memory_of(pid), None);
}

#[tokio::test]
async fn an_engine_that_died_says_so_at_the_next_request() {
    let mut engine = started().await;
    engine.kill_for_a_test();
    engine.ended().await;

    let stopped = engine.ask("Once", 1, 4, |_| {}).await;

    assert!(matches!(stopped, Err(EngineError::Stopped)));
}

#[tokio::test]
async fn the_engine_ends_when_its_input_closes() {
    let mut engine = started().await;

    engine.close_input_for_a_test();
    engine.ended().await;

    assert!(matches!(
        engine.ask("Once", 1, 4, |_| {}).await,
        Err(EngineError::Stopped)
    ));
}
