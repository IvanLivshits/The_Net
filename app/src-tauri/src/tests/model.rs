use std::path::{Path, PathBuf};

use net_core::{Error, LocalDirectory, Model, ModelDownloads, ModelList, ModelNote};
use net_model::testing::{Host, HostPlan};

use super::{
    calls::{ended, friends, talks},
    pairing::Machine,
};
use crate::session::{AppEvent, AssistantView, CallView, ModelSetup, RowState, sentence};

const TINY_SHA256: &str = "270cba1bd5109f42d03350f60406024560464db173c0e387d91f0426d3bd256d";
const GB: u64 = 1 << 30;

fn tiny_file() -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/net-engine/tests/stories260K.gguf");
    std::fs::read(path).unwrap()
}

fn program() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("binaries")
        .join(format!(
            "the-net-engine-{}{}",
            env!("TAURI_ENV_TARGET_TRIPLE"),
            std::env::consts::EXE_SUFFIX
        ))
}

fn tiny(url: String, sha256: &str) -> Model {
    Model {
        id: "tiny".to_string(),
        name: "Tiny".to_string(),
        file: "tiny.gguf".to_string(),
        bytes: tiny_file().len() as u64,
        memory: 8_000_000,
        from_memory: 0,
        licence: "MIT".to_string(),
        good_for: "Tests.".to_string(),
        url,
        sha256: sha256.to_string(),
        after_request: String::new(),
    }
}

fn models_dir(machine: &Machine) -> PathBuf {
    machine.dir.0.join("models")
}

fn with_models(machine: &Machine, models: Vec<Model>, free: fn(&Path) -> Option<u64>) {
    machine.session.set_models(ModelSetup {
        list: ModelList::of(models),
        dir: models_dir(machine),
        program: program(),
        machine: net_core::Machine {
            memory: 16 * GB,
            cores: 2,
        },
        free,
    });
}

fn much(_: &Path) -> Option<u64> {
    Some(u64::MAX)
}

fn little(_: &Path) -> Option<u64> {
    Some(310_000)
}

async fn hosted(name: &str, plan: HostPlan, sha256: &str) -> (Machine, Host) {
    let machine = Machine::new(name, &LocalDirectory::new());
    let host = plan.start().await.unwrap();
    with_models(&machine, vec![tiny(host.url("tiny.gguf"), sha256)], much);
    (machine, host)
}

fn with_the_tiny_model(name: &str) -> Machine {
    let machine = Machine::new(name, &LocalDirectory::new());
    with_models(
        &machine,
        vec![tiny(
            "http://127.0.0.1:9/tiny.gguf".to_string(),
            TINY_SHA256,
        )],
        much,
    );
    std::fs::create_dir_all(models_dir(&machine)).unwrap();
    std::fs::write(models_dir(&machine).join("tiny.gguf"), tiny_file()).unwrap();
    machine
}

async fn view(machine: &Machine) -> AssistantView {
    machine.session.model_view().await.unwrap()
}

async fn state(machine: &Machine) -> RowState {
    view(machine).await.models.remove(0).state
}

async fn settled(machine: &mut Machine) -> AssistantView {
    loop {
        let now = view(machine).await;
        let busy = matches!(
            now.models[0].state,
            RowState::Downloading { .. } | RowState::Checking { .. }
        );
        if !busy {
            return now;
        }
        the_models_changed(machine).await;
    }
}

async fn the_models_changed(machine: &mut Machine) {
    while !matches!(machine.events.recv().await, Some(AppEvent::Model)) {}
}

async fn progress(machine: &mut Machine) -> (String, u8) {
    loop {
        match machine.events.recv().await {
            Some(AppEvent::ModelProgress { id, line, percent }) => {
                assert_eq!(id, "tiny");
                return (line, percent);
            }
            Some(AppEvent::Model) => {
                panic!(
                    "the download ended before a report: {:?}",
                    view(machine).await.note
                )
            }
            _ => {}
        }
    }
}

fn kill(pid: u32) {
    let done = if cfg!(windows) {
        std::process::Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .output()
    } else {
        std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .output()
    };
    assert!(done.unwrap().status.success());
}

#[tokio::test]
async fn the_view_has_the_machine_the_three_models_and_the_one_that_fits_it() {
    let machine = Machine::new("model-view", &LocalDirectory::new());
    machine.session.set_models(ModelSetup {
        list: ModelList::built_in(),
        dir: models_dir(&machine),
        program: program(),
        machine: net_core::Machine {
            memory: 8 * GB,
            cores: 4,
        },
        free: much,
    });

    let view = view(&machine).await;

    assert_eq!(
        view.machine,
        "This machine has 8 GB of memory and 4 processor cores."
    );
    let rows: Vec<_> = view
        .models
        .iter()
        .map(|row| (row.name.as_str(), row.recommended, row.fit.is_some()))
        .collect();
    assert_eq!(
        rows,
        [
            ("Qwen3 0.6B", true, true),
            ("Qwen3 1.7B", false, false),
            ("Qwen3 4B", false, true)
        ]
    );
    assert!(view.models.iter().all(|row| row.state == RowState::Absent));
    assert_eq!(
        view.models[0].path,
        models_dir(&machine)
            .join("Qwen3-0.6B-Q8_0.gguf")
            .display()
            .to_string()
    );
    assert_eq!(view.request, Model::TRIAL_REQUEST);
    assert_eq!(view.running, None);
    assert!(!models_dir(&machine).exists());
}

#[tokio::test]
async fn a_download_without_the_answer_of_the_person_is_refused_and_asks_no_host() {
    let (machine, host) = hosted("model-no-consent", HostPlan::of(tiny_file()), TINY_SHA256).await;

    let refused = machine.session.model_download("tiny".into()).await;

    assert_eq!(
        refused.unwrap_err(),
        sentence(&Error::ModelDownloadsNotAllowed.to_string())
    );
    assert!(host.starts().is_empty());
    assert_eq!(state(&machine).await, RowState::Absent);
}

#[tokio::test]
async fn the_person_is_asked_one_time_and_the_answer_stays_on_the_device() {
    let machine = Machine::new("model-consent", &LocalDirectory::new());
    with_models(&machine, Vec::new(), much);

    let before = view(&machine).await;
    let after = machine.session.model_allow().await.unwrap();

    let asked = before.consent.unwrap();
    assert_eq!(asked.hosts, ModelDownloads::notice().hosts);
    assert_eq!(asked.sees, ModelDownloads::notice().sees);
    assert_eq!(after.consent, None);
    assert_eq!(
        machine.locations().model_downloads().unwrap(),
        Some(ModelDownloads::Allowed)
    );
    let next = crate::session::Session::new(
        machine.locations(),
        machine.dir.small(),
        net_core::Discovery::Local(LocalDirectory::new()),
    );
    assert_eq!(next.model_view().await.unwrap().consent, None);
}

#[tokio::test]
async fn a_model_outside_the_list_is_refused_by_each_command() {
    let (machine, host) = hosted("model-not-listed", HostPlan::of(tiny_file()), TINY_SHA256).await;
    machine.session.model_allow().await.unwrap();
    let not_listed = |id: &str| sentence(&Error::ModelNotListed { id: id.into() }.to_string());
    let outside = models_dir(&machine)
        .join("../other.gguf")
        .display()
        .to_string();
    let session = &machine.session;

    assert_eq!(
        session.model_download(outside.clone()).await.unwrap_err(),
        not_listed(&outside)
    );
    assert_eq!(
        session
            .model_ask(outside.clone(), "Hello".into())
            .await
            .unwrap_err(),
        not_listed(&outside)
    );
    assert_eq!(
        session.model_delete("other".into()).await.unwrap_err(),
        not_listed("other")
    );
    assert_eq!(
        session.model_cancel("other".into()).await.unwrap_err(),
        not_listed("other")
    );
    assert!(host.starts().is_empty());
}

#[tokio::test]
async fn a_download_brings_the_file_reports_its_way_and_ends_with_the_model_there() {
    let (mut machine, host) =
        hosted("model-download", HostPlan::of(tiny_file()), TINY_SHA256).await;
    machine.session.model_allow().await.unwrap();

    machine.session.model_download("tiny".into()).await.unwrap();
    let (line, percent) = progress(&mut machine).await;
    let view = settled(&mut machine).await;

    assert!(line.contains(" of 1 MB, "), "{line}");
    assert!(line.ends_with(" per second"), "{line}");
    assert!(percent <= 100);
    assert_eq!(view.models[0].state, RowState::There);
    assert_eq!(view.note, None);
    assert_eq!(std::fs::read(&view.models[0].path).unwrap(), tiny_file());
    assert!(!models_dir(&machine).join("tiny.gguf.part").exists());
    assert_eq!(host.starts(), [0]);
}

#[tokio::test]
async fn a_file_with_another_hash_is_deleted_and_the_screen_says_so() {
    let wrong = "0".repeat(64);
    let (mut machine, _host) = hosted("model-wrong-hash", HostPlan::of(tiny_file()), &wrong).await;
    machine.session.model_allow().await.unwrap();

    machine.session.model_download("tiny".into()).await.unwrap();
    let view = settled(&mut machine).await;

    let note = view.note.unwrap();
    assert!(note.contains("SHA-256 is different"), "{note}");
    assert!(note.contains("deleted"), "{note}");
    assert_eq!(view.models[0].state, RowState::Absent);
    assert_eq!(std::fs::read_dir(models_dir(&machine)).unwrap().count(), 0);
}

#[tokio::test]
async fn a_paused_download_keeps_its_part_and_goes_on_from_it() {
    let plan = HostPlan::of(tiny_file()).hold_the_first_at(400_000);
    let (mut machine, host) = hosted("model-pause", plan, TINY_SHA256).await;
    machine.session.model_allow().await.unwrap();
    machine.session.model_download("tiny".into()).await.unwrap();
    progress(&mut machine).await;

    let paused = machine.session.model_pause().await.unwrap();

    let kept = std::fs::metadata(models_dir(&machine).join("tiny.gguf.part"))
        .unwrap()
        .len();
    assert!(kept > 0 && kept <= 400_000, "{kept}");
    assert!(matches!(paused.models[0].state, RowState::Part { .. }));
    assert_eq!(paused.note.as_deref(), Some(ModelNote::Paused.explain()));

    machine.session.model_download("tiny".into()).await.unwrap();
    let view = settled(&mut machine).await;

    assert_eq!(view.models[0].state, RowState::There);
    assert_eq!(host.starts(), [0, kept]);
}

#[tokio::test]
async fn a_part_of_a_session_that_closed_is_continued_by_the_next_one() {
    let (mut machine, host) = hosted("model-resume", HostPlan::of(tiny_file()), TINY_SHA256).await;
    machine.session.model_allow().await.unwrap();
    std::fs::create_dir_all(models_dir(&machine)).unwrap();
    std::fs::write(
        models_dir(&machine).join("tiny.gguf.part"),
        &tiny_file()[..500_000],
    )
    .unwrap();

    let before = state(&machine).await;
    machine.session.model_download("tiny".into()).await.unwrap();
    let view = settled(&mut machine).await;

    assert_eq!(
        before,
        RowState::Part {
            line: "500 kB of 1 MB, 42 %".into(),
            percent: 42
        }
    );
    assert_eq!(view.models[0].state, RowState::There);
    assert_eq!(host.starts(), [500_000]);
}

#[tokio::test]
async fn a_cancelled_download_leaves_no_part() {
    let plan = HostPlan::of(tiny_file()).hold_the_first_at(400_000);
    let (mut machine, _host) = hosted("model-cancel", plan, TINY_SHA256).await;
    machine.session.model_allow().await.unwrap();
    machine.session.model_download("tiny".into()).await.unwrap();
    progress(&mut machine).await;

    let view = machine.session.model_cancel("tiny".into()).await.unwrap();

    assert_eq!(view.models[0].state, RowState::Absent);
    assert_eq!(view.note, None);
    assert_eq!(std::fs::read_dir(models_dir(&machine)).unwrap().count(), 0);
}

#[tokio::test]
async fn a_cut_connection_is_said_and_the_next_download_goes_on_from_the_part() {
    let plan = HostPlan::of(tiny_file()).cut_the_first_at(300_000);
    let (mut machine, host) = hosted("model-cut", plan, TINY_SHA256).await;
    machine.session.model_allow().await.unwrap();

    machine.session.model_download("tiny".into()).await.unwrap();
    let cut = settled(&mut machine).await;

    assert_eq!(cut.note.as_deref(), Some(ModelNote::DownloadCut.explain()));
    assert!(matches!(cut.models[0].state, RowState::Part { .. }));

    machine.session.model_download("tiny".into()).await.unwrap();
    let view = settled(&mut machine).await;

    assert_eq!(view.models[0].state, RowState::There);
    assert_eq!(view.note, None);
    assert_eq!(host.starts(), [0, 300_000]);
}

#[tokio::test]
async fn a_host_that_refuses_is_said_and_nothing_is_stored() {
    let plan = HostPlan::of(tiny_file()).status(401);
    let (mut machine, _host) = hosted("model-refused", plan, TINY_SHA256).await;
    machine.session.model_allow().await.unwrap();

    machine.session.model_download("tiny".into()).await.unwrap();
    let view = settled(&mut machine).await;

    assert_eq!(view.note.as_deref(), Some(ModelNote::HostRefused.explain()));
    assert_eq!(view.models[0].state, RowState::Absent);
    assert_eq!(std::fs::read_dir(models_dir(&machine)).unwrap().count(), 0);
}

#[tokio::test]
async fn too_little_free_space_stops_the_download_before_it_asks_the_host() {
    let machine = Machine::new("model-no-room", &LocalDirectory::new());
    let host = HostPlan::of(tiny_file()).start().await.unwrap();
    with_models(
        &machine,
        vec![tiny(host.url("tiny.gguf"), TINY_SHA256)],
        little,
    );
    machine.session.model_allow().await.unwrap();

    let refused = machine.session.model_download("tiny".into()).await;

    assert_eq!(
        refused.unwrap_err(),
        "Not enough free space for the model: the file needs 1 MB, and 310 kB is free."
    );
    assert!(host.starts().is_empty());
    assert_eq!(state(&machine).await, RowState::Absent);
}

#[tokio::test]
async fn the_trial_streams_an_answer_and_gives_the_three_numbers() {
    let mut machine = with_the_tiny_model("model-trial");

    let trial = machine
        .session
        .model_ask("tiny".into(), "Once upon a time".into())
        .await
        .unwrap();

    let mut pieces = String::new();
    while let Ok(event) = machine.events.try_recv() {
        if let AppEvent::ModelPiece { text } = event {
            pieces.push_str(&text);
        }
    }
    assert!(!trial.answer.trim().is_empty());
    assert_eq!(pieces, trial.answer);
    let labels: Vec<_> = trial.numbers.iter().map(|number| number.label).collect();
    assert_eq!(labels, ["Load time", "Memory of the engine", "Speed"]);
    assert!(trial.numbers.iter().all(|number| !number.value.is_empty()));
    assert!(trial.numbers[2].value.ends_with(" tokens per second"));
    assert_eq!(view(&machine).await.running.as_deref(), Some("tiny"));
    machine.session.model_close().await;
}

#[tokio::test]
async fn a_model_that_is_not_on_the_machine_gives_no_trial() {
    let (machine, _host) = hosted("model-not-there", HostPlan::of(tiny_file()), TINY_SHA256).await;

    let refused = machine
        .session
        .model_ask("tiny".into(), "Once".into())
        .await;

    assert_eq!(refused.unwrap_err(), ModelNote::NotThere.explain());
    assert_eq!(machine.session.engine_pid(), None);
}

#[tokio::test]
async fn a_build_without_the_program_of_the_engine_says_so() {
    let machine = with_the_tiny_model("model-no-engine");
    machine.session.set_models(ModelSetup {
        list: ModelList::of(vec![tiny(String::new(), TINY_SHA256)]),
        dir: models_dir(&machine),
        program: machine.dir.0.join("no-engine-here"),
        machine: net_core::Machine {
            memory: 16 * GB,
            cores: 2,
        },
        free: much,
    });

    let refused = machine
        .session
        .model_ask("tiny".into(), "Once".into())
        .await;

    assert_eq!(refused.unwrap_err(), ModelNote::EngineMissing.explain());
}

#[tokio::test]
async fn leaving_the_screen_stops_the_engine_and_its_memory_is_free_at_once() {
    let machine = with_the_tiny_model("model-close");
    let session = &machine.session;
    session
        .model_ask("tiny".into(), "Once".into())
        .await
        .unwrap();
    let pid = session.engine_pid().unwrap();
    assert!(net_model::memory_of(pid).is_some());

    session.model_close().await;

    assert_eq!(net_model::memory_of(pid), None);
    assert_eq!(session.engine_pid(), None);
    assert_eq!(view(&machine).await.running, None);
}

#[tokio::test]
async fn an_engine_that_dies_is_said_and_the_app_goes_on() {
    let mut machine = with_the_tiny_model("model-died");
    let session = std::sync::Arc::clone(&machine.session);
    session
        .model_ask("tiny".into(), "Once".into())
        .await
        .unwrap();

    kill(session.engine_pid().unwrap());
    the_models_changed(&mut machine).await;

    let view = view(&machine).await;
    assert_eq!(
        view.note.as_deref(),
        Some(ModelNote::EngineStopped.explain())
    );
    assert_eq!(view.running, None);
    assert!(session.sound_view().await.is_ok());
    assert!(
        session
            .model_ask("tiny".into(), "Once".into())
            .await
            .is_ok()
    );
    session.model_close().await;
}

#[tokio::test]
async fn an_engine_that_dies_does_not_touch_a_call_in_progress() {
    let mut pair = friends("model-call").await;
    talks(&mut pair).await;
    with_models(&pair.alice, vec![tiny(String::new(), TINY_SHA256)], much);
    std::fs::create_dir_all(models_dir(&pair.alice)).unwrap();
    std::fs::write(models_dir(&pair.alice).join("tiny.gguf"), tiny_file()).unwrap();
    let session = std::sync::Arc::clone(&pair.alice.session);
    session
        .model_ask("tiny".into(), "Once".into())
        .await
        .unwrap();

    kill(session.engine_pid().unwrap());
    loop {
        match pair.alice.events.recv().await.unwrap() {
            AppEvent::Model => break,
            AppEvent::Call { call } => {
                assert!(!matches!(call, CallView::Ended { .. }), "{call:?}");
            }
            _ => {}
        }
    }

    session.call_hang_up();
    ended(&mut pair.alice).await;
    ended(&mut pair.bob).await;
}

#[tokio::test]
async fn a_deleted_model_leaves_no_file_and_stops_its_engine() {
    let machine = with_the_tiny_model("model-delete");
    let session = &machine.session;
    session
        .model_ask("tiny".into(), "Once".into())
        .await
        .unwrap();
    let pid = session.engine_pid().unwrap();

    let view = session.model_delete("tiny".into()).await.unwrap();

    assert_eq!(view.models[0].state, RowState::Absent);
    assert_eq!(view.note.as_deref(), Some(ModelNote::Deleted.explain()));
    assert_eq!(view.running, None);
    assert_eq!(net_model::memory_of(pid), None);
    assert_eq!(std::fs::read_dir(models_dir(&machine)).unwrap().count(), 0);
}
