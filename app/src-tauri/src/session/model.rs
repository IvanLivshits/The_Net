use std::{
    path::{Path, PathBuf},
    sync::{Arc, Weak},
    time::{Duration, Instant},
};

use net_core::{
    Error, Locations, Machine, Model, ModelDownloads, ModelFit, ModelList, ModelNote,
    ModelProgress, TrialNumbers,
};
use net_model::{DownloadError, Engine, EngineError, Fetched};
use serde::Serialize;
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

use super::{AppEvent, Session, blocking, numbers::Value, sentence, sound::told};

const ANSWER_LIMIT: u32 = 256;
const BETWEEN_PROGRESS: Duration = Duration::from_millis(200);
#[cfg(windows)]
const PROGRAM: &str = "the-net-engine.exe";
#[cfg(not(windows))]
const PROGRAM: &str = "the-net-engine";

pub struct ModelSetup {
    pub list: ModelList,
    pub dir: PathBuf,
    pub program: PathBuf,
    pub machine: Machine,
    pub free: fn(&Path) -> Option<u64>,
}

impl ModelSetup {
    fn of_this_machine() -> Self {
        let beside = std::env::current_exe()
            .ok()
            .and_then(|program| program.parent().map(Path::to_path_buf))
            .unwrap_or_default();
        Self {
            list: ModelList::built_in(),
            dir: Locations::models_dir(),
            program: beside.join(PROGRAM),
            machine: Machine {
                memory: net_model::memory(),
                cores: net_model::cores(),
            },
            free: net_model::free_space,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConsentView {
    pub source: &'static str,
    pub hosts: &'static [&'static str],
    pub sees: &'static [&'static str],
    pub cannot_see: &'static [&'static str],
    pub after: &'static str,
    pub asked_once: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RowState {
    Absent,
    Part { line: String, percent: u8 },
    Downloading { line: String, percent: u8 },
    Checking { line: &'static str },
    There,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelRow {
    pub id: String,
    pub name: String,
    pub size: String,
    pub good_for: String,
    pub licence: String,
    pub fit: Option<&'static str>,
    pub recommended: bool,
    pub state: RowState,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssistantView {
    pub machine: String,
    pub consent: Option<ConsentView>,
    pub models: Vec<ModelRow>,
    pub note: Option<String>,
    pub request: &'static str,
    pub running: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrialView {
    pub answer: String,
    pub numbers: Vec<Value>,
}

#[derive(Default)]
pub(super) struct ModelDesk {
    setup: Option<Arc<ModelSetup>>,
    download: Option<Download>,
    checking: Option<String>,
    engine: Option<Running>,
    engines: u64,
    note: Option<String>,
}

struct Download {
    id: String,
    task: JoinHandle<()>,
    progress: ModelProgress,
    told: Option<Instant>,
}

struct Running {
    id: String,
    number: u64,
    #[cfg(test)]
    pid: Option<u32>,
    jobs: mpsc::Sender<Job>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

struct Job {
    request: String,
    reply: oneshot::Sender<Result<TrialView, String>>,
}

fn consent() -> ConsentView {
    let notice = ModelDownloads::notice();
    ConsentView {
        source: notice.source,
        hosts: notice.hosts,
        sees: notice.sees,
        cannot_see: notice.cannot_see,
        after: notice.after,
        asked_once: notice.asked_once,
    }
}

fn note(note: ModelNote) -> String {
    note.explain().to_string()
}

fn of_engine(error: &EngineError) -> String {
    note(match error {
        EngineError::Missing { .. } => ModelNote::EngineMissing,
        EngineError::Processor => ModelNote::ProcessorTooOld,
        EngineError::Model => ModelNote::EngineFailed,
        EngineError::Request => ModelNote::RequestRefused,
        EngineError::Start(_) | EngineError::Stopped | EngineError::Silent => {
            ModelNote::EngineStopped
        }
    })
}

fn of_download(error: &DownloadError) -> String {
    match error {
        DownloadError::Cut => note(ModelNote::DownloadCut),
        DownloadError::Refused { .. } | DownloadError::NotTheFile => note(ModelNote::HostRefused),
        DownloadError::File { .. } | DownloadError::Client(_) => sentence(&error.to_string()),
    }
}

impl Session {
    #[cfg(test)]
    pub fn set_models(&self, setup: ModelSetup) {
        self.inner().models.setup = Some(Arc::new(setup));
    }

    #[cfg(test)]
    pub fn engine_pid(&self) -> Option<u32> {
        self.inner()
            .models
            .engine
            .as_ref()
            .and_then(|engine| engine.pid)
    }

    fn models(&self) -> Arc<ModelSetup> {
        if let Some(setup) = self.inner().models.setup.clone() {
            return setup;
        }
        let made = Arc::new(ModelSetup::of_this_machine());
        Arc::clone(self.inner().models.setup.get_or_insert(made))
    }

    pub async fn model_view(self: &Arc<Self>) -> Result<AssistantView, String> {
        let session = Arc::clone(self);
        blocking(move || session.model_view_now()).await
    }

    fn model_view_now(&self) -> Result<AssistantView, String> {
        let setup = self.models();
        let allowed = self.locations().model_downloads().map_err(told)?;
        let fits = setup.list.fits(&setup.machine);
        let mut found = None;
        let mut models = Vec::new();
        for (model, fit) in setup.list.models().iter().zip(fits) {
            let state = match self.row_state(model, &setup.dir) {
                Ok(state) => state,
                Err(error) => {
                    found = Some(told(error));
                    RowState::Absent
                }
            };
            models.push(ModelRow {
                id: model.id.clone(),
                name: model.name.clone(),
                size: model.size_line(),
                good_for: model.good_for.clone(),
                licence: model.licence.clone(),
                fit: fit.explain(),
                recommended: fit == ModelFit::Recommended,
                state,
                path: model.path(&setup.dir).display().to_string(),
            });
        }
        let mut inner = self.inner();
        if found.is_some() {
            inner.models.note = found;
        }
        Ok(AssistantView {
            machine: setup.machine.line(),
            consent: allowed.is_none().then(consent),
            models,
            note: inner.models.note.clone(),
            request: Model::TRIAL_REQUEST,
            running: inner.models.engine.as_ref().map(|engine| engine.id.clone()),
        })
    }

    fn row_state(&self, model: &Model, dir: &Path) -> Result<RowState, Error> {
        {
            let inner = self.inner();
            if let Some(download) = &inner.models.download
                && download.id == model.id
            {
                return Ok(RowState::Downloading {
                    line: download.progress.line(),
                    percent: download.progress.percent(),
                });
            }
            if inner.models.checking.as_deref() == Some(&model.id) {
                return Ok(RowState::Checking {
                    line: ModelNote::Checking.explain(),
                });
            }
        }
        if model.is_there(dir)? {
            return Ok(RowState::There);
        }
        let progress = ModelProgress {
            fetched: model.fetched(dir),
            total: model.bytes,
            per_second: 0,
        };
        Ok(match progress.fetched {
            0 => RowState::Absent,
            _ => RowState::Part {
                line: progress.kept(),
                percent: progress.percent(),
            },
        })
    }

    pub async fn model_allow(self: &Arc<Self>) -> Result<AssistantView, String> {
        let session = Arc::clone(self);
        blocking(move || {
            let locations = session.locations();
            if let Some(dir) = locations.model_downloads_file().parent() {
                std::fs::create_dir_all(dir).map_err(|error| sentence(&error.to_string()))?;
            }
            locations.allow_model_downloads().map_err(told)?;
            session.model_view_now()
        })
        .await
    }

    pub async fn model_download(self: &Arc<Self>, id: String) -> Result<AssistantView, String> {
        let setup = self.models();
        let model = setup.list.find(&id).map_err(told)?.clone();
        self.stop_download(None).await;
        let session = Arc::clone(self);
        let (dir, free) = (setup.dir.clone(), setup.free);
        let checked = model.clone();
        let there = blocking(move || {
            if session
                .locations()
                .model_downloads()
                .map_err(told)?
                .is_none()
            {
                return Err(told(Error::ModelDownloadsNotAllowed));
            }
            std::fs::create_dir_all(&dir).map_err(|error| sentence(&error.to_string()))?;
            if checked.is_there(&dir).map_err(told)? {
                return Ok(true);
            }
            match free(&dir) {
                Some(free) => checked.room(&dir, free).map_err(told).map(|()| false),
                None => Ok(false),
            }
        })
        .await?;
        if !there {
            self.start_download(&setup, model);
        }
        self.model_view().await
    }

    fn start_download(self: &Arc<Self>, setup: &Arc<ModelSetup>, model: Model) {
        let progress = ModelProgress {
            fetched: model.fetched(&setup.dir),
            total: model.bytes,
            per_second: 0,
        };
        let id = model.id.clone();
        let mut inner = self.inner();
        inner.models.note = None;
        let task = tokio::spawn(download(Arc::downgrade(self), model, setup.dir.clone()));
        inner.models.download = Some(Download {
            id,
            task,
            progress,
            told: None,
        });
    }

    async fn stop_download(&self, only: Option<&str>) {
        let download = {
            let mut inner = self.inner();
            let wanted = inner
                .models
                .download
                .as_ref()
                .is_some_and(|download| only.is_none_or(|id| download.id == id));
            if wanted {
                inner.models.download.take()
            } else {
                None
            }
        };
        if let Some(download) = download {
            download.task.abort();
            let _ = download.task.await;
        }
    }

    pub async fn model_pause(self: &Arc<Self>) -> Result<AssistantView, String> {
        self.stop_download(None).await;
        self.inner().models.note = Some(note(ModelNote::Paused));
        self.model_view().await
    }

    pub async fn model_cancel(self: &Arc<Self>, id: String) -> Result<AssistantView, String> {
        let setup = self.models();
        let model = setup.list.find(&id).map_err(told)?.clone();
        self.stop_download(Some(&id)).await;
        let part = model.part(&setup.dir);
        blocking(move || match std::fs::remove_file(&part) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(sentence(&error.to_string()))
            }
            _ => Ok(()),
        })
        .await?;
        self.inner().models.note = None;
        self.model_view().await
    }

    pub async fn model_delete(self: &Arc<Self>, id: String) -> Result<AssistantView, String> {
        let setup = self.models();
        let model = setup.list.find(&id).map_err(told)?.clone();
        self.stop_download(Some(&id)).await;
        self.stop_engine(Some(&id)).await;
        let dir = setup.dir.clone();
        blocking(move || model.delete(&dir).map_err(told)).await?;
        self.inner().models.note = Some(note(ModelNote::Deleted));
        self.model_view().await
    }

    pub async fn model_ask(
        self: &Arc<Self>,
        id: String,
        request: String,
    ) -> Result<TrialView, String> {
        let setup = self.models();
        let model = setup.list.find(&id).map_err(told)?.clone();
        let jobs = match self.engine_jobs(&id) {
            Some(jobs) => jobs,
            None => self.start_engine(&setup, &model).await?,
        };
        let (reply, answered) = oneshot::channel();
        let job = Job {
            request: model.trial_request(&request),
            reply,
        };
        let stopped = || note(ModelNote::EngineStopped);
        jobs.send(job).await.map_err(|_| stopped())?;
        answered.await.map_err(|_| stopped())?
    }

    fn engine_jobs(&self, id: &str) -> Option<mpsc::Sender<Job>> {
        let inner = self.inner();
        let engine = inner.models.engine.as_ref()?;
        (engine.id == id).then(|| engine.jobs.clone())
    }

    async fn start_engine(
        self: &Arc<Self>,
        setup: &Arc<ModelSetup>,
        model: &Model,
    ) -> Result<mpsc::Sender<Job>, String> {
        self.stop_engine(None).await;
        let (checked, dir) = (model.clone(), setup.dir.clone());
        if !blocking(move || checked.is_there(&dir).map_err(told)).await? {
            return Err(note(ModelNote::NotThere));
        }
        let engine = Engine::start(&setup.program, &model.path(&setup.dir))
            .await
            .map_err(|error| of_engine(&error))?;
        let (jobs, taken) = mpsc::channel(1);
        let (stop, stopped) = oneshot::channel();
        let mut inner = self.inner();
        inner.models.engines += 1;
        inner.models.note = None;
        let number = inner.models.engines;
        let serving = Serving {
            session: Arc::downgrade(self),
            number,
            threads: setup.machine.engine_threads(),
        };
        inner.models.engine = Some(Running {
            id: model.id.clone(),
            number,
            #[cfg(test)]
            pid: engine.id(),
            jobs: jobs.clone(),
            stop,
            task: tokio::spawn(serving.serve(engine, taken, stopped)),
        });
        Ok(jobs)
    }

    async fn stop_engine(&self, only: Option<&str>) {
        let engine = {
            let mut inner = self.inner();
            let wanted = inner
                .models
                .engine
                .as_ref()
                .is_some_and(|engine| only.is_none_or(|id| engine.id == id));
            if wanted {
                inner.models.engine.take()
            } else {
                None
            }
        };
        if let Some(engine) = engine {
            let _ = engine.stop.send(());
            let _ = engine.task.await;
        }
    }

    pub async fn model_close(&self) {
        self.stop_engine(None).await;
    }

    fn engine_ended(&self, number: u64) {
        {
            let mut inner = self.inner();
            if inner.models.engine.as_ref().map(|engine| engine.number) != Some(number) {
                return;
            }
            inner.models.engine = None;
            inner.models.note = Some(note(ModelNote::EngineStopped));
        }
        self.emit(AppEvent::Model);
    }

    fn download_went(&self, id: &str, fetched: Fetched) {
        let progress = {
            let mut inner = self.inner();
            let Some(download) = inner.models.download.as_mut().filter(|now| now.id == id) else {
                return;
            };
            download.progress.fetched = fetched.bytes;
            download.progress.per_second = fetched.per_second;
            let now = Instant::now();
            let due = download
                .told
                .is_none_or(|told| now.duration_since(told) >= BETWEEN_PROGRESS);
            if !due {
                return;
            }
            download.told = Some(now);
            download.progress
        };
        self.emit(AppEvent::ModelProgress {
            id: id.to_string(),
            line: progress.line(),
            percent: progress.percent(),
        });
    }

    fn download_ended(&self, id: &str, checking: bool, said: Option<String>) {
        {
            let mut inner = self.inner();
            if inner
                .models
                .download
                .as_ref()
                .is_some_and(|now| now.id == id)
            {
                inner.models.download = None;
            }
            inner.models.checking = checking.then(|| id.to_string());
            if said.is_some() {
                inner.models.note = said;
            }
        }
        self.emit(AppEvent::Model);
    }
}

async fn download(session: Weak<Session>, model: Model, dir: PathBuf) {
    let fetched = match net_model::client() {
        Ok(client) => {
            let report = |fetched| {
                if let Some(session) = session.upgrade() {
                    session.download_went(&model.id, fetched);
                }
            };
            net_model::fetch(&client, &model.url, &model.part(&dir), model.bytes, report).await
        }
        Err(error) => Err(error),
    };
    let Some(session) = session.upgrade() else {
        return;
    };
    if let Err(error) = fetched {
        session.download_ended(&model.id, false, Some(of_download(&error)));
        return;
    }
    session.download_ended(&model.id, true, None);
    let checked = model.clone();
    let accepted = blocking(move || checked.accept(&dir).map_err(told)).await;
    session.download_ended(&model.id, false, accepted.err());
}

struct Serving {
    session: Weak<Session>,
    number: u64,
    threads: usize,
}

impl Serving {
    async fn serve(
        self,
        mut engine: Engine,
        mut jobs: mpsc::Receiver<Job>,
        mut stop: oneshot::Receiver<()>,
    ) {
        loop {
            let job = tokio::select! {
                _ = &mut stop => break,
                () = engine.ended() => return self.ended(),
                job = jobs.recv() => job,
            };
            let Some(job) = job else {
                break;
            };
            let piece = |text: &str| {
                if let Some(session) = self.session.upgrade() {
                    session.emit(AppEvent::ModelPiece {
                        text: text.to_string(),
                    });
                }
            };
            let answered = tokio::select! {
                _ = &mut stop => break,
                answered = engine.ask(&job.request, self.threads, ANSWER_LIMIT, piece) => answered,
            };
            match answered {
                Ok(answer) => {
                    let numbers = TrialNumbers {
                        load: engine.load_time(),
                        memory: engine.memory().unwrap_or(0),
                        tokens_per_second: answer.tokens_per_second(),
                    };
                    let numbers = numbers
                        .lines()
                        .into_iter()
                        .map(|(label, value)| Value { label, value })
                        .collect();
                    let _ = job.reply.send(Ok(TrialView {
                        answer: answer.text,
                        numbers,
                    }));
                }
                Err(error @ EngineError::Request) => {
                    let _ = job.reply.send(Err(of_engine(&error)));
                }
                Err(error) => {
                    let _ = job.reply.send(Err(of_engine(&error)));
                    engine.stop().await;
                    return self.ended();
                }
            }
        }
        engine.stop().await;
    }

    fn ended(&self) {
        if let Some(session) = self.session.upgrade() {
            session.engine_ended(self.number);
        }
    }
}
