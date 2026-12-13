use std::{
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use net_core::{
    DeviceActions, DeviceName, DeviceRole, Discovery, Error, Events, Identity, Invite, Locations,
    NetEvent, Node, NodeId, PairSide, Passphrase, RootStore,
};
use serde::Serialize;
use tokio::{
    sync::oneshot,
    task::{JoinHandle, spawn_blocking},
    time::{Instant, timeout, timeout_at},
};
use zeroize::Zeroizing;

use crate::{
    bridge::{IdentityState, read_identity},
    qr::{Qr, of_invite},
};

const OUTCOME_TIMEOUT: Duration = Duration::from_secs(30);
const NO_OUTCOME: &str = "The result of the pairing is not known. Look at the new device.";
const NO_NODE: &str = "The node of this device does not run.";
const NO_INVITE: &str = "No device waits for an answer.";
const NO_QR: &str = "The invite does not fit a QR code.";
const BUSY: &str = "This device already joins a person.";
const STOPPED: &str = "The pairing was stopped.";
const HAS_IDENTITY: &str = "This device already has an identity.";

pub type Sink = Arc<dyn Fn(AppEvent) + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeState {
    Stopped,
    Starting,
    Online,
    Local,
    Offline,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AppEvent {
    Node {
        state: NodeState,
        message: Option<String>,
    },
    PairRequest {
        device: String,
        name: String,
        code: String,
    },
    Paired {
        name: String,
    },
    PairEnded {
        text: String,
    },
    JoinCode {
        code: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InviteShown {
    pub text: String,
    pub qr: Qr,
    pub minutes: u64,
}

struct Hosted {
    task: JoinHandle<()>,
    answer: Option<oneshot::Sender<Option<DeviceName>>>,
}

struct Inner {
    sink: Option<Sink>,
    state: (NodeState, Option<String>),
    node: Option<Arc<Node>>,
    watching: Option<JoinHandle<()>>,
    hosted: Option<Hosted>,
    joining: Option<JoinHandle<()>>,
}

pub struct Session {
    locations: Locations,
    store: RootStore,
    discovery: Discovery,
    inner: Mutex<Inner>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Session(..)")
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0)
}

fn state_of(event: &NetEvent) -> Option<NodeState> {
    match event {
        NetEvent::LocalMode => Some(NodeState::Local),
        NetEvent::Online { .. } => Some(NodeState::Online),
        NetEvent::RelayUnreachable => Some(NodeState::Offline),
        _ => None,
    }
}

fn role_of(role: &str) -> Option<DeviceRole> {
    match role {
        "full" => Some(DeviceRole::Full),
        "limited" => Some(DeviceRole::Limited(DeviceActions::none())),
        _ => None,
    }
}

pub fn told(error: &Error, side: PairSide) -> String {
    match error {
        Error::PairRefused(reason) | Error::PairFailed(reason) => reason.explain(side),
        other => sentence(&other.to_string()),
    }
}

pub fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let rest = chars.as_str();
    let end = if rest.ends_with('.') { "" } else { "." };
    format!("{}{rest}{end}", first.to_uppercase())
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    spawn_blocking(work)
        .await
        .unwrap_or_else(|error| Err(sentence(&error.to_string())))
}

impl Session {
    pub fn new(locations: Locations, store: RootStore, discovery: Discovery) -> Arc<Self> {
        Arc::new(Self {
            locations,
            store,
            discovery,
            inner: Mutex::new(Inner {
                sink: None,
                state: (NodeState::Stopped, None),
                node: None,
                watching: None,
                hosted: None,
                joining: None,
            }),
        })
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn store(&self) -> &RootStore {
        &self.store
    }

    pub fn locations(&self) -> &Locations {
        &self.locations
    }

    pub fn listen(&self, sink: Sink) {
        let (state, message) = {
            let mut inner = self.inner();
            inner.sink = Some(Arc::clone(&sink));
            inner.state.clone()
        };
        sink(AppEvent::Node { state, message });
    }

    fn emit(&self, event: AppEvent) {
        let sink = self.inner().sink.clone();
        if let Some(sink) = sink {
            sink(event);
        }
    }

    fn set_state(&self, state: NodeState, message: Option<String>) {
        self.inner().state = (state, message.clone());
        self.emit(AppEvent::Node { state, message });
    }

    fn node(&self) -> Option<Arc<Node>> {
        self.inner().node.clone()
    }

    pub async fn identity(&self) -> IdentityState {
        let (store, locations) = (self.store.clone(), self.locations.clone());
        spawn_blocking(move || read_identity(&store, &locations, now()))
            .await
            .unwrap_or_else(|error| IdentityState::Unreadable {
                message: error.to_string(),
            })
    }

    pub async fn start(self: &Arc<Self>) {
        if self.node().is_some() {
            return;
        }
        let (locations, discovery) = (self.locations.clone(), self.discovery.clone());
        let config = blocking(move || {
            if !locations.key_file.exists() || !locations.proof_file().exists() {
                return Ok(None);
            }
            let identity = Identity::load_or_create(&locations.key_file)
                .map_err(|error| sentence(&error.to_string()))?;
            locations
                .node_config(identity, discovery)
                .map(Some)
                .map_err(|error| sentence(&error.to_string()))
        })
        .await;
        match config {
            Ok(Some(config)) => {
                if let Err(error) = self.bind(config).await {
                    self.set_state(NodeState::Failed, Some(sentence(&error.to_string())));
                }
            }
            Ok(None) => self.set_state(NodeState::Stopped, None),
            Err(message) => self.set_state(NodeState::Failed, Some(message)),
        }
    }

    async fn bind(self: &Arc<Self>, config: net_core::NodeConfig) -> Result<Arc<Node>, Error> {
        self.set_state(NodeState::Starting, None);
        let node = Arc::new(Node::bind(config).await?);
        let watching = tokio::spawn(watch(node.events(), Arc::downgrade(self)));
        let mut inner = self.inner();
        inner.node = Some(Arc::clone(&node));
        if let Some(old) = inner.watching.replace(watching) {
            old.abort();
        }
        Ok(node)
    }

    pub async fn stop(&self) {
        let (node, watching, hosted, joining) = {
            let mut inner = self.inner();
            (
                inner.node.take(),
                inner.watching.take(),
                inner.hosted.take(),
                inner.joining.take(),
            )
        };
        if let Some(hosted) = hosted {
            hosted.task.abort();
            let _ = hosted.task.await;
        }
        if let Some(joining) = joining {
            joining.abort();
            let _ = joining.await;
        }
        if let Some(watching) = watching {
            watching.abort();
        }
        if let Some(node) = node.and_then(Arc::into_inner) {
            node.close().await;
        }
        self.set_state(NodeState::Stopped, None);
    }

    pub async fn invite_start(
        self: &Arc<Self>,
        passphrase: Zeroizing<String>,
        role: &str,
    ) -> Result<InviteShown, String> {
        let role = role_of(role).ok_or_else(|| "This role is not known.".to_string())?;
        let node = self.node().ok_or_else(|| NO_NODE.to_string())?;
        self.invite_cancel().await;
        let mut passphrase = passphrase;
        let passphrase = Passphrase::new(std::mem::take(&mut *passphrase));
        let store = self.store.clone();
        let passphrase = blocking(move || {
            store
                .load_current(Some(&passphrase))
                .map(|_| passphrase)
                .map_err(|error| sentence(&error.to_string()))
        })
        .await?;

        let events = node.events();
        let (admitting, issuing) = (self.store.clone(), self.store.clone());
        let hosting = node
            .host_invite(
                role,
                move |device| admitting.admits(device),
                move |device, role, name| {
                    issuing.issue_device(device, role, name, now(), Some(&passphrase))
                },
            )
            .map_err(|error| told(&error, PairSide::Root))?;
        let text = hosting.invite().to_text();
        let qr = of_invite(&text).ok_or_else(|| NO_QR.to_string())?;
        let shown = InviteShown {
            text: text.to_string(),
            qr,
            minutes: Invite::LIFETIME.as_secs() / 60,
        };
        let (answer, answered) = oneshot::channel();
        let task = tokio::spawn(host(
            hosting,
            events,
            answered,
            Instant::now() + Invite::LIFETIME,
            Arc::downgrade(self),
        ));
        self.inner().hosted = Some(Hosted {
            task,
            answer: Some(answer),
        });
        Ok(shown)
    }

    pub fn invite_answer(&self, approve: bool, name: String) -> Result<(), String> {
        let name = if approve {
            Some(DeviceName::try_from(name).map_err(|error| sentence(&error.to_string()))?)
        } else {
            None
        };
        let answer = self
            .inner()
            .hosted
            .as_mut()
            .and_then(|hosted| hosted.answer.take())
            .ok_or_else(|| NO_INVITE.to_string())?;
        answer.send(name).map_err(|_| NO_INVITE.to_string())
    }

    pub async fn invite_cancel(&self) {
        let hosted = self.inner().hosted.take();
        if let Some(hosted) = hosted {
            hosted.task.abort();
            let _ = hosted.task.await;
        }
    }

    fn end_invite(&self, event: AppEvent) {
        self.inner().hosted = None;
        self.emit(event);
    }

    pub async fn join(
        self: &Arc<Self>,
        name: String,
        invite: Zeroizing<String>,
    ) -> Result<IdentityState, String> {
        let name = DeviceName::try_from(name).map_err(|error| sentence(&error.to_string()))?;
        let invite = Invite::parse(invite.trim()).map_err(|error| sentence(&error.to_string()))?;
        if self.inner().joining.is_some() {
            return Err(BUSY.to_string());
        }
        let (store, locations, discovery) = (
            self.store.clone(),
            self.locations.clone(),
            self.discovery.clone(),
        );
        let config = blocking(move || {
            match store.status() {
                Err(Error::NoRoot { .. }) => {}
                Ok(_) => return Err(HAS_IDENTITY.to_string()),
                Err(error) => return Err(sentence(&error.to_string())),
            }
            let identity = Identity::load_or_create(&locations.key_file)
                .map_err(|error| sentence(&error.to_string()))?;
            locations
                .node_config(identity, discovery)
                .map_err(|error| sentence(&error.to_string()))
        })
        .await?;
        if config.proof.is_some() {
            return Err(net_core::PairFailure::HasProof.explain(PairSide::Device));
        }
        self.stop().await;
        let node = self
            .bind(config)
            .await
            .map_err(|error| sentence(&error.to_string()))?;

        let (session, proof_file) = (Arc::downgrade(self), self.locations.proof_file());
        let (done, finished) = oneshot::channel();
        let task = tokio::spawn(async move {
            let own = node.id();
            let joined = node
                .join(&invite, name, |code| {
                    if let Some(session) = session.upgrade() {
                        session.emit(AppEvent::JoinCode {
                            code: code.to_string(),
                        });
                    }
                })
                .await
                .map_err(|error| told(&error, PairSide::Device));
            let stored = match joined {
                Ok(proof) => {
                    blocking(move || {
                        proof
                            .install(&proof_file, &own)
                            .map_err(|error| sentence(&error.to_string()))
                    })
                    .await
                }
                Err(text) => Err(text),
            };
            let _ = done.send(stored);
        });
        self.inner().joining = Some(task);
        let outcome = finished.await.unwrap_or_else(|_| Err(STOPPED.to_string()));
        self.stop().await;
        outcome?;
        self.start().await;
        Ok(self.identity().await)
    }

    pub fn join_cancel(&self) {
        if let Some(joining) = self.inner().joining.as_ref() {
            joining.abort();
        }
    }

    pub async fn device_finish(
        self: &Arc<Self>,
        passphrase: Zeroizing<String>,
        name: String,
    ) -> Result<IdentityState, String> {
        let name = DeviceName::try_from(name).map_err(|error| sentence(&error.to_string()))?;
        let mut passphrase = passphrase;
        let passphrase = Passphrase::new(std::mem::take(&mut *passphrase));
        let (store, locations) = (self.store.clone(), self.locations.clone());
        blocking(move || {
            let finish = || {
                store.status()?;
                let node = Identity::load_or_create(&locations.key_file)?.id();
                store.own_device(
                    node,
                    &locations.proof_file(),
                    name,
                    now(),
                    Some(&passphrase),
                )
            };
            finish()
                .map(|_| ())
                .map_err(|error: Error| sentence(&error.to_string()))
        })
        .await?;
        self.start().await;
        Ok(self.identity().await)
    }
}

async fn watch(mut events: Events, session: Weak<Session>) {
    while let Some(event) = events.next().await {
        let Some(session) = session.upgrade() else {
            return;
        };
        if let Some(state) = state_of(&event) {
            session.set_state(state, None);
        }
    }
}

async fn host(
    mut hosting: net_core::Hosting,
    mut events: Events,
    answered: oneshot::Receiver<Option<DeviceName>>,
    deadline: Instant,
    session: Weak<Session>,
) {
    let end = |event: AppEvent| {
        if let Some(session) = session.upgrade() {
            session.end_invite(event);
        }
    };
    let request = match hosting.request().await {
        Ok(request) => request,
        Err(reason) => {
            return end(AppEvent::PairEnded {
                text: reason.explain(PairSide::Root),
            });
        }
    };
    let peer = request.peer();
    if let Some(session) = session.upgrade() {
        session.emit(AppEvent::PairRequest {
            device: peer.to_string(),
            name: request.name().as_str().to_string(),
            code: request.code().to_string(),
        });
    }
    match timeout_at(deadline, answered).await {
        Ok(Ok(Some(name))) => request.approve(name),
        _ => request.reject(),
    }
    end(outcome(&mut events, peer).await);
}

async fn outcome(events: &mut Events, peer: NodeId) -> AppEvent {
    loop {
        let Ok(Some(event)) = timeout(OUTCOME_TIMEOUT, events.next()).await else {
            return AppEvent::PairEnded {
                text: NO_OUTCOME.to_string(),
            };
        };
        match event {
            NetEvent::Paired { peer: device, name } if device == peer => {
                return AppEvent::Paired {
                    name: name.as_str().to_string(),
                };
            }
            NetEvent::PairFailed {
                peer: device,
                reason,
            } if device == peer => {
                return AppEvent::PairEnded {
                    text: reason.explain(PairSide::Root),
                };
            }
            _ => {}
        }
    }
}
