use std::{
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use net_core::{
    DeviceActions, DeviceName, DeviceRole, Discovery, Error, Events, Identity, Invite, Locations,
    NetEvent, Node, NodeId, PairSide, Passphrase, ProbeStatus, PublicServices, RootStore, Route,
    SharedRelay,
};
use serde::Serialize;
use tokio::{
    sync::oneshot,
    task::{JoinHandle, spawn_blocking},
    time::{Instant, timeout, timeout_at},
};
use zeroize::Zeroizing;

use crate::{
    bridge::{IdentityState, Services, read_identity, services_of},
    qr::{Qr, of_invite},
};

mod calls;
mod friends;
mod numbers;
mod shared;
mod sound;
mod state;
mod tones;
mod window;

use calls::CallDesk;
pub use calls::CallView;
use friends::Friends;
pub use friends::{Answered, FriendCode, FriendInvite, FriendRow, Pinged};
#[cfg(test)]
pub use numbers::NumbersView;
pub use shared::JoinPlace;
#[cfg(test)]
pub use sound::Listed;
use sound::SoundDesk;
pub use sound::SoundView;
use state::state_runs;
pub use state::{NodeState, sentence};
pub(crate) use state::{message_for, message_of, relay_message, state_of};
#[cfg(test)]
pub use tones::{Step, after as tone_after};
#[cfg(test)]
pub use window::call_window;
pub use window::{CallTold, CallWindow, WIDTH as CALL_WINDOW_WIDTH};

const OUTCOME_TIMEOUT: Duration = Duration::from_secs(30);
const NO_OUTCOME: &str = "The result of the pairing is not known. Look at the new device.";
const NO_NODE: &str = "The node of this device does not run.";
const NO_INVITE: &str = "No device waits for an answer.";
const NO_QR: &str = "The invite does not fit a QR code.";
const BUSY: &str = "This device already joins a person.";
const STOPPED: &str = "The pairing was stopped.";
const HAS_IDENTITY: &str = "This device already has an identity.";
const PROBE_LIMIT: Duration = Duration::from_secs(15);
const TELL_LIMIT: Duration = Duration::from_secs(5);
const NO_LIST: &str = "This device does not hold the list of your devices.";
const NOT_LISTED: &str = "This device is not in the list of your devices.";
const OWN_DEVICE: &str = "This is the device that you use now. It cannot remove itself.";
const WRONG_NAME: &str = "The name does not match the name of the device.";
const HOLDS_ROOT_KEYS: &str = "This machine holds the root keys, so it is not reset here.";

pub type Sink = Arc<dyn Fn(AppEvent) + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Serialize)]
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
    Devices,
    FriendRequest {
        code: String,
    },
    FriendEnded {
        text: String,
    },
    Friends,
    Call {
        call: CallView,
    },
    SoundLevel {
        level: f32,
        failed: Option<&'static str>,
        fallback: Option<&'static str>,
        in_call: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reach {
    pub node: String,
    pub online: bool,
    pub route: Option<&'static str>,
    pub ms: Option<u64>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Probed {
    pub at: u64,
    pub devices: Vec<Reach>,
}

fn reach(node: NodeId, status: &ProbeStatus) -> Reach {
    let (online, route, ms) = match status {
        ProbeStatus::Online { route, rtt } => (
            true,
            match route {
                Some(Route::Direct(_)) => Some("direct"),
                Some(Route::Relay(_)) => Some("relay"),
                Some(_) => Some("other"),
                None => None,
            },
            Some(rtt.as_millis().try_into().unwrap_or(u64::MAX)),
        ),
        _ => (false, None, None),
    };
    Reach {
        node: node.to_string(),
        online,
        route,
        ms,
        text: status.explain(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InviteShown {
    pub text: String,
    pub qr: Qr,
    pub minutes: u64,
    pub note: Option<String>,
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
    without_list: bool,
    behind_pause: Option<(NodeState, Option<String>)>,
    telling: Option<JoinHandle<()>>,
    friends: Friends,
    calls: CallDesk,
    sound: SoundDesk,
    window: window::WindowDesk,
    numbers: numbers::NumbersDesk,
    tones: tones::ToneDesk,
}

pub struct Session {
    locations: Locations,
    store: RootStore,
    discovery: Discovery,
    shared: Option<SharedRelay>,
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

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    spawn_blocking(work)
        .await
        .unwrap_or_else(|error| Err(sentence(&error.to_string())))
}

impl Session {
    #[cfg(test)]
    pub fn new(locations: Locations, store: RootStore, discovery: Discovery) -> Arc<Self> {
        Self::with_shared_relay(locations, store, discovery, None)
    }

    pub fn with_shared_relay(
        locations: Locations,
        store: RootStore,
        discovery: Discovery,
        shared: Option<SharedRelay>,
    ) -> Arc<Self> {
        Arc::new(Self {
            locations,
            store,
            discovery,
            shared,
            inner: Mutex::new(Inner {
                sink: None,
                state: (NodeState::Stopped, None),
                node: None,
                watching: None,
                hosted: None,
                joining: None,
                without_list: false,
                behind_pause: None,
                telling: None,
                friends: Friends::default(),
                calls: CallDesk::default(),
                sound: SoundDesk::default(),
                window: window::WindowDesk::default(),
                numbers: numbers::NumbersDesk::default(),
                tones: tones::ToneDesk::default(),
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
        {
            let mut inner = self.inner();
            if inner.behind_pause.is_some() && state_runs(state) {
                inner.behind_pause = Some((state, message));
                return;
            }
            inner.behind_pause = None;
            inner.state = (state, message.clone());
        }
        self.emit(AppEvent::Node { state, message });
    }

    fn pause(&self) {
        let message = message_of(NodeState::Paused);
        {
            let mut inner = self.inner();
            if inner.behind_pause.is_some() || !state_runs(inner.state.0) {
                return;
            }
            let shown = (NodeState::Paused, message.clone());
            inner.behind_pause = Some(std::mem::replace(&mut inner.state, shown));
        }
        self.emit(AppEvent::Node {
            state: NodeState::Paused,
            message,
        });
    }

    fn resume(&self) {
        let Some((state, message)) = self.inner().behind_pause.take() else {
            return;
        };
        self.set_state(state, message);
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

    pub async fn services(&self) -> Result<Services, String> {
        let (locations, shared) = (self.locations.clone(), self.shared.clone());
        blocking(move || {
            locations
                .public_services()
                .map(services_of)
                .map(|services| shared::told(services, shared.as_ref(), &locations))
                .map_err(|error| sentence(&error.to_string()))
        })
        .await
    }

    pub async fn services_set(self: &Arc<Self>, on: bool) -> Result<Services, String> {
        let choice = if on {
            PublicServices::On
        } else {
            PublicServices::Off
        };
        let locations = self.locations.clone();
        blocking(move || {
            let write = || {
                if let Some(dir) = locations.services_file().parent() {
                    std::fs::create_dir_all(dir).map_err(|source| Error::WriteFile {
                        path: dir.to_path_buf(),
                        source,
                    })?;
                }
                if locations.public_services()? != Some(choice) {
                    locations.set_public_services(choice)?;
                }
                Ok(())
            };
            write().map_err(|error: Error| sentence(&error.to_string()))
        })
        .await?;
        self.stop().await;
        self.start().await;
        let (locations, shared) = (self.locations.clone(), self.shared.clone());
        blocking(move || {
            let services = services_of(Some(choice));
            Ok(shared::told(services, shared.as_ref(), &locations))
        })
        .await
    }

    fn off(&self) -> Result<(), String> {
        match self.inner().state.0 {
            NodeState::NoRelay => Err(sentence(&Error::PublicServicesOff.to_string())),
            _ => Ok(()),
        }
    }

    pub async fn start(self: &Arc<Self>) {
        if self.node().is_some() {
            return;
        }
        let (locations, discovery) = (self.locations.clone(), self.discovery.clone());
        let (store, shared) = (self.store.clone(), self.shared_key());
        let config = spawn_blocking(move || {
            if !locations.key_file.exists() || !locations.proof_file().exists() {
                return Ok(None);
            }
            let identity = Identity::load_or_create(&locations.key_file)?;
            let _ = locations.catch_up(&store, identity.id());
            let mut config = locations.node_config(identity, discovery)?;
            config.shared_relay = shared;
            Ok(Some(config))
        })
        .await;
        let failed = |error: &dyn fmt::Display| Some(sentence(&error.to_string()));
        match config {
            Ok(Ok(Some(config))) => match self.bind(config).await {
                Ok(_) => {}
                Err(Error::ThisDeviceIsRevoked) => self.set_state(NodeState::Removed, None),
                Err(error) => self.set_state(NodeState::Failed, failed(&error)),
            },
            Ok(Ok(None)) => self.set_state(NodeState::Stopped, None),
            Ok(Err(Error::ThisDeviceIsRevoked)) => self.set_state(NodeState::Removed, None),
            Ok(Err(error)) => self.set_state(NodeState::Failed, failed(&error)),
            Err(error) => self.set_state(NodeState::Failed, failed(&error)),
        }
    }

    async fn bind(self: &Arc<Self>, config: net_core::NodeConfig) -> Result<Arc<Node>, Error> {
        self.set_state(NodeState::Starting, None);
        let node = Arc::new(Box::pin(Node::bind(config)).await?);
        let watching = tokio::spawn(watch(
            node.events(),
            Arc::downgrade(self),
            Arc::downgrade(&node),
        ));
        self.take_calls(&node);
        let mut inner = self.inner();
        inner.node = Some(Arc::clone(&node));
        if let Some(old) = inner.watching.replace(watching) {
            old.abort();
        }
        Ok(node)
    }

    pub async fn stop(&self) {
        self.friend_cancel().await;
        self.stop_calls().await;
        let (node, watching, hosted, joining, telling) = {
            let mut inner = self.inner();
            (
                inner.node.take(),
                inner.watching.take(),
                inner.hosted.take(),
                inner.joining.take(),
                inner.telling.take(),
            )
        };
        if let Some(telling) = telling {
            telling.abort();
            let _ = telling.await;
        }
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
        self.off()?;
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

        node.own_relay_ready().await;
        let events = node.events();
        let (admitting, issuing, recording) =
            (self.store.clone(), self.store.clone(), self.store.clone());
        let hosting = node
            .host_invite(
                role,
                move |device| admitting.admits(device),
                move |device, role, name| {
                    issuing.sign_device(device, role, name, now(), Some(&passphrase))
                },
                move |proof| recording.record_device(proof).map(drop),
            )
            .map_err(|error| told(&error, PairSide::Root))?;
        node.announce_invite(hosting.invite())
            .await
            .map_err(|error| sentence(&error.to_string()))?;
        let text = hosting.invite().to_text();
        let qr = of_invite(&text).ok_or_else(|| NO_QR.to_string())?;
        let shown = InviteShown {
            text: text.to_string(),
            qr,
            minutes: Invite::LIFETIME.as_secs() / 60,
            note: hosting
                .invite()
                .is_local_only()
                .then(|| Invite::LOCAL_ONLY.to_string()),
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
        let shared = self.shared_key();
        let (config, invite) = blocking(move || {
            match store.status() {
                Err(Error::NoRoot { .. }) => {}
                Ok(_) => return Err(HAS_IDENTITY.to_string()),
                Err(error) => return Err(sentence(&error.to_string())),
            }
            let identity = Identity::load_or_create(&locations.key_file)
                .map_err(|error| sentence(&error.to_string()))?;
            let mut config = locations
                .node_config_for_join(identity, discovery, std::slice::from_ref(&invite))
                .map_err(|error| sentence(&error.to_string()))?;
            config.shared_relay = shared;
            match config.discovery {
                Discovery::Off => Err(sentence(&Error::PublicServicesOff.to_string())),
                _ => Ok((config, invite)),
            }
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

        let (session, root) = (Arc::downgrade(self), invite.root());
        let (done, finished) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut events = node.events();
            let joined = node
                .join(&invite, name, |code| {
                    if let Some(session) = session.upgrade() {
                        session.emit(AppEvent::JoinCode {
                            code: code.to_string(),
                        });
                    }
                })
                .await
                .map(drop)
                .map_err(|error| told(&error, PairSide::Device));
            let mut without_list = false;
            while let Ok(Some(event)) = timeout(Duration::ZERO, events.next()).await {
                without_list |= matches!(event, NetEvent::RelayListNotTaken { .. });
            }
            let _ = done.send(joined.map(|()| without_list));
        });
        self.inner().joining = Some(task);
        let outcome = finished.await.unwrap_or_else(|_| Err(STOPPED.to_string()));
        self.stop().await;
        self.inner().without_list = outcome?;
        self.start().await;
        if let Some(node) = self.node() {
            let _ = timeout(TELL_LIMIT, node.dial(root)).await;
        }
        Ok(self.identity().await)
    }

    pub async fn devices_probe(&self) -> Result<Probed, String> {
        let node = self.node().ok_or_else(|| NO_NODE.to_string())?;
        let (store, own) = (self.store.clone(), node.id());
        let nodes = blocking(move || {
            let read = || {
                let revoked = store.revocation_list()?;
                let devices = store.devices()?;
                Ok(devices
                    .iter()
                    .map(|device| device.node())
                    .filter(|device| *device != own)
                    .filter(|device| revoked.as_ref().is_none_or(|list| !list.contains(device)))
                    .collect::<Vec<NodeId>>())
            };
            read().map_err(|error: Error| match error {
                Error::NoRoot { .. } => NO_LIST.to_string(),
                other => sentence(&other.to_string()),
            })
        })
        .await?;
        let found = node.probe(&nodes, PROBE_LIMIT).await;
        Ok(Probed {
            at: now(),
            devices: found
                .iter()
                .map(|probe| reach(probe.node(), probe.status()))
                .collect(),
        })
    }

    pub async fn device_remove(
        self: &Arc<Self>,
        device: String,
        typed: String,
        passphrase: Zeroizing<String>,
    ) -> Result<IdentityState, String> {
        let mut passphrase = passphrase;
        let passphrase = Passphrase::new(std::mem::take(&mut *passphrase));
        let device: NodeId = device.parse().map_err(|_| NOT_LISTED.to_string())?;
        let (store, locations) = (self.store.clone(), self.locations.clone());
        let list = blocking(move || {
            let own = Identity::load_or_create(&locations.key_file)
                .map_err(|error| sentence(&error.to_string()))?
                .id();
            if device == own {
                return Err(OWN_DEVICE.to_string());
            }
            let devices = store
                .devices()
                .map_err(|error| sentence(&error.to_string()))?;
            let listed = devices
                .iter()
                .find(|listed| listed.node() == device)
                .ok_or_else(|| NOT_LISTED.to_string())?;
            if listed.name().as_str() != typed.trim() {
                return Err(WRONG_NAME.to_string());
            }
            let list = store
                .revoke(device, own, Some(&passphrase))
                .map_err(|error| sentence(&error.to_string()))?;
            let _ = locations.keep_list(&list, own);
            Ok(list)
        })
        .await?;
        if let Some(node) = self.node() {
            let _ = node.update_revocation_list(list).await;
            let telling = tokio::spawn(async move {
                let _ = timeout(TELL_LIMIT, node.dial(device)).await;
            });
            if let Some(old) = self.inner().telling.replace(telling) {
                old.abort();
            }
        }
        Ok(self.identity().await)
    }

    pub async fn device_reset(self: &Arc<Self>) -> Result<IdentityState, String> {
        let store = self.store.clone();
        blocking(move || match store.status() {
            Err(Error::NoRoot { .. }) => Ok(()),
            _ => Err(HOLDS_ROOT_KEYS.to_string()),
        })
        .await?;
        self.stop().await;
        let locations = self.locations.clone();
        blocking(move || {
            locations
                .reset_device()
                .map(drop)
                .map_err(|error| sentence(&error.to_string()))
        })
        .await?;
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
        let shared = self.shared.clone();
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
                )?;
                match &shared {
                    Some(relay) => {
                        locations.use_shared_relay(&store, relay, node, Some(&passphrase))
                    }
                    None => Ok(()),
                }
            };
            finish().map_err(|error: Error| sentence(&error.to_string()))
        })
        .await?;
        self.start().await;
        Ok(self.identity().await)
    }
}

async fn watch(mut events: Events, session: Weak<Session>, node: Weak<Node>) {
    while let Some(event) = events.next().await {
        let Some(session) = session.upgrade() else {
            return;
        };
        if let Some(state) = state_of(&event) {
            let without_list = session.inner().without_list;
            let relay = node.upgrade().and_then(|node| node.own_relay_state());
            let message = relay_message(state, relay).or_else(|| message_for(state, without_list));
            session.set_state(state, message);
        }
        match event {
            NetEvent::NodePaused => session.pause(),
            NetEvent::NodeResumed => session.resume(),
            NetEvent::DeviceRecorded { .. } => session.emit(AppEvent::Devices),
            NetEvent::FriendsChanged { .. } => session.emit(AppEvent::Friends),
            NetEvent::FriendFileSkipped { path, reason } => {
                eprintln!("file of a friend skipped: {}: {reason}", path.display());
            }
            _ => {}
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
