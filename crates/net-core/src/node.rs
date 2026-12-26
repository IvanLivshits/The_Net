use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayMode, SecretKey, TransportAddr,
    endpoint::{ConnectingError, PortmapperConfig, presets},
};
use tokio::{sync::broadcast, task::JoinHandle};

use crate::{
    access::Access,
    bundle::RotationBundle,
    call::Switchboard,
    config::{Discovery, LocalDirectory, NodeConfig, RelayAddr},
    connection::Connection,
    device_cert::{DeviceName, DeviceRole},
    device_proof::DeviceProof,
    error::{Error, Result, report},
    event::{ConnectionFailure, Direction, Events, NetEvent},
    friend::book::FriendBook,
    hello::{ALPN, Hello, NOT_FINISHED, Refusal, answer, greet, rejected_by_peer},
    id::NodeId,
    invite::{Invite, pin_of},
    own::{Files, Own},
    pair::{
        self, Admit, Hosting, Issuer, LIFETIME, PairCode, PairFailure, Pairing, Record,
        RecoveryHosting, fetch_kit, join, serve as serve_pairing,
    },
    paths::watch_paths,
    peer::Peer,
    probe::{AT_ONCE, Probe, probe_all, probe_one},
    quorum::{CollectedShares, ShareCall},
    recover::{self, RecoveryKit},
    registry::{Entry, Registry},
    relay::{
        OwnRelayState, OwnRelays, RelayKey, control,
        guests::{self, Guest},
        net::{Guard, Relays},
    },
    revocation::RevocationList,
    root_store::RootStore,
    running::Marker,
    service::{Desks, Remote, serve},
    sync::{FILE_POLL, Source, Syncer, lend::ShareRequests},
};

const ONLINE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const EVENT_BUFFER: usize = 256;

/// A running node: it accepts connections from other nodes and can dial them by key.
#[derive(Debug)]
pub struct Node {
    endpoint: Endpoint,
    directory: Option<LocalDirectory>,
    off: bool,
    events: broadcast::Sender<NetEvent>,
    backlog: Mutex<Option<broadcast::Receiver<NetEvent>>>,
    accepting: JoinHandle<()>,
    announcing: Option<JoinHandle<()>>,
    own: Arc<Own>,
    hello: Arc<Hello>,
    pairing: Arc<Pairing>,
    registry: Arc<Registry>,
    syncer: Arc<Syncer>,
    calls: Arc<Switchboard>,
    watching: JoinHandle<()>,
    taking: JoinHandle<()>,
    relays: Arc<Relays>,
    managing: Option<JoinHandle<()>>,
    marker: Mutex<Option<Arc<Marker>>>,
    own_relay: Option<(RelayKey, PathBuf)>,
    paused: Arc<AtomicBool>,
    pausing: Option<JoinHandle<()>>,
}

impl Node {
    /// Starts a node with the given configuration.
    ///
    /// A proof in the configuration is verified first. The node does not start with a proof
    /// that is not valid or that was issued for another node. A revocation list is verified
    /// with the key log of the proof. The node does not start with a list that is not valid,
    /// with a list and no proof, or with a list that names the node. A rotation bundle is kept
    /// only if its key log is the key log of the proof.
    ///
    /// A node with a proof watches the files of the configuration. It takes a newer proof, a
    /// newer rotation bundle and a newer revocation list that appear there.
    pub async fn bind(config: NodeConfig) -> Result<Self> {
        Self::start(config, None).await
    }

    #[cfg(test)]
    pub(crate) async fn bind_adjusted(config: NodeConfig, adjust: Adjust) -> Result<Self> {
        Self::start(config, Some(adjust)).await
    }

    #[cfg(test)]
    pub(crate) fn relays(&self) -> &Arc<Relays> {
        &self.relays
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one start of a node: each part is built from the parts before it, and a split would pass most of them on as arguments"
    )]
    async fn start(config: NodeConfig, adjust: Option<Adjust>) -> Result<Self> {
        let own = config.identity.id();
        if let Some(proof) = &config.proof {
            proof.belongs_to(&own)?;
        }
        if let Some(list) = &config.revocation {
            let proof = config.proof.as_ref().ok_or(Error::RevocationNeedsProof)?;
            list.verify(proof.log())?;
            if list.contains(&own) {
                return Err(Error::ThisDeviceIsRevoked);
            }
        }
        let own_mode = matches!(config.discovery, Discovery::OwnRelays);
        let known = match &config.proof {
            Some(proof) => {
                if let Some(list) = config.relays.list() {
                    list.verify_stored(proof.log())?;
                }
                config.relays
            }
            None => OwnRelays::default(),
        };
        let relays = Relays::new(
            known,
            config.relays_files,
            (own_mode, config.shared_relay),
            config.places,
        );
        let (list, devices_file) = (config.revocation, config.devices_file);
        let registry =
            tokio::task::spawn_blocking(move || Registry::new(list).remembering(devices_file))
                .await
                .map_err(Error::bind)?;
        let registry = Arc::new(registry);
        let files = Files {
            proof: config.proof_file,
            bundle: config.bundle_file,
            revoked: config.revocation_file,
            share: config.share_file,
            pending: config.pending_shares,
            registry: config.registry_dir,
        };
        let friends_dir = config.friends_dir;
        let own_log = config.proof.as_ref().map(|proof| proof.log().clone());
        let friends =
            tokio::task::spawn_blocking(move || FriendBook::load(friends_dir, own_log.as_ref()))
                .await
                .map_err(Error::bind)??;
        let (friends, skipped) = friends;
        let friends = Arc::new(friends);
        let own = Arc::new(Own::new(own, config.proof, config.bundle, files));
        let (hello, handed) = Hello::new(own.clone(), registry.clone(), friends.clone());
        let hello = Arc::new(hello);

        let secret = config.identity.into_secret();
        let (events, backlog) = broadcast::channel(EVENT_BUFFER);
        for (path, reason) in skipped {
            let _ = events.send(NetEvent::FriendFileSkipped { path, reason });
        }
        let off = matches!(config.discovery, Discovery::Off);
        let (endpoint, directory, announcing) = match config.discovery {
            Discovery::Off => {
                let endpoint = off_builder(secret, config.port)?
                    .bind()
                    .await
                    .map_err(Error::bind)?;
                let _ = events.send(NetEvent::PublicServicesOff);
                (endpoint, None, None)
            }
            Discovery::OwnRelays => {
                let builder = own_builder(secret, config.port, &relays)?;
                let builder = match adjust {
                    Some(adjust) => adjust(builder),
                    None => builder,
                };
                let endpoint = builder.bind().await.map_err(Error::bind)?;
                (endpoint, None, None)
            }
            Discovery::Public { relay } => {
                let endpoint = bind_public(secret, relay, config.port).await?;
                let announcing = tokio::spawn(announce(endpoint.clone(), events.clone()));
                (endpoint, None, Some(announcing))
            }
            Discovery::Local(directory) => {
                let endpoint = bind_local(secret, &directory, config.port).await?;
                let _ = events.send(NetEvent::LocalMode);
                (endpoint, Some(directory), None)
            }
        };

        let paused = Arc::new(AtomicBool::new(false));
        let marker = match config.running_file {
            Some(base) => {
                let placed = tokio::task::spawn_blocking(move || Marker::place(&base)).await;
                placed.ok().and_then(|placed| placed.ok()).map(Arc::new)
            }
            None => None,
        };
        let pausing = marker.clone().map(|marker| {
            tokio::spawn(watch_marker(
                marker,
                paused.clone(),
                relays.clone(),
                events.clone(),
            ))
        });

        let pairing = Arc::new(Pairing::new(endpoint.clone(), relays.clone()));
        let syncer = Arc::new(Syncer {
            registry: registry.clone(),
            own: own.clone(),
            endpoint: endpoint.clone(),
            directory: directory.clone(),
            pairing: pairing.clone(),
            events: events.clone(),
            approver: Default::default(),
            relays: relays.clone(),
            own_relay: config.own_relay.clone(),
            friends: friends.clone(),
            hello: hello.clone(),
            paused: paused.clone(),
            spreading: Default::default(),
        });
        syncer.spread_friends_at_start(own_mode);
        let managing = own_mode.then(|| {
            tokio::spawn(
                relays
                    .clone()
                    .run(endpoint.clone(), registry.clone(), events.clone()),
            )
        });
        let calls = Arc::<Switchboard>::default();
        let desks = Desks {
            syncer: syncer.clone(),
            calls: calls.clone(),
        };
        let accepting = accept(
            endpoint.clone(),
            hello.clone(),
            pairing.clone(),
            desks,
            events.clone(),
        );

        Ok(Self {
            taking: tokio::spawn(syncer.clone().take_handed(handed)),
            watching: tokio::spawn({
                let syncer = syncer.clone();
                async move {
                    tokio::join!(
                        syncer.clone().watch_files(),
                        syncer.clone().watch_relays(),
                        syncer.clone().bring_packs(),
                        syncer.clone().watch_friends(),
                        syncer.report_reach()
                    );
                }
            }),
            syncer,
            calls,
            accepting: tokio::spawn(accepting),
            announcing,
            backlog: Mutex::new(Some(backlog)),
            directory,
            off,
            endpoint,
            events,
            own,
            hello,
            pairing,
            registry,
            relays,
            managing,
            marker: Mutex::new(marker),
            own_relay: config.own_relay,
            paused,
            pausing,
        })
    }

    /// What this node knows about the own relays of its person: the relay list and the
    /// address records. A node takes newer ones from the devices of its person and from
    /// its files.
    pub fn own_relays(&self) -> OwnRelays {
        self.relays.known()
    }

    /// The state of a node that runs on own relays. `None`: the node does not run on own
    /// relays.
    pub fn own_relay_state(&self) -> Option<OwnRelayState> {
        self.relays.state()
    }

    /// Waits until a node on own relays tried each address of its relays one time, and
    /// returns the state after that. The wait ends after 15 seconds at the latest. A node
    /// that does not run on own relays returns `None` at once.
    ///
    /// Call it before [`Node::host_invite`] and [`Node::host_recovery`]: an invite names
    /// the relay only if the relay answered before the invite was made.
    pub async fn own_relay_ready(&self) -> Option<OwnRelayState> {
        self.relays.first_look().await
    }

    /// Which peers this node talks to.
    ///
    /// A node with a proof talks only to the devices of its person. A node without a proof
    /// talks to every peer.
    pub fn access(&self) -> Access {
        Access::of(self.own.person())
    }

    /// The proof that this node is a device of a person, if the node has one.
    ///
    /// The proof changes when the node catches up with a rotation of the root key: it takes
    /// a newer proof from a device of its person or from its proof file.
    pub fn proof(&self) -> Option<DeviceProof> {
        self.own.proof().map(|proof| (*proof).clone())
    }

    /// The rotation bundle that this node gives certificates from to the devices that
    /// missed the last rotation, if it has one.
    pub fn rotation_bundle(&self) -> Option<RotationBundle> {
        self.own.bundle().map(|bundle| (*bundle).clone())
    }

    /// The revocation list that this node checks its peers against, if it has one.
    pub fn revocation_list(&self) -> Option<RevocationList> {
        self.registry.list().map(|list| (*list).clone())
    }

    /// Gives the node a newer revocation list of its person.
    ///
    /// The list is verified with the key log of the proof of the node. Returns `false`, and
    /// changes nothing, if the node already has a list with that version or a higher one.
    /// A list only grows: a newer list that leaves out a device of the current list is
    /// refused with [`Error::RevocationDropsDevice`], and nothing changes.
    /// The node then closes its open connections to the devices that the new list revokes,
    /// stores the list in the file of the configuration, if there is one, and offers the
    /// list to the peers that it is connected to.
    /// If the list names this node, the node takes the list, closes all its connections,
    /// accepts and dials no more, and returns [`Error::ThisDeviceIsRevoked`].
    pub async fn update_revocation_list(&self, list: RevocationList) -> Result<bool> {
        let applied = self.syncer.apply(list, Source::Caller).await;
        if matches!(applied, Err(Error::ThisDeviceIsRevoked)) {
            self.stop().await;
        }
        applied
    }

    #[cfg(test)]
    pub(crate) fn registry_open(&self) -> usize {
        self.registry.open()
    }

    /// The key other nodes use to reach this one.
    pub fn id(&self) -> NodeId {
        NodeId::new(self.endpoint.id())
    }

    /// Connects to the node with the given key and exchanges the hello with it.
    ///
    /// The node names its person and the head of its key log, and shows its certificate
    /// only to a peer with the same head. It checks the certificate that the peer shows.
    /// The connection is returned only after a good hello with a peer that the access
    /// policy of both nodes admits. The node also emits the events of the connection.
    ///
    /// If one of the two nodes missed a rotation of the root key, the hello gives that node
    /// the new rotation records and its new certificate, and the connection closes. This
    /// node then connects one more time. A peer whose key log conflicts with the key log of
    /// this node gives [`Error::KeyLogConflict`]. If this node missed a rotation and the
    /// peer has no new certificate for it, the error is [`Error::NotReissued`]. A node whose
    /// public services are off gives [`Error::PublicServicesOff`] at once, as [`Node::join`]
    /// and [`Node::recover`] do.
    ///
    /// A node that knows that its person removed it stops, so each dial of it fails. The
    /// error is then [`Error::RejectedByPeer`], also when the removal came from another
    /// connection while this dial was on its way.
    pub async fn dial(&self, id: NodeId) -> Result<Connection> {
        let dialed = self.dial_and_greet(id).await;
        if dialed.is_err() && self.registry.revokes(&self.id()) {
            return Err(Error::RejectedByPeer);
        }
        dialed
    }

    async fn dial_and_greet(&self, id: NodeId) -> Result<Connection> {
        let mut outcome = self.attempt(id).await?;
        if outcome.as_ref().is_err_and(Refusal::is_catch_up) {
            outcome = self.attempt(id).await?;
        }
        outcome.map_err(|refusal| match refusal {
            Refusal::Failed(reason) => Error::HelloFailed(reason),
            Refusal::Rejected { reason, .. } => Error::PeerRejected(reason),
            Refusal::RejectedByPeer => Error::RejectedByPeer,
            Refusal::Conflict => Error::KeyLogConflict,
            Refusal::NotReissued => Error::NotReissued,
            Refusal::CaughtUp { .. } | Refusal::PeerCaughtUp { .. } => {
                Error::HelloFailed(NOT_FINISHED)
            }
        })
    }

    async fn attempt(&self, id: NodeId) -> Result<std::result::Result<Connection, Refusal>> {
        let conn = self.connect(id).await?;
        let direction = Direction::Outgoing;
        let events = &self.events;
        let _ = events.send(NetEvent::Connected {
            peer: id,
            direction,
        });
        watch_paths(&conn, id, events.clone());

        match greet(&conn, &self.hello).await {
            Ok((peer, entry)) => {
                let _ = events.send(NetEvent::PeerIdentified {
                    peer: id,
                    person: peer.person(),
                    direction,
                });
                if peer.friend_level().is_none() {
                    record_peer(&self.own, &peer, events);
                    tokio::spawn(self.syncer.clone().greeted(conn.clone(), id));
                }
                tokio::spawn(watch_close(
                    conn.clone(),
                    Remote::of(&peer),
                    entry,
                    self.desks(),
                    events.clone(),
                ));
                Ok(Ok(Connection::new(conn, peer)))
            }
            Err(refusal) => {
                let _ = events.send(refused(id, direction, &refusal));
                let _ = events.send(NetEvent::Disconnected {
                    peer: id,
                    direction,
                });
                Ok(Err(refusal))
            }
        }
    }

    /// Finds out which of the given nodes are online.
    ///
    /// For each node, this node connects, does the hello, sends a ping and closes the
    /// connection. If the hello ends in a catch-up after a rotation of the root key, on
    /// either side, this node connects one more time. A node is online only if both nodes admit each other in the hello, as in
    /// [`Node::dial`]. If the route of an online node is still a relay after the first ping,
    /// the probe waits up to 1 second for a direct route and then sends a second ping.
    ///
    /// At most 8 nodes are probed at once, and each node has 5 seconds. `limit` is the time
    /// for all nodes together. A node that is not done at that time is reported as
    /// `not checked in time`. The results are in the order of `nodes`.
    ///
    /// A probe emits no events, and it does not spread the revocation list: it opens no
    /// stream of the revocation sync. The list goes from device to device only on the
    /// connections of [`Node::dial`].
    ///
    /// If this node is paused at the start or at the end of the probe, each node that did
    /// not answer gets [`ProbeStatus::Paused`] and not an offline status.
    pub async fn probe(&self, nodes: &[NodeId], limit: Duration) -> Vec<Probe> {
        let before = self.is_paused();
        let mut probes = probe_all(nodes, AT_ONCE, limit, |id| {
            probe_one(
                self.endpoint.clone(),
                self.relays.clone(),
                self.hello.clone(),
                self.syncer.clone(),
                id,
            )
        })
        .await;
        if before || self.is_paused() {
            for probe in &mut probes {
                probe.not_checked_if_offline();
            }
        }
        probes
    }

    /// Tells the relay that `invite` names about the invite, and returns when the relay took
    /// it.
    ///
    /// Call it after [`Node::host_invite`] or [`Node::host_recovery`] and before the invite
    /// is shown. A new device has no certificate, so the relay admits it only as the guest
    /// of an invite that the relay knows. If the device came before the relay knew the
    /// invite, the relay would refuse it.
    ///
    /// If the invite names the relay whose key is in the configuration of this node, the
    /// call writes a file with a hash of the guest token and the end time of the invite,
    /// and waits at most 5 seconds for the relay process to take it. With no answer in
    /// that time it removes the file and returns [`Error::RelayNotRunning`].
    ///
    /// If the invite names another own relay that this node is online through, the call
    /// sends the same bytes to that relay and waits at most 5 seconds. A relay that holds
    /// too many live invites gives [`Error::RelayRefusedInvite`], and no answer gives
    /// [`Error::OwnRelayUnreachable`]. Only a relay on a machine without the root keys
    /// answers.
    ///
    /// Do not show the invite after an error. An invite that names no relay, or a relay
    /// that this node does not use, changes nothing.
    pub async fn announce_invite(&self, invite: &Invite) -> Result<()> {
        let Some((named, _)) = invite.relay() else {
            return Ok(());
        };
        let until = guests::now() + Invite::LIFETIME.as_secs();
        let guest = Guest::of(&invite.guest_token(), until);
        if let Some((_, base)) = self
            .own_relay
            .as_ref()
            .filter(|own| named == pin_of(&own.0))
        {
            let base = base.clone();
            let announcing =
                tokio::task::spawn_blocking(move || guests::announce(&base, guest, guests::ANSWER));
            return announcing.await.unwrap_or(Err(Error::RelayNotRunning));
        }
        let desks = self.relays.desks(|key| named == pin_of(key));
        let Some((_, desk)) = desks.into_iter().next() else {
            return Ok(());
        };
        let bytes = guest.to_bytes();
        let told = control::tell(&self.endpoint, desk, control::GUEST, &bytes, guests::ANSWER);
        match told.await {
            Some(control::TAKEN) => Ok(()),
            Some(_) => Err(Error::RelayRefusedInvite),
            None => Err(Error::OwnRelayUnreachable),
        }
    }

    /// One sentence for the person while the node is paused. It names no command and no
    /// button.
    pub const PAUSED: &str =
        "Another command of The Net is using this device. This one is paused until it ends.";

    /// One sentence for the person when the pause ends. It names no command and no button.
    pub const RESUMED: &str = "The other command of The Net ended. This one works again.";

    /// Tells if this node is paused: another process on this machine started a node with
    /// the same key file after this one, and it still runs.
    ///
    /// A relay keeps one connection for each node key and sends everything to the newest
    /// one. So a paused node gets no connection, and its own dials can fail. The node looks
    /// every 2 seconds, emits [`NetEvent::NodePaused`] and [`NetEvent::NodeResumed`], and
    /// works again when the other process ends. A process that ended without a clean exit
    /// does not pause anything: its marker is a file that no process holds a lock on.
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    /// Lets the person on this node approve the requests for its share of the quorum.
    ///
    /// The machine that holds the root keys asks for the share when it rotates the root key
    /// or makes a new set of shares. A request reaches the person only if the current root
    /// key of the key log of this node signed it, for the set that the node holds. Without
    /// a call of this method the node refuses each request. A later call takes the
    /// requests over from an earlier one.
    pub fn share_requests(&self) -> ShareRequests {
        self.syncer.approver.listen()
    }

    /// Asks the devices of `call` for their shares, and returns the shares when as many
    /// devices as [`ShareCall::need`] gave theirs.
    ///
    /// The node first sends each device the share that waits for it, if one does. Each
    /// device answers only after its person approved, so `limit` is the time for the
    /// person: 2 minutes is the time that a device waits. A device that refuses or does not
    /// answer gives a [`NetEvent::ShareSyncFailed`]. With too few shares the error is
    /// [`Error::TooFewShares`]. `call` must be made for this node.
    pub async fn collect_shares(
        &self,
        call: &ShareCall,
        limit: Duration,
    ) -> Result<CollectedShares> {
        self.syncer.collect(&self.hello, call, limit).await
    }

    /// Makes an invite for one new device and accepts the device that uses it.
    ///
    /// The node must have its own device proof. `role` is the role of the new device.
    /// `admit` gets the key of the device that proved the secret of the invite, before the
    /// person is asked. If it returns [`Error::DeviceIsRevoked`], the device is refused as a
    /// revoked device, and no request comes. Any other error also refuses the device.
    /// `issuer` makes the proof of the new device from its key, the role and the name that
    /// the person approved. The node checks that proof before it sends it. `issuer` does not
    /// write the device into the list of the devices of the person. `record` does that: the
    /// node calls it with the proof after the device confirmed that it stored the proof. A
    /// device that does not confirm in 5 seconds is not recorded, and the pairing fails with
    /// [`PairFailure::NotConfirmed`]. The invite ends after one request with a proof of its
    /// secret, after 10 minutes, or when the returned value is dropped. The node then drops
    /// `admit`, `issuer` and `record`.
    pub fn host_invite<A, I, R>(
        &self,
        role: DeviceRole,
        admit: A,
        issuer: I,
        record: R,
    ) -> Result<Hosting>
    where
        A: Fn(NodeId) -> Result<()> + Send + Sync + 'static,
        I: Fn(NodeId, DeviceRole, DeviceName) -> Result<DeviceProof> + Send + Sync + 'static,
        R: Fn(&DeviceProof) -> Result<()> + Send + Sync + 'static,
    {
        self.host(
            LIFETIME,
            role,
            Arc::new(admit),
            Arc::new(issuer),
            Arc::new(record),
        )
    }

    #[cfg(test)]
    pub(crate) fn host_invite_for<I>(
        &self,
        lifetime: Duration,
        role: DeviceRole,
        issuer: I,
    ) -> Result<Hosting>
    where
        I: Fn(NodeId, DeviceRole, DeviceName) -> Result<DeviceProof> + Send + Sync + 'static,
    {
        self.host(
            lifetime,
            role,
            Arc::new(|_| Ok(())),
            Arc::new(issuer),
            Arc::new(|_| Ok(())),
        )
    }

    #[cfg(test)]
    pub(crate) fn hello(&self) -> &Hello {
        &self.hello
    }

    #[cfg(test)]
    pub(crate) async fn tell_reach(
        &self,
        peer: NodeId,
        report: crate::sync::reach::Report,
    ) -> Option<u8> {
        self.syncer.tell_reach(peer, report).await
    }

    #[cfg(test)]
    pub(crate) fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    fn host(
        &self,
        lifetime: Duration,
        role: DeviceRole,
        admit: Arc<Admit>,
        issuer: Arc<Issuer>,
        record: Arc<Record>,
    ) -> Result<Hosting> {
        self.reachable()?;
        let own = self
            .own
            .proof()
            .ok_or(Error::PairFailed(PairFailure::NoOwnProof))?;
        self.pairing
            .host(lifetime, &own, role, admit, issuer, record)
    }

    /// Joins the person of the node that made `invite`, and returns the proof of this node.
    ///
    /// The node must have no device proof. It proposes `name` and gives the 6 digits to
    /// `on_code`, for the person to compare. Then it waits for the person to approve on the
    /// root machine. The proof is checked first. Then the node stores it in the proof file of
    /// its configuration, as [`DeviceProof::install`] does, and tells the root machine that
    /// it did. Only then does the root machine write the device into its list. A node with
    /// no proof file confirms and returns the proof, and the caller keeps it. A proof that
    /// cannot be stored is an error, and the root machine gets no confirmation.
    ///
    /// An invite of a node on own relays also brings the relay list and the address records
    /// of the person. The node stores them before it confirms. If it holds no list with a
    /// record after that, the pairing still ends well, and the node emits
    /// [`NetEvent::RelayListNotTaken`] before this call returns.
    ///
    /// This node does not use the new proof: start a new node with it.
    pub async fn join(
        &self,
        invite: &Invite,
        name: DeviceName,
        on_code: impl FnOnce(PairCode),
    ) -> Result<DeviceProof> {
        if self.own.person().is_some() {
            return Err(Error::PairFailed(PairFailure::HasProof));
        }
        self.reachable()?;
        let file = self.own.files().proof.clone();
        let (proof, without_list) =
            join(&self.endpoint, &self.relays, invite, name, file, on_code).await?;
        if without_list {
            let _ = self.events.send(NetEvent::RelayListNotTaken {
                peer: invite.root(),
            });
        }
        Ok(proof)
    }

    /// Makes an invite for one machine that recovers the identity of the person, after the
    /// machine that held the root keys was lost.
    ///
    /// The node must have its own device proof. The machine that proves the secret of the
    /// invite waits for the person to approve on this node. After the approval the node
    /// gives its key log, its revocation list, its rotation bundle and its share of the
    /// quorum, if it holds one of the current root key. The share is encrypted to the node
    /// key of that machine and bound to the invite. The invite ends after one request with
    /// a proof of its secret, after 10 minutes, or when the returned value is dropped.
    pub fn host_recovery(&self) -> Result<RecoveryHosting> {
        self.host_recovery_for(LIFETIME)
    }

    pub(crate) fn host_recovery_for(&self, lifetime: Duration) -> Result<RecoveryHosting> {
        self.reachable()?;
        let proof = self
            .own
            .proof()
            .ok_or(Error::PairFailed(PairFailure::NoOwnProof))?;
        let (own, registry) = (self.own.clone(), self.registry.clone());
        let relays = self.relays.clone();
        let secret = self.endpoint.secret_key().clone();
        let kit = move |peer: NodeId, session: [u8; 32]| {
            let (key, known) = (secret.as_signing_key(), relays.known());
            recover::make(&own, &registry, &known, key, peer, &session)
        };
        self.pairing
            .host_recovery(lifetime, proof.log().root_seq(), Arc::new(kit))
    }

    /// Asks the device that made `invite` for what a recovery needs, and returns it.
    ///
    /// The node must have no device proof. It gives the 6 digits to `on_code`, for the
    /// person to compare, and waits for the person to approve on the device. The kit is
    /// checked before it is returned: the proof of the device, its revocation list and its
    /// bundle are valid, and its share opens only for this node and this invite.
    pub async fn recover(
        &self,
        invite: &Invite,
        on_code: impl FnOnce(PairCode),
    ) -> Result<RecoveryKit> {
        if self.own.person().is_some() {
            return Err(Error::PairFailed(PairFailure::HasProof));
        }
        self.reachable()?;
        let (bytes, session) = fetch_kit(&self.endpoint, &self.relays, invite, on_code).await?;
        let (helper, secret) = (invite.root(), self.endpoint.secret_key().clone());
        tokio::task::spawn_blocking(move || {
            recover::open(&bytes, helper, secret.as_signing_key(), &session)
        })
        .await
        .unwrap_or(Err(Error::PairFailed(PairFailure::NotChecked)))
    }

    /// The events of this node. The first caller also gets everything that happened since `bind`.
    pub fn events(&self) -> Events {
        let backlog = self.backlog.lock().ok().and_then(|mut slot| slot.take());
        Events::new(backlog.unwrap_or_else(|| self.events.subscribe()))
    }

    /// Stops the node and closes its connections.
    pub async fn close(self) {
        self.stop().await;
    }

    async fn stop(&self) {
        if let Some(directory) = &self.directory {
            directory.remove(self.endpoint.id());
        }
        self.accepting.abort();
        self.watching.abort();
        self.taking.abort();
        if let Some(announcing) = &self.announcing {
            announcing.abort();
        }
        if let Some(managing) = &self.managing {
            managing.abort();
        }
        if let Some(pausing) = &self.pausing {
            pausing.abort();
        }
        let marker = self.marker.lock().ok().and_then(|mut marker| marker.take());
        if let Some(marker) = marker {
            let _ = tokio::task::spawn_blocking(move || marker.release()).await;
        }
        self.syncer.halt().await;
    }

    fn desks(&self) -> Desks {
        Desks {
            syncer: self.syncer.clone(),
            calls: self.calls.clone(),
        }
    }

    fn reachable(&self) -> Result<()> {
        if self.off {
            return Err(Error::PublicServicesOff);
        }
        Ok(())
    }

    pub(crate) async fn connect(&self, id: NodeId) -> Result<iroh::endpoint::Connection> {
        self.reachable()?;
        let address = self.relays.dial_address(id).await?;
        tokio::time::timeout(CONNECT_TIMEOUT, self.endpoint.connect(address, ALPN))
            .await
            .map_err(|_| Error::ConnectTimeout)?
            .map_err(Error::connect)
    }
}

async fn bind_public(
    secret: SecretKey,
    relay: Option<RelayAddr>,
    port: Option<u16>,
) -> Result<Endpoint> {
    let mut builder = Endpoint::builder(presets::N0)
        .secret_key(secret)
        .alpns(vec![ALPN.to_vec()]);

    if let Some(relay) = relay {
        builder = builder.relay_mode(RelayMode::Custom(relay.url().into()));
    }

    if let Some(port) = port {
        builder = builder
            .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))
            .map_err(Error::bind)?;
    }

    builder.bind().await.map_err(Error::bind)
}

pub(crate) fn off_builder(secret: SecretKey, port: Option<u16>) -> Result<iroh::endpoint::Builder> {
    let builder = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_address_lookup()
        .portmapper_config(PortmapperConfig::Disabled)
        .secret_key(secret)
        .alpns(vec![ALPN.to_vec()]);
    match port {
        Some(port) => builder
            .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))
            .map_err(Error::bind),
        None => Ok(builder),
    }
}

pub(crate) type Adjust = Box<dyn FnOnce(iroh::endpoint::Builder) -> iroh::endpoint::Builder + Send>;

pub(crate) fn own_builder(
    secret: SecretKey,
    port: Option<u16>,
    relays: &Arc<Relays>,
) -> Result<iroh::endpoint::Builder> {
    let builder = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Custom(RelayMap::empty()))
        .clear_address_lookup()
        .portmapper_config(PortmapperConfig::Disabled)
        .ca_tls_config(relays.trust())
        .dns_resolver(relays.names().resolver())
        .hooks(Guard(relays.clone()))
        .secret_key(secret)
        .alpns(vec![ALPN.to_vec()]);
    match port {
        Some(port) => builder
            .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))
            .map_err(Error::bind),
        None => Ok(builder),
    }
}

pub(crate) async fn bind_local(
    secret: SecretKey,
    directory: &LocalDirectory,
    port: Option<u16>,
) -> Result<Endpoint> {
    let endpoint = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .address_lookup(directory.lookup())
        .secret_key(secret)
        .alpns(vec![ALPN.to_vec()])
        .clear_ip_transports()
        .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, port.unwrap_or(0))))
        .map_err(Error::bind)?
        .bind()
        .await
        .map_err(Error::bind)?;

    let sockets = endpoint
        .bound_sockets()
        .into_iter()
        .filter(|socket| socket.ip().is_loopback())
        .map(TransportAddr::Ip);
    directory.register(EndpointAddr::from_parts(endpoint.id(), sockets));

    Ok(endpoint)
}

async fn watch_marker(
    marker: Arc<Marker>,
    paused: Arc<AtomicBool>,
    relays: Arc<Relays>,
    events: broadcast::Sender<NetEvent>,
) {
    loop {
        tokio::time::sleep(FILE_POLL).await;
        let looking = marker.clone();
        let behind = tokio::task::spawn_blocking(move || looking.is_behind_another()).await;
        let Ok(behind) = behind else {
            continue;
        };
        if paused.swap(behind, Ordering::SeqCst) != behind {
            relays.rest(behind);
            let _ = events.send(match behind {
                true => NetEvent::NodePaused,
                false => NetEvent::NodeResumed,
            });
        }
    }
}

async fn announce(endpoint: Endpoint, events: broadcast::Sender<NetEvent>) {
    let online = tokio::time::timeout(ONLINE_TIMEOUT, endpoint.online()).await;
    let event = match online {
        Ok(()) => NetEvent::Online {
            relays: endpoint
                .addr()
                .relay_urls()
                .cloned()
                .map(RelayAddr::new)
                .collect(),
        },
        Err(_) => NetEvent::RelayUnreachable,
    };
    let _ = events.send(event);
}

fn handshake_failure(error: &ConnectingError) -> ConnectionFailure {
    match error {
        ConnectingError::ConnectionError { source, .. } => ConnectionFailure::of(source),
        _ => ConnectionFailure::Other,
    }
}

async fn accept(
    endpoint: Endpoint,
    hello: Arc<Hello>,
    pairing: Arc<Pairing>,
    desks: Desks,
    events: broadcast::Sender<NetEvent>,
) {
    while let Some(incoming) = endpoint.accept().await {
        let (hello, pairing, events) = (hello.clone(), pairing.clone(), events.clone());
        let desks = desks.clone();
        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) if conn.alpn() == pair::ALPN => serve_pairing(conn, pairing, events).await,
                Ok(conn) => welcome(conn, &hello, &desks, events).await,
                Err(error) => {
                    let _ = events.send(NetEvent::ConnectionFailed {
                        failure: handshake_failure(&error),
                        reason: report(&error),
                    });
                }
            }
        });
    }
}

async fn welcome(
    conn: iroh::endpoint::Connection,
    hello: &Hello,
    desks: &Desks,
    events: broadcast::Sender<NetEvent>,
) {
    let syncer = &desks.syncer;
    let peer = NodeId::new(conn.remote_id());
    let direction = Direction::Incoming;
    let _ = events.send(NetEvent::Connected { peer, direction });
    watch_paths(&conn, peer, events.clone());

    match answer(&conn, hello).await {
        Ok((identified, entry)) => {
            let _ = events.send(NetEvent::PeerIdentified {
                peer,
                person: identified.person(),
                direction,
            });
            if identified.friend_level().is_none() {
                record_peer(&syncer.own, &identified, &events);
                tokio::spawn(syncer.clone().offer_share(conn.clone(), peer));
            }
            serve(&conn, Remote::of(&identified), desks, &events).await;
            drop(entry);
            if rejected_by_peer(&conn) {
                let _ = events.send(NetEvent::RejectedByPeer { peer, direction });
            }
        }
        Err(refusal) => {
            let _ = events.send(refused(peer, direction, &refusal));
        }
    }
    let _ = events.send(NetEvent::Disconnected { peer, direction });
}

fn record_peer(own: &Own, peer: &Peer, events: &broadcast::Sender<NetEvent>) {
    let (Some(dir), Some(proof)) = (own.files().registry.clone(), peer.proof().cloned()) else {
        return;
    };
    let (node, events) = (peer.node(), events.clone());
    tokio::spawn(async move {
        let name = proof.cert().name().clone();
        let recorded =
            tokio::task::spawn_blocking(move || RootStore::new(&dir).record_device(&proof)).await;
        if matches!(recorded, Ok(Ok(true))) {
            let _ = events.send(NetEvent::DeviceRecorded { peer: node, name });
        }
    });
}

async fn watch_close(
    conn: iroh::endpoint::Connection,
    remote: Remote,
    entry: Entry,
    desks: Desks,
    events: broadcast::Sender<NetEvent>,
) {
    let (peer, direction) = (remote.node, Direction::Outgoing);
    serve(&conn, remote, &desks, &events).await;
    conn.closed().await;
    drop(entry);
    if rejected_by_peer(&conn) {
        let _ = events.send(NetEvent::RejectedByPeer { peer, direction });
    }
    let _ = events.send(NetEvent::Disconnected { peer, direction });
}

fn refused(peer: NodeId, direction: Direction, refusal: &Refusal) -> NetEvent {
    match *refusal {
        Refusal::Failed(reason) => NetEvent::HelloFailed {
            peer,
            reason,
            direction,
        },
        Refusal::Rejected { person, reason } => NetEvent::PeerRejected {
            peer,
            person,
            reason,
            direction,
        },
        Refusal::RejectedByPeer => NetEvent::RejectedByPeer { peer, direction },
        Refusal::Conflict => NetEvent::KeyLogConflict { peer, direction },
        Refusal::CaughtUp { root_seq } => NetEvent::CaughtUp {
            peer,
            root_seq,
            direction,
        },
        Refusal::PeerCaughtUp { root_seq } => NetEvent::PeerCaughtUp {
            peer,
            root_seq,
            direction,
        },
        Refusal::NotReissued => NetEvent::NotReissued { peer, direction },
    }
}

mod calls;
mod friends;

#[cfg(test)]
mod call_tests;
#[cfg(test)]
mod friend_tests;
#[cfg(test)]
mod own_relay_tests;

#[cfg(test)]
mod tests {
    use super::Node;
    use crate::{
        config::{Discovery, LocalDirectory, NodeConfig},
        device_proof::{DeviceProof, testing::proof_for},
        error::Error,
        identity::Identity,
    };

    fn config(identity: Identity, proof: Option<DeviceProof>) -> NodeConfig {
        NodeConfig {
            identity,
            discovery: Discovery::Local(LocalDirectory::new()),
            port: None,
            proof,
            revocation: None,
            revocation_file: None,
            proof_file: None,
            bundle: None,
            bundle_file: None,
            share_file: None,
            pending_shares: None,
            registry_dir: None,
            relays: Default::default(),
            relays_files: None,
            places: Default::default(),
            running_file: None,
            own_relay: None,
            shared_relay: None,
            friends_dir: None,
            devices_file: None,
        }
    }

    #[tokio::test]
    async fn a_local_node_binds_no_socket_outside_loopback() {
        let node = Node::bind(config(Identity::generate(), None))
            .await
            .unwrap();

        let sockets = node.endpoint().bound_sockets();

        assert!(!sockets.is_empty());
        assert!(
            sockets.iter().all(|socket| socket.ip().is_loopback()),
            "{sockets:?}"
        );
        node.close().await;
    }

    #[tokio::test]
    async fn a_node_without_a_proof_has_none() {
        let node = Node::bind(config(Identity::generate(), None))
            .await
            .unwrap();

        assert_eq!(node.proof(), None);
    }

    #[tokio::test]
    async fn a_node_keeps_the_proof_that_was_issued_for_it() {
        let identity = Identity::generate();
        let proof = proof_for(identity.id());

        let node = Node::bind(config(identity, Some(proof.clone())))
            .await
            .unwrap();

        assert_eq!(node.proof(), Some(proof));
        assert_eq!(node.proof().unwrap().cert().node(), node.id());
    }

    #[tokio::test]
    async fn a_node_does_not_start_with_the_proof_of_another_node() {
        let identity = Identity::generate();
        let own = identity.id();
        let stranger = Identity::generate().id();

        let error = Node::bind(config(identity, Some(proof_for(stranger))))
            .await
            .unwrap_err();

        assert!(
            matches!(
                error,
                Error::ProofForAnotherDevice { expected, found }
                    if expected == own && found == stranger
            ),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_node_does_not_start_with_a_proof_that_does_not_verify() {
        let identity = Identity::generate();
        let good = proof_for(identity.id());
        let mut bytes = good.to_canonical_bytes();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let forged = DeviceProof::from_canonical_bytes(&bytes).unwrap();

        let error = Node::bind(config(identity, Some(forged)))
            .await
            .unwrap_err();

        assert!(matches!(error, Error::BadSignature), "{error}");
    }
}
