use std::{
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};

use iroh::{Endpoint, endpoint::Connection};
use tokio::sync::Semaphore;

use crate::{
    event::Route,
    hello::{ALPN, CLOSED_NORMALLY, Hello, Refusal, greet},
    id::NodeId,
    paths::current_route,
    ping::ping,
    registry::Entry,
    relay::net::Relays,
};

pub(crate) const AT_ONCE: usize = 8;
pub(crate) const ONE_LIMIT: Duration = Duration::from_secs(5);
const DIRECT_WAIT: Duration = Duration::from_secs(1);
const DIRECT_POLL: Duration = Duration::from_millis(50);

pub(crate) const NO_ANSWER: &str = "no answer";
pub(crate) const REJECTED: &str = "rejected";
pub(crate) const HELLO_FAILED: &str = "hello failed";
pub(crate) const NOT_CHECKED: &str = "not checked in time";
pub(crate) const KEY_LOG_CONFLICT: &str = "key log conflict";
pub(crate) const NOT_REISSUED: &str = "not re-issued";

/// What a probe found out about one node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    node: NodeId,
    status: ProbeStatus,
}

impl Probe {
    /// The node that was probed.
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// If the node answered, and how.
    pub fn status(&self) -> &ProbeStatus {
        &self.status
    }

    pub(crate) fn not_checked_if_offline(&mut self) {
        if matches!(self.status, ProbeStatus::Offline(NO_ANSWER | NOT_CHECKED)) {
            self.status = ProbeStatus::Paused;
        }
    }
}

/// The result of a probe of one node.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProbeStatus {
    /// The node admitted this node in the hello and answered a ping.
    Online {
        /// The route of the connection when the ping was sent, if one was selected.
        route: Option<Route>,
        /// The time that the answer to the ping took.
        rtt: Duration,
    },
    /// The node did not answer as a device that this node talks to. The text is one of
    /// `no answer`, `rejected`, `hello failed`, `not checked in time`, `key log conflict`
    /// and `not re-issued`.
    Offline(&'static str),
    /// The node did not answer, and this node was paused during the probe, because another
    /// process on this machine used the same key: see
    /// [`Node::is_paused`](crate::Node::is_paused). So the probe says nothing about the
    /// node.
    Paused,
}

impl ProbeStatus {
    /// One short plain sentence for the person: if the node answered, over which route and
    /// in what time, or why it counts as offline. The text names no command and no button.
    pub fn explain(&self) -> String {
        match self {
            Self::Online { route, rtt } => {
                let time = match rtt.as_millis() {
                    0 => "under 1 ms".to_string(),
                    _ => format!("{:.0} ms", rtt.as_secs_f64() * 1000.0),
                };
                match route {
                    Some(Route::Direct(_)) => format!("Online, direct, {time}."),
                    Some(Route::Relay(_)) => format!("Online, through a relay, {time}."),
                    _ => format!("Online, {time}."),
                }
            }
            Self::Paused => "Not checked: another command of The Net is using this device.".into(),
            Self::Offline(reason) => match *reason {
                NO_ANSWER => "Did not answer.".into(),
                REJECTED => "Answered, and did not accept this machine.".into(),
                HELLO_FAILED => {
                    "Answered, but the two machines did not understand each other.".into()
                }
                NOT_CHECKED => "Not checked in time.".into(),
                KEY_LOG_CONFLICT => {
                    "Its key log conflicts with the key log of this machine.".into()
                }
                NOT_REISSUED => {
                    "Missed a rotation of the root key and has no new certificate.".into()
                }
                other => format!("Offline: {other}."),
            },
        }
    }
}

pub(crate) async fn probe_all<F, Fut>(
    nodes: &[NodeId],
    at_once: usize,
    limit: Duration,
    one: F,
) -> Vec<Probe>
where
    F: Fn(NodeId) -> Fut,
    Fut: Future<Output = ProbeStatus> + Send + 'static,
{
    let deadline = tokio::time::Instant::now() + limit;
    let gate = Arc::new(Semaphore::new(at_once));
    let mut tasks = Vec::with_capacity(nodes.len());
    for node in nodes {
        let (gate, check) = (gate.clone(), one(*node));
        tasks.push(tokio::spawn(async move {
            let checking = async {
                let _permit = gate.acquire().await.ok()?;
                Some(check.await)
            };
            tokio::time::timeout_at(deadline, checking)
                .await
                .ok()
                .flatten()
        }));
    }

    let mut probes = Vec::with_capacity(nodes.len());
    for (node, task) in nodes.iter().zip(tasks) {
        let status = task
            .await
            .ok()
            .flatten()
            .unwrap_or(ProbeStatus::Offline(NOT_CHECKED));
        probes.push(Probe {
            node: *node,
            status,
        });
    }
    probes
}

pub(crate) async fn probe_one(
    endpoint: Endpoint,
    relays: Arc<Relays>,
    hello: Arc<Hello>,
    id: NodeId,
) -> ProbeStatus {
    tokio::time::timeout(ONE_LIMIT, check(&endpoint, &relays, &hello, id))
        .await
        .unwrap_or(Err(NO_ANSWER))
        .unwrap_or_else(ProbeStatus::Offline)
}

pub(crate) struct Closing(pub(crate) Connection);

impl Drop for Closing {
    fn drop(&mut self) {
        self.0.close(CLOSED_NORMALLY.into(), b"bye");
    }
}

async fn check(
    endpoint: &Endpoint,
    relays: &Relays,
    hello: &Hello,
    id: NodeId,
) -> Result<ProbeStatus, &'static str> {
    let (conn, _entry) = match greeted(endpoint, relays, hello, id).await? {
        Err(refusal) if refusal.is_catch_up() => greeted(endpoint, relays, hello, id).await?,
        outcome => outcome,
    }
    .map_err(|refusal| reason(&refusal))?;

    let mut rtt = timed_ping(&conn.0, 0).await?;
    if !is_direct(&conn.0) {
        wait_until(|| is_direct(&conn.0), DIRECT_WAIT, DIRECT_POLL).await;
        if let Ok(second) = timed_ping(&conn.0, 1).await {
            rtt = second;
        }
    }
    Ok(ProbeStatus::Online {
        route: current_route(&conn.0),
        rtt,
    })
}

pub(crate) async fn greeted(
    endpoint: &Endpoint,
    relays: &Relays,
    hello: &Hello,
    id: NodeId,
) -> Result<Result<(Closing, Entry), Refusal>, &'static str> {
    let address = relays.dial_address(id).await.map_err(|_| NO_ANSWER)?;
    let conn = endpoint
        .connect(address, ALPN)
        .await
        .map_err(|_| NO_ANSWER)?;
    let conn = Closing(conn);
    Ok(greet(&conn.0, hello).await.map(|(_, entry)| (conn, entry)))
}

async fn timed_ping(conn: &Connection, seq: u32) -> Result<Duration, &'static str> {
    let started = Instant::now();
    ping(conn, seq).await.map_err(|_| NO_ANSWER)?;
    Ok(started.elapsed())
}

fn is_direct(conn: &Connection) -> bool {
    matches!(current_route(conn), Some(Route::Direct(_)))
}

pub(crate) fn reason(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::Failed(_) | Refusal::CaughtUp { .. } | Refusal::PeerCaughtUp { .. } => {
            HELLO_FAILED
        }
        Refusal::Rejected { .. } | Refusal::RejectedByPeer => REJECTED,
        Refusal::Conflict => KEY_LOG_CONFLICT,
        Refusal::NotReissued => NOT_REISSUED,
    }
}

pub(crate) async fn wait_until(done: impl Fn() -> bool, limit: Duration, poll: Duration) -> bool {
    let end = Instant::now() + limit;
    while !done() {
        if Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(poll).await;
    }
    true
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };

    use super::{
        AT_ONCE, HELLO_FAILED, KEY_LOG_CONFLICT, NO_ANSWER, NOT_CHECKED, NOT_REISSUED, ONE_LIMIT,
        Probe, ProbeStatus, REJECTED, probe_all, reason, wait_until,
    };
    use crate::{
        bundle::RotationBundle,
        config::{Discovery, LocalDirectory, NodeConfig},
        device_proof::testing::{ROTATED, bundle_with, proof_of, proof_with},
        event::{NetEvent, Route},
        hello::Refusal,
        id::NodeId,
        identity::Identity,
        node::Node,
        person::InceptionRecord,
        revocation::RevocationList,
        root::RootKey,
        rotation::KeyLog,
    };

    const ALICE: u8 = 1;
    const BOB: u8 = 5;

    async fn node(
        directory: &LocalDirectory,
        person: Option<u8>,
        list: Option<RevocationList>,
    ) -> Node {
        let identity = Identity::generate();
        let proof = person.map(|seed| proof_of(seed, identity.id()));
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(directory.clone()),
            port: None,
            proof,
            revocation: list,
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
        })
        .await
        .unwrap()
    }

    fn revoked(nodes: &[NodeId]) -> RevocationList {
        let root = RootKey::from_seed([ALICE; 32]);
        let next = RootKey::from_seed([ALICE.wrapping_add(2); 32]);
        let record = KeyLog::from(InceptionRecord::new(&root.public(), &next.public()));
        RevocationList::sign(&root, &record, 1, nodes.to_vec()).unwrap()
    }

    fn ids(count: usize) -> Vec<NodeId> {
        (0..count).map(|_| Identity::generate().id()).collect()
    }

    fn online() -> ProbeStatus {
        ProbeStatus::Online {
            route: None,
            rtt: Duration::from_millis(1),
        }
    }

    #[tokio::test]
    async fn own_devices_that_run_are_online_and_one_that_does_not_run_gives_no_answer() {
        let directory = LocalDirectory::new();
        let root = node(&directory, Some(ALICE), None).await;
        let (laptop, phone) = (
            node(&directory, Some(ALICE), None).await,
            node(&directory, Some(ALICE), None).await,
        );
        let off = Identity::generate().id();
        let started = Instant::now();

        let probes = root
            .probe(&[laptop.id(), off, phone.id()], Duration::from_secs(10))
            .await;

        assert!(started.elapsed() < Duration::from_secs(10));
        let nodes: Vec<NodeId> = probes.iter().map(Probe::node).collect();
        assert_eq!(nodes, [laptop.id(), off, phone.id()]);
        for probe in [&probes[0], &probes[2]] {
            let ProbeStatus::Online { route, rtt } = probe.status() else {
                panic!("{probe:?}");
            };
            assert!(
                matches!(route, Some(Route::Direct(addr)) if addr.ip().is_loopback()),
                "{route:?}"
            );
            assert!(*rtt > Duration::ZERO && *rtt < Duration::from_secs(5));
        }
        assert_eq!(probes[1].status(), &ProbeStatus::Offline(NO_ANSWER));
    }

    #[tokio::test]
    async fn a_revoked_device_and_a_device_of_another_person_are_rejected() {
        let directory = LocalDirectory::new();
        let gone = node(&directory, Some(ALICE), None).await;
        let foreign = node(&directory, Some(BOB), None).await;
        let open = node(&directory, None, None).await;
        let own = node(&directory, Some(ALICE), None).await;
        let root = node(&directory, Some(ALICE), Some(revoked(&[gone.id()]))).await;

        let probes = root
            .probe(
                &[gone.id(), foreign.id(), open.id(), own.id()],
                Duration::from_secs(10),
            )
            .await;

        for probe in &probes[..3] {
            assert_eq!(probe.status(), &ProbeStatus::Offline(REJECTED), "{probe:?}");
        }
        assert!(matches!(probes[3].status(), ProbeStatus::Online { .. }));
    }

    #[tokio::test]
    async fn a_probe_sends_no_events_and_leaves_no_connection_and_no_list() {
        let directory = LocalDirectory::new();
        let stranger = Identity::generate().id();
        let laptop = node(&directory, Some(ALICE), None).await;
        let root = node(&directory, Some(ALICE), Some(revoked(&[stranger]))).await;
        let mut events = root.events();
        let mut seen = laptop.events();

        let probes = root.probe(&[laptop.id()], Duration::from_secs(10)).await;

        assert!(matches!(probes[0].status(), ProbeStatus::Online { .. }));
        let closed = async {
            loop {
                if let Some(NetEvent::Disconnected { peer, .. }) = seen.next().await {
                    return peer;
                }
            }
        };
        let peer = tokio::time::timeout(Duration::from_secs(5), closed)
            .await
            .expect("the probe left its connection open");
        assert_eq!(peer, root.id());
        assert_eq!(laptop.revocation_list(), None);
        let quiet = tokio::time::timeout(Duration::from_millis(200), async {
            loop {
                match events.next().await {
                    Some(NetEvent::LocalMode) => continue,
                    other => return other,
                }
            }
        })
        .await;
        assert!(quiet.is_err(), "{quiet:?}");
    }

    #[tokio::test]
    async fn no_more_than_the_limit_of_probes_run_at_once() {
        let (running, most, calls) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        let nodes = ids(20);

        let probes = probe_all(&nodes, 3, Duration::from_secs(10), |_| {
            let (running, most, calls) = (running.clone(), most.clone(), calls.clone());
            async move {
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                most.fetch_max(now, Ordering::SeqCst);
                calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
                running.fetch_sub(1, Ordering::SeqCst);
                online()
            }
        })
        .await;

        assert_eq!(most.load(Ordering::SeqCst), 3);
        assert_eq!(calls.load(Ordering::SeqCst), 20);
        assert_eq!(probes.len(), 20);
        assert!(probes.iter().all(|probe| probe.status() == &online()));
        assert_eq!(AT_ONCE, 8);
        assert_eq!(ONE_LIMIT, Duration::from_secs(5));
    }

    #[tokio::test]
    async fn the_results_keep_the_order_of_the_nodes() {
        let nodes = ids(6);
        let first = nodes[0];

        let probes = probe_all(&nodes, 6, Duration::from_secs(10), move |node| async move {
            if node == first {
                tokio::time::sleep(Duration::from_millis(100)).await;
                ProbeStatus::Offline(NO_ANSWER)
            } else {
                online()
            }
        })
        .await;

        let order: Vec<NodeId> = probes.iter().map(Probe::node).collect();
        assert_eq!(order, nodes);
        assert_eq!(probes[0].status(), &ProbeStatus::Offline(NO_ANSWER));
        assert!(probes[1..].iter().all(|probe| probe.status() == &online()));
    }

    #[tokio::test]
    async fn a_probe_that_is_not_done_at_the_time_limit_is_not_checked() {
        let nodes = ids(5);
        let slow = nodes[1];
        let started = Instant::now();

        let probes = probe_all(
            &nodes,
            2,
            Duration::from_millis(500),
            move |node| async move {
                if node == slow {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                } else {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                online()
            },
        )
        .await;

        assert!(started.elapsed() < Duration::from_secs(5));
        let statuses: Vec<&ProbeStatus> = probes.iter().map(Probe::status).collect();
        let late = ProbeStatus::Offline(NOT_CHECKED);
        assert_eq!(statuses, [&online(), &late, &online(), &late, &late]);
    }

    #[tokio::test]
    async fn a_probe_of_no_nodes_returns_at_once() {
        let probes = probe_all(&[], 8, Duration::from_secs(10), |_| async { online() }).await;

        assert!(probes.is_empty());
    }

    #[test]
    fn each_status_has_one_plain_sentence_for_the_person() {
        let online = |route| ProbeStatus::Online {
            route,
            rtt: Duration::from_micros(12_400),
        };
        let direct = Route::Direct(([127, 0, 0, 1], 4000).into());
        let relay = Route::Relay("https://relay.example".parse().unwrap());

        assert_eq!(online(Some(direct)).explain(), "Online, direct, 12 ms.");
        assert_eq!(
            online(Some(relay)).explain(),
            "Online, through a relay, 12 ms."
        );
        assert_eq!(online(None).explain(), "Online, 12 ms.");
        let instant = ProbeStatus::Online {
            route: None,
            rtt: Duration::from_micros(400),
        };
        assert_eq!(instant.explain(), "Online, under 1 ms.");
        assert_eq!(ProbeStatus::Offline(NO_ANSWER).explain(), "Did not answer.");
        let reasons = [
            NO_ANSWER,
            REJECTED,
            HELLO_FAILED,
            NOT_CHECKED,
            KEY_LOG_CONFLICT,
            NOT_REISSUED,
            "something new",
        ];
        let texts: Vec<String> = reasons
            .iter()
            .map(|reason| ProbeStatus::Offline(reason).explain())
            .collect();
        for text in &texts {
            assert!(
                text.ends_with('.') && text.starts_with(char::is_uppercase),
                "{text}"
            );
            assert!(!text.contains('`') && !text.contains("net "), "{text}");
            assert_eq!(
                texts.iter().filter(|other| *other == text).count(),
                1,
                "{text}"
            );
        }
        assert_eq!(texts[6], "Offline: something new.");
    }

    #[test]
    fn the_reason_of_a_refusal_says_if_the_hello_failed_or_the_peer_was_rejected() {
        assert_eq!(reason(&Refusal::Failed("anything")), HELLO_FAILED);
        assert_eq!(reason(&Refusal::RejectedByPeer), REJECTED);
        assert_eq!(
            reason(&Refusal::Rejected {
                person: None,
                reason: "anything"
            }),
            REJECTED
        );
        assert_eq!(reason(&Refusal::Conflict), KEY_LOG_CONFLICT);
        assert_eq!(reason(&Refusal::NotReissued), NOT_REISSUED);
        assert_eq!(reason(&Refusal::CaughtUp { root_seq: 1 }), HELLO_FAILED);
        assert_eq!(reason(&Refusal::PeerCaughtUp { root_seq: 1 }), HELLO_FAILED);
        assert_eq!(
            [
                NO_ANSWER,
                REJECTED,
                HELLO_FAILED,
                NOT_CHECKED,
                KEY_LOG_CONFLICT,
                NOT_REISSUED
            ],
            [
                "no answer",
                "rejected",
                "hello failed",
                "not checked in time",
                "key log conflict",
                "not re-issued"
            ]
        );
    }

    async fn rotated(
        directory: &LocalDirectory,
        identity: Identity,
        branch: &[u8],
        bundle: Option<RotationBundle>,
    ) -> Node {
        let proof = proof_with(ALICE, branch, identity.id());
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(directory.clone()),
            port: None,
            proof: Some(proof),
            revocation: None,
            revocation_file: None,
            proof_file: None,
            bundle,
            bundle_file: None,
            share_file: None,
            pending_shares: None,
            registry_dir: None,
            relays: Default::default(),
            relays_files: None,
            places: Default::default(),
            running_file: None,
            own_relay: None,
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn a_probe_lets_a_device_catch_up_and_then_finds_it_online() {
        let directory = LocalDirectory::new();
        let (first, second) = (Identity::generate(), Identity::generate());
        let (behind, lost) = (first.id(), second.id());
        let bundle = bundle_with(ALICE, &[ROTATED], &[behind]);
        let root = rotated(&directory, Identity::generate(), &[ROTATED], Some(bundle)).await;
        let laptop = rotated(&directory, first, &[], None).await;
        let phone = rotated(&directory, second, &[], None).await;
        let forked = rotated(&directory, Identity::generate(), &[101], None).await;

        let probes = root
            .probe(&[behind, lost, forked.id()], Duration::from_secs(10))
            .await;
        let back = phone.probe(&[root.id()], Duration::from_secs(10)).await;

        assert!(
            matches!(probes[0].status(), ProbeStatus::Online { .. }),
            "{probes:?}"
        );
        assert_eq!(probes[1].status(), &ProbeStatus::Offline(REJECTED));
        assert_eq!(probes[2].status(), &ProbeStatus::Offline(KEY_LOG_CONFLICT));
        assert_eq!(back[0].status(), &ProbeStatus::Offline(NOT_REISSUED));
        assert_eq!(laptop.proof().unwrap().log().root_seq(), 1);
        assert_eq!(phone.proof().unwrap().log().root_seq(), 0);
    }

    #[tokio::test]
    async fn a_probe_of_a_device_that_knows_a_newer_rotation_brings_this_node_up_to_date() {
        let directory = LocalDirectory::new();
        let identity = Identity::generate();
        let own = identity.id();
        let bundle = bundle_with(ALICE, &[ROTATED], &[own]);
        let root = rotated(&directory, Identity::generate(), &[ROTATED], Some(bundle)).await;
        let laptop = rotated(&directory, identity, &[], None).await;

        let probes = laptop.probe(&[root.id()], Duration::from_secs(10)).await;

        assert!(
            matches!(probes[0].status(), ProbeStatus::Online { .. }),
            "{probes:?}"
        );
        assert_eq!(laptop.proof().unwrap().log().root_seq(), 1);
    }

    #[tokio::test]
    async fn the_wait_ends_when_the_condition_holds_or_at_the_limit() {
        let calls = AtomicUsize::new(0);
        let (limit, poll) = (Duration::from_secs(5), Duration::from_millis(5));

        let started = Instant::now();
        assert!(wait_until(|| true, limit, poll).await);
        assert!(wait_until(|| calls.fetch_add(1, Ordering::SeqCst) >= 3, limit, poll).await);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert!(started.elapsed() < Duration::from_secs(2));

        let started = Instant::now();
        assert!(!wait_until(|| false, Duration::from_millis(100), poll).await);
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
