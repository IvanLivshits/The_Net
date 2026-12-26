use std::{fs, sync::Arc, time::Duration};

use net_core::{
    DeviceProof, Discovery, Error, Identity, Invite, LocalDirectory, Locations, Node, NodeId,
    PairFailure, PairSide, Passphrase, RootStore,
};
use net_voice::memory::Memory;
use tokio::{
    sync::mpsc::{UnboundedReceiver, unbounded_channel},
    task::JoinHandle,
    time::timeout,
};

use super::{
    PASSPHRASE, TempDir, a_running_node_that_met_a_device_holds, names, of_a_running_node,
    only_the_key_is_left, secret,
};
use crate::{
    bridge::IdentityState,
    qr::{QUIET_ZONE, of_invite},
    session::{AppEvent, NodeState, Session, sentence},
};

const WAIT: Duration = Duration::from_secs(20);

pub(super) struct Machine {
    pub(super) dir: TempDir,
    pub(super) session: Arc<Session>,
    pub(super) events: UnboundedReceiver<AppEvent>,
    pub(super) sound: Memory,
}

impl Machine {
    pub(super) fn new(name: &str, directory: &LocalDirectory) -> Self {
        Self::with(name, Discovery::Local(directory.clone()))
    }

    pub(super) fn with(name: &str, discovery: Discovery) -> Self {
        Self::of_a_build(name, discovery, None)
    }

    pub(super) fn of_a_build(
        name: &str,
        discovery: Discovery,
        shared: Option<net_core::SharedRelay>,
    ) -> Self {
        let dir = TempDir::new(name);
        let session = Session::with_shared_relay(dir.locations(), dir.small(), discovery, shared);
        let sound = Memory::default();
        session.set_sound(Arc::new(sound.clone()), None);
        let (sender, events) = unbounded_channel();
        session.listen(Arc::new(move |event| {
            let _ = sender.send(event);
        }));
        Self {
            dir,
            session,
            events,
            sound,
        }
    }

    pub(super) async fn root(name: &str, directory: &LocalDirectory) -> Self {
        Self::new(name, directory).rooted().await
    }

    pub(super) async fn rooted(self) -> Self {
        let machine = self;
        let (store, locations) = (machine.dir.small(), machine.dir.locations());
        store.init(&Passphrase::new(PASSPHRASE.into())).unwrap();
        let node = Identity::load_or_create(&locations.key_file).unwrap().id();
        store
            .own_device(
                node,
                &locations.proof_file(),
                "desk".parse().unwrap(),
                1_780_000_000,
                Some(&Passphrase::new(PASSPHRASE.into())),
            )
            .unwrap();
        machine.session.start().await;
        machine
    }

    pub(super) fn locations(&self) -> Locations {
        self.dir.locations()
    }

    pub(super) fn node(&self) -> NodeId {
        Identity::load_or_create(&self.locations().key_file)
            .unwrap()
            .id()
    }

    pub(super) async fn event(&mut self, wanted: impl Fn(&AppEvent) -> bool) -> AppEvent {
        loop {
            let event = timeout(WAIT, self.events.recv())
                .await
                .expect("no event in time")
                .expect("the stream of events ended");
            if wanted(&event) {
                return event;
            }
        }
    }

    #[expect(
        clippy::unreachable,
        reason = "the wait gives only the event that its filter names"
    )]
    pub(super) async fn request(&mut self) -> (String, String) {
        match self
            .event(|event| matches!(event, AppEvent::PairRequest { .. }))
            .await
        {
            AppEvent::PairRequest { name, code, .. } => (name, code),
            _ => unreachable!(),
        }
    }

    #[expect(
        clippy::unreachable,
        reason = "the wait gives only the event that its filter names"
    )]
    pub(super) async fn ended(&mut self) -> String {
        match self
            .event(|event| matches!(event, AppEvent::PairEnded { .. }))
            .await
        {
            AppEvent::PairEnded { text } => text,
            _ => unreachable!(),
        }
    }

    pub(super) async fn invite(&self) -> String {
        self.session
            .invite_start(secret(PASSPHRASE), "full")
            .await
            .unwrap()
            .text
    }

    pub(super) fn join(
        &self,
        name: &str,
        invite: &str,
    ) -> JoinHandle<Result<IdentityState, String>> {
        let (session, name, invite) = (Arc::clone(&self.session), name.to_string(), secret(invite));
        tokio::spawn(async move { session.join(name, invite).await })
    }

    pub(super) fn holds_nothing(&self) {
        let left = names(&self.dir.0);
        assert!(left.is_empty() || left == ["node.key"], "{left:?}");
    }
}

fn device(reason: PairFailure) -> String {
    reason.explain(PairSide::Device)
}

fn root(reason: PairFailure) -> String {
    reason.explain(PairSide::Root)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_joins_through_the_two_bridges_and_both_sides_show_it() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("pair-desk", &directory).await;
    let mut tablet = Machine::new("pair-tablet", &directory);

    let shown = desk
        .session
        .invite_start(secret(PASSPHRASE), "full")
        .await
        .unwrap();
    assert_eq!(shown.minutes, 10);
    assert!(Invite::parse(&shown.text).is_ok());
    let joining = tablet.join("tablet", &shown.text);

    let (name, code) = desk.request().await;
    let seen = tablet
        .event(|event| matches!(event, AppEvent::JoinCode { .. }))
        .await;
    assert_eq!(name, "tablet");
    assert_eq!(seen, AppEvent::JoinCode { code: code.clone() });
    assert!(code.len() == 6 && code.chars().all(|digit| digit.is_ascii_digit()));
    assert!(!tablet.locations().proof_file().exists());

    desk.session
        .invite_answer(true, "kitchen tablet".to_string())
        .unwrap();
    let paired = desk
        .event(|event| matches!(event, AppEvent::Paired { .. }))
        .await;
    assert_eq!(
        paired,
        AppEvent::Paired {
            name: "kitchen tablet".into()
        }
    );

    let joined = joining.await.unwrap().unwrap();
    let person = desk.dir.small().status().unwrap().person_id().to_string();
    let IdentityState::Present {
        person: shown_person,
        node,
        name,
        role,
        root,
        proved,
        devices,
        protection,
        after_removal,
    } = joined
    else {
        panic!("the new device shows no identity");
    };
    assert_eq!(shown_person, person);
    assert_eq!(node, Some(tablet.node().to_string()));
    assert_eq!(name.as_deref(), Some("kitchen tablet"));
    assert_eq!(role.as_deref(), Some("full"));
    assert!(!root && proved && devices.is_empty() && protection.is_none());
    assert_eq!(after_removal, None);

    let proof = DeviceProof::load(&tablet.locations().proof_file()).unwrap();
    proof.verify().unwrap();
    assert_eq!(proof.cert().node(), tablet.node());
    assert_eq!(proof.cert().person_id().to_string(), person);
    let held = ["node.devices", "node.key", "node.proof"];
    a_running_node_that_met_a_device_holds(&tablet.dir.0, &held).await;
    tablet
        .event(|event| {
            matches!(
                event,
                AppEvent::Node {
                    state: NodeState::Local,
                    ..
                }
            )
        })
        .await;

    let registry = desk.dir.small().devices().unwrap();
    assert!(registry.iter().any(|device| device.node() == tablet.node()));
    let IdentityState::Present { devices, .. } = desk.session.identity().await else {
        panic!("the root machine shows no identity");
    };
    let listed: Vec<_> = devices
        .iter()
        .map(|device| (device.name.as_str(), device.role.as_str(), device.own))
        .collect();
    assert_eq!(
        listed,
        [("desk", "full", true), ("kitchen tablet", "full", false)]
    );
    assert_eq!(devices[1].node, tablet.node().to_string());

    let late = Machine::new("pair-late", &directory);
    let refused = late.join("late", &shown.text).await.unwrap().unwrap_err();
    assert_eq!(refused, device(PairFailure::NoInvite));
    late.holds_nothing();
    assert_eq!(late.session.identity().await, IdentityState::None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_device_is_told_so_and_keeps_nothing() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("reject-desk", &directory).await;
    let tablet = Machine::new("reject-tablet", &directory);
    let invite = desk.invite().await;
    let joining = tablet.join("tablet", &invite);

    desk.request().await;
    desk.session.invite_answer(false, String::new()).unwrap();

    assert_eq!(
        joining.await.unwrap().unwrap_err(),
        device(PairFailure::Rejected)
    );
    assert_eq!(desk.ended().await, root(PairFailure::Rejected));
    tablet.holds_nothing();
    assert_eq!(tablet.session.identity().await, IdentityState::None);
    assert_eq!(desk.dir.small().devices().unwrap().len(), 1);
    assert_eq!(
        tablet.join("tablet", &invite).await.unwrap().unwrap_err(),
        device(PairFailure::NoInvite)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invite_that_the_root_machine_drops_ends_the_pairing_and_is_burned() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("drop-desk", &directory).await;
    let tablet = Machine::new("drop-tablet", &directory);
    let invite = desk.invite().await;
    let joining = tablet.join("tablet", &invite);

    desk.request().await;
    desk.session.invite_cancel().await;

    assert_eq!(
        joining.await.unwrap().unwrap_err(),
        device(PairFailure::Rejected)
    );
    tablet.holds_nothing();
    assert_eq!(desk.dir.small().devices().unwrap().len(), 1);
    assert_eq!(
        desk.session.invite_answer(true, "tablet".to_string()),
        Err("No device waits for an answer.".to_string())
    );
    assert_eq!(
        tablet.join("tablet", &invite).await.unwrap().unwrap_err(),
        device(PairFailure::NoInvite)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_stops_its_join_keeps_nothing_and_the_root_machine_is_told() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("stop-desk", &directory).await;
    let tablet = Machine::new("stop-tablet", &directory);
    let invite = desk.invite().await;
    let joining = tablet.join("tablet", &invite);

    desk.request().await;
    tablet.session.join_cancel();

    assert_eq!(
        joining.await.unwrap().unwrap_err(),
        "The pairing was stopped."
    );
    tablet.holds_nothing();
    desk.session
        .invite_answer(true, "tablet".to_string())
        .unwrap();
    assert_eq!(desk.ended().await, root(PairFailure::Closed));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_that_is_no_invite_is_named_by_the_core_before_anything_starts() {
    let directory = LocalDirectory::new();
    let tablet = Machine::new("text-tablet", &directory);
    let real = Invite::generate(tablet.node()).unwrap().to_text();
    fs::remove_file(tablet.locations().key_file).unwrap();
    let mut typo = real.to_string();
    let last = if typo.ends_with('a') { 'b' } else { 'a' };
    typo.pop();
    typo.push(last);

    assert_eq!(
        tablet.join("tablet", "hello").await.unwrap().unwrap_err(),
        sentence(&Error::InvalidInvite.to_string())
    );
    assert_eq!(
        tablet.join("tablet", &typo).await.unwrap().unwrap_err(),
        sentence(&Error::InviteChecksum.to_string())
    );
    assert!(matches!(
        tablet.join(&"n".repeat(65), &real).await.unwrap(),
        Err(text) if text.contains("64")
    ));
    assert!(names(&tablet.dir.0).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invite_with_a_wrong_secret_is_refused_and_burns_the_invite_of_the_root_machine() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("secret-desk", &directory).await;
    let tablet = Machine::new("secret-tablet", &directory);
    let invite = desk.invite().await;
    let forged = Invite::generate(desk.node()).unwrap().to_text();

    assert_eq!(
        tablet.join("tablet", &forged).await.unwrap().unwrap_err(),
        device(PairFailure::WrongSecret)
    );
    assert_eq!(desk.ended().await, root(PairFailure::WrongSecret));
    tablet.holds_nothing();
    assert_eq!(
        tablet.join("tablet", &invite).await.unwrap().unwrap_err(),
        device(PairFailure::NoInvite)
    );
    assert_eq!(desk.dir.small().devices().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_device_is_refused_on_both_sides() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("revoked-desk", &directory).await;
    let tablet = Machine::new("revoked-tablet", &directory);
    desk.dir
        .small()
        .revoke(
            tablet.node(),
            desk.node(),
            Some(&Passphrase::new(PASSPHRASE.into())),
        )
        .unwrap();
    let invite = desk.invite().await;

    assert_eq!(
        tablet.join("tablet", &invite).await.unwrap().unwrap_err(),
        device(PairFailure::DeviceRevoked)
    );
    assert_eq!(desk.ended().await, root(PairFailure::DeviceRevoked));
    only_the_key_is_left(&tablet.dir.0).await;
    assert_eq!(desk.dir.small().devices().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_root_machine_that_is_gone_is_named_as_out_of_reach() {
    let directory = LocalDirectory::new();
    let desk = Machine::root("gone-desk", &directory).await;
    let tablet = Machine::new("gone-tablet", &directory);
    let invite = desk.invite().await;
    desk.session.stop().await;

    assert_eq!(
        tablet.join("tablet", &invite).await.unwrap().unwrap_err(),
        device(PairFailure::NoConnection)
    );
    tablet.holds_nothing();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_passphrase_makes_no_invite_and_the_text_does_not_hold_it() {
    let directory = LocalDirectory::new();
    let desk = Machine::root("wrong-desk", &directory).await;

    let refused = desk
        .session
        .invite_start(secret("another passphrase"), "full")
        .await
        .unwrap_err();
    let unknown = desk
        .session
        .invite_start(secret(PASSPHRASE), "owner")
        .await
        .unwrap_err();

    assert_eq!(refused, sentence(&Error::WrongPassphrase.to_string()));
    assert!(!refused.contains("another passphrase"));
    assert_eq!(unknown, "This role is not known.");
    assert!(desk.session.invite_answer(true, "x".to_string()).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_without_a_node_cannot_invite_and_a_machine_with_an_identity_cannot_join() {
    let directory = LocalDirectory::new();
    let desk = Machine::root("sides-desk", &directory).await;
    let tablet = Machine::new("sides-tablet", &directory);
    let invite = desk.invite().await;

    assert_eq!(
        tablet
            .session
            .invite_start(secret(PASSPHRASE), "full")
            .await
            .unwrap_err(),
        "The node of this device does not run."
    );
    assert_eq!(
        desk.join("desk", &invite).await.unwrap().unwrap_err(),
        "This device already has an identity."
    );
    assert_eq!(
        of_a_running_node(&desk.dir.0),
        ["node.key", "node.proof", "root"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_stream_gives_the_state_of_the_node_from_the_first_moment() {
    let directory = LocalDirectory::new();
    let mut bare = Machine::new("state-bare", &directory);
    assert_eq!(
        bare.events.recv().await,
        Some(AppEvent::Node {
            state: NodeState::Stopped,
            message: None
        })
    );
    bare.session.start().await;
    assert!(names(&bare.dir.0).is_empty());

    let mut desk = Machine::root("state-desk", &directory).await;
    let mut states = Vec::new();
    while states.last() != Some(&NodeState::Local) {
        if let AppEvent::Node { state, message } = desk.event(|_| true).await {
            assert_eq!(message, None);
            states.push(state);
        }
    }
    assert_eq!(
        states,
        [NodeState::Stopped, NodeState::Starting, NodeState::Local]
    );

    let (sender, mut late) = unbounded_channel();
    desk.session.listen(Arc::new(move |event| {
        let _ = sender.send(event);
    }));
    assert_eq!(
        late.recv().await,
        Some(AppEvent::Node {
            state: NodeState::Local,
            message: None
        })
    );

    desk.session.stop().await;
    assert_eq!(
        late.recv().await,
        Some(AppEvent::Node {
            state: NodeState::Stopped,
            message: None
        })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_state_line_says_paused_while_another_process_uses_the_device() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("pause-desk", &directory).await;
    desk.event(|event| {
        matches!(
            event,
            AppEvent::Node {
                state: NodeState::Local,
                ..
            }
        )
    })
    .await;

    let locations = desk.locations();
    let identity = Identity::load_or_create(&locations.key_file).unwrap();
    let config = locations
        .node_config(identity, Discovery::Local(directory.clone()))
        .unwrap();
    let other = Node::bind(config).await.unwrap();

    let paused = desk
        .event(|event| matches!(event, AppEvent::Node { .. }))
        .await;
    assert_eq!(
        paused,
        AppEvent::Node {
            state: NodeState::Paused,
            message: Some(Node::PAUSED.to_string())
        }
    );
    assert_eq!(
        serde_json::to_string(&paused).unwrap(),
        format!(
            r#"{{"kind":"node","state":"paused","message":"{}"}}"#,
            Node::PAUSED
        )
    );

    other.close().await;

    assert_eq!(
        desk.event(|event| matches!(event, AppEvent::Node { .. }))
            .await,
        AppEvent::Node {
            state: NodeState::Local,
            message: None
        }
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_cannot_start_says_why_in_the_stream() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("failed-desk", &directory).await;
    desk.session.stop().await;
    fs::write(desk.locations().proof_file(), b"not a proof").unwrap();

    desk.session.start().await;

    let failed = desk
        .event(|event| {
            matches!(
                event,
                AppEvent::Node {
                    state: NodeState::Failed,
                    ..
                }
            )
        })
        .await;
    let AppEvent::Node {
        message: Some(message),
        ..
    } = failed
    else {
        panic!("a failed node gave no message");
    };
    assert!(message.contains("node.proof"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_identity_without_a_proof_is_finished_with_the_passphrase() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::new("finish-desk", &directory);
    let store: RootStore = desk.dir.small();
    store.init(&Passphrase::new(PASSPHRASE.into())).unwrap();
    desk.session.start().await;
    assert!(matches!(
        desk.session.identity().await,
        IdentityState::Present {
            root: true,
            proved: false,
            node: None,
            ..
        }
    ));

    let wrong = desk
        .session
        .device_finish(secret("another passphrase"), "desk".to_string())
        .await
        .unwrap_err();
    assert_eq!(wrong, sentence(&Error::WrongPassphrase.to_string()));
    assert!(!desk.locations().proof_file().exists());

    let finished = desk
        .session
        .device_finish(secret(PASSPHRASE), "desk".to_string())
        .await
        .unwrap();

    let IdentityState::Present {
        name,
        proved,
        devices,
        ..
    } = finished
    else {
        panic!("the identity was not read");
    };
    assert!(proved);
    assert_eq!(name.as_deref(), Some("desk"));
    assert_eq!(devices.len(), 1);
    DeviceProof::load(&desk.locations().proof_file())
        .unwrap()
        .verify()
        .unwrap();
    desk.event(|event| {
        matches!(
            event,
            AppEvent::Node {
                state: NodeState::Local,
                ..
            }
        )
    })
    .await;
}

fn bitmap(path: &str, size: usize, scale: usize) -> Vec<Vec<bool>> {
    let mut dark = vec![vec![false; size * scale]; size * scale];
    for part in path.split('M').skip(1) {
        let (start, rest) = part.split_once('h').unwrap();
        let (x, y) = start.split_once(' ').unwrap();
        let (x, y): (usize, usize) = (x.parse().unwrap(), y.parse().unwrap());
        let (run, tail) = rest.split_once('v').unwrap();
        let run: usize = run.parse().unwrap();
        assert_eq!(tail, format!("1h-{run}z"));
        for row in dark.iter_mut().skip(y * scale).take(scale) {
            for cell in row.iter_mut().skip(x * scale).take(run * scale) {
                *cell = true;
            }
        }
    }
    dark
}

const WITH_RELAY: &str = "tni_alfj-hlax-aumh-a4ow-pob4-p7yo-72aq-r2hm-iuyf-oxlx-e2dz-gm63-3k7h-yaab-aibq-ibig-a4ea-scql-bqgq-4dyq-cecz-3ygo-swjb-ec2g-oteo-h7sf-bfzs-nsya-oedq-do6a-vaaq-libi-ptia-2ha";
const WITH_RELAY_ON_IPV6: &str = "tni_alfj-hlax-aumh-a4ow-pob4-p7yo-72aq-r2hm-iuyf-oxlx-e2dz-gm63-3k7h-yaab-aibq-ibig-a4ea-scql-bqgq-4dyq-cedj-3ygo-swjb-ec2g-oteo-h7sf-bfzs-miab-bw4a-aaaa-aaaa-aaaa-aaaa-abza-7pak-qaif-uaud-fnsu-cu";

#[test]
fn the_code_of_an_invite_with_a_relay_reads_back_in_both_sizes() {
    for (text, in_code, modules) in [(WITH_RELAY, 139, 49), (WITH_RELAY_ON_IPV6, 158, 53)] {
        let invite = Invite::parse(text).unwrap();
        assert!(invite.names_a_place() && !invite.is_local_only());
        assert_eq!(*invite.to_text(), *text);

        let qr = of_invite(text).unwrap();
        let scale = 4;
        let dark = bitmap(&qr.path, qr.size, scale);
        let mut image = rqrr::PreparedImage::prepare_from_greyscale(
            qr.size * scale,
            qr.size * scale,
            |x, y| {
                if dark[y][x] { 0 } else { 255 }
            },
        );
        let grids = image.detect_grids();
        assert_eq!(grids.len(), 1);
        let (meta, read) = grids[0].decode().unwrap();

        assert_eq!(read.len(), in_code);
        assert_eq!(read, text.replace('-', ""));
        assert_eq!(*Invite::parse(&read).unwrap().to_text(), *text);
        assert_eq!(qr.size, modules + 2 * QUIET_ZONE);
        assert_eq!(meta.version.to_size(), modules);
    }
}

#[test]
fn the_drawn_code_reads_back_as_the_invite() {
    let node = Identity::load_or_create(&TempDir::new("qr").locations().key_file)
        .unwrap()
        .id();
    let invite = Invite::generate(node).unwrap();
    let text = invite.to_text();

    let qr = of_invite(&text).unwrap();
    let scale = 4;
    let dark = bitmap(&qr.path, qr.size, scale);
    let mut image =
        rqrr::PreparedImage::prepare_from_greyscale(qr.size * scale, qr.size * scale, |x, y| {
            if dark[y][x] { 0 } else { 255 }
        });
    let grids = image.detect_grids();
    let (_, read) = grids[0].decode().unwrap();

    assert_eq!(grids.len(), 1);
    assert_eq!(read, text.replace('-', ""));
    assert_eq!(*Invite::parse(&read).unwrap().to_text(), *text);
    assert_eq!(qr.size, 41 + 2 * QUIET_ZONE);
    let edge = QUIET_ZONE * scale;
    assert!(
        dark.iter()
            .take(edge)
            .all(|row| row.iter().all(|cell| !cell))
    );
    assert!(
        dark.iter()
            .all(|row| row.iter().take(edge).all(|cell| !cell))
    );
    assert!(dark[edge][edge]);
}
