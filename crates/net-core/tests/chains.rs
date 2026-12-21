use std::{path::PathBuf, time::Duration};

use net_core::{
    DeviceProof, DeviceRole, Direction, Discovery, Error, Events, Identity, Invite, LocalDirectory,
    NetEvent, Node, NodeConfig, Passphrase, RootStore,
};

const TIME: u64 = 1_770_000_000;
const LIMIT: Duration = Duration::from_secs(10);

struct Person {
    dir: PathBuf,
    store: RootStore,
    passphrase: Passphrase,
    directory: LocalDirectory,
}

impl Person {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("the-net-chain-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = RootStore::with_small_recovery(&dir.join("root"));
        let passphrase = Passphrase::new("correct horse battery".to_string());
        store.init(&passphrase).unwrap();
        Self {
            dir,
            store,
            passphrase,
            directory: LocalDirectory::new(),
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn identity(&self, device: &str) -> Identity {
        Identity::load_or_create(&self.file(&format!("{device}.key"))).unwrap()
    }

    fn issue(&self, device: &str) -> DeviceProof {
        self.store
            .issue_device(
                self.identity(device).id(),
                DeviceRole::Full,
                device.parse().unwrap(),
                TIME,
                Some(&self.passphrase),
            )
            .unwrap()
    }

    fn config(&self, device: &str, proof: Option<DeviceProof>) -> NodeConfig {
        let proof_file = self.file(&format!("{device}.proof"));
        if let Some(proof) = &proof {
            let _ = std::fs::remove_file(&proof_file);
            proof.save(&proof_file).unwrap();
        }
        NodeConfig {
            identity: self.identity(device),
            discovery: Discovery::Local(self.directory.clone()),
            port: None,
            proof,
            revocation: None,
            revocation_file: None,
            proof_file: Some(proof_file),
            bundle: None,
            bundle_file: Some(self.file(&format!("{device}.bundle"))),
            share_file: Some(self.file(&format!("{device}.share"))),
            pending_shares: None,
            registry_dir: None,
            relays: Default::default(),
            relays_files: None,
            places: Default::default(),
            running_file: None,
            own_relay: None,
        }
    }

    async fn device(&self, device: &str, proof: DeviceProof) -> Node {
        Node::bind(self.config(device, Some(proof))).await.unwrap()
    }

    async fn pair(&self, root: &Node, device: &str) -> Node {
        let joiner = Node::bind(self.config(device, None)).await.unwrap();
        let (signing, recording) = (self.store.clone(), self.store.clone());
        let passphrase = Passphrase::new("correct horse battery".to_string());
        let mut hosting = root
            .host_invite(
                DeviceRole::Full,
                |_| Ok(()),
                move |node, role, name| {
                    signing.sign_device(node, role, name, TIME + 1, Some(&passphrase))
                },
                move |proof| recording.record_device(proof).map(drop),
            )
            .unwrap();
        let invite = Invite::parse(&hosting.invite().to_text()).unwrap();
        let mut events = root.events();
        let name: net_core::DeviceName = device.parse().unwrap();
        let joining = joiner.join(&invite, name.clone(), |_| {});
        let approving = async {
            let request = hosting.request().await.unwrap();
            let name = request.name().clone();
            request.approve(name);
        };
        let (proof, ()) = tokio::join!(joining, approving);
        let peer = joiner.id();
        event(
            &mut events,
            "the root machine recorded the pairing",
            |event| {
                *event
                    == NetEvent::Paired {
                        peer,
                        name: name.clone(),
                    }
            },
        )
        .await;
        joiner.close().await;
        self.device(device, proof.unwrap()).await
    }
}

impl Drop for Person {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn event(events: &mut Events, what: &str, wanted: impl Fn(&NetEvent) -> bool) -> NetEvent {
    let waiting = async {
        loop {
            match events.next().await {
                Some(event) if wanted(&event) => return event,
                Some(_) => {}
                None => panic!("the node closed before: {what}"),
            }
        }
    };
    tokio::time::timeout(LIMIT, waiting)
        .await
        .unwrap_or_else(|_| panic!("not in time: {what}"))
}

#[tokio::test]
async fn a_paired_device_is_revoked_and_a_third_device_learns_it_from_a_second_one() {
    let person = Person::new("lifecycle");
    let mut config = person.config("desk", Some(person.issue("desk")));
    config.registry_dir = Some(person.file("root"));
    let root = Node::bind(config).await.unwrap();
    let laptop = person.pair(&root, "laptop").await;
    let phone = person.pair(&root, "phone").await;
    let tablet = person.pair(&root, "tablet").await;
    let mut of_laptop = laptop.events();
    let mut of_phone = phone.events();
    let mut of_tablet = tablet.events();

    let mut conn = laptop.dial(root.id()).await.unwrap();
    conn.ping().await.unwrap();

    let list = person
        .store
        .revoke(laptop.id(), root.id(), Some(&person.passphrase))
        .unwrap();
    assert_eq!((list.version(), list.nodes()), (1, &[laptop.id()][..]));
    assert!(root.update_revocation_list(list.clone()).await.unwrap());
    let peer = root.id();
    event(
        &mut of_laptop,
        "the root machine closed the connection",
        |event| {
            *event
                == NetEvent::Disconnected {
                    peer,
                    direction: Direction::Outgoing,
                }
        },
    )
    .await;
    assert!(conn.ping().await.is_err());

    let refused = laptop.dial(root.id()).await.unwrap_err();
    assert!(matches!(refused, Error::RejectedByPeer), "{refused}");
    event(&mut of_laptop, "the revoked device got the list", |event| {
        *event == NetEvent::ThisDeviceRevoked { version: 1 }
    })
    .await;
    assert_eq!(laptop.revocation_list(), Some(list.clone()));
    assert!(laptop.dial(phone.id()).await.is_err());

    let _from_root = phone.dial(root.id()).await.unwrap();
    event(
        &mut of_phone,
        "the second device got the list from the root machine",
        |event| {
            *event
                == NetEvent::RevocationListUpdated {
                    from: Some(peer),
                    version: 1,
                }
        },
    )
    .await;
    root.close().await;
    assert_eq!(tablet.revocation_list(), None);

    let mut to_phone = tablet.dial(phone.id()).await.unwrap();
    to_phone.ping().await.unwrap();
    let from = phone.id();
    event(
        &mut of_tablet,
        "the third device got the list from the second one",
        |event| {
            *event
                == NetEvent::RevocationListUpdated {
                    from: Some(from),
                    version: 1,
                }
        },
    )
    .await;
    assert_eq!(tablet.revocation_list(), Some(list));
    assert!(tablet.revocation_list().unwrap().contains(&laptop.id()));

    tablet.close().await;
    phone.close().await;
    laptop.close().await;
}

#[tokio::test]
async fn after_a_rotation_a_second_device_catches_up_from_the_first_and_never_meets_the_root() {
    let person = Person::new("rotation");
    let desk = person.issue("desk");
    let (old_laptop, old_phone) = (person.issue("laptop"), person.issue("phone"));
    let own = desk.cert().node();

    let report = person
        .store
        .rotate(own, TIME + 1, &person.passphrase)
        .unwrap();
    let bundle = person.store.rotation_bundle().unwrap().unwrap();
    assert_eq!((report.root_seq(), report.reissued()), (1, 3));
    assert_eq!(old_laptop.log().root_seq(), 0);

    let mut config = person.config("desk", bundle.proof_for(own));
    config.bundle = Some(bundle.clone());
    let root = Node::bind(config).await.unwrap();
    let laptop = person.device("laptop", old_laptop).await;
    let mut of_laptop = laptop.events();

    let mut conn = laptop.dial(root.id()).await.unwrap();
    conn.ping().await.unwrap();
    assert_eq!(laptop.proof(), bundle.proof_for(laptop.id()));
    let from = root.id();
    event(
        &mut of_laptop,
        "the first device took the bundle of the root machine",
        |event| {
            *event
                == NetEvent::RotationBundleUpdated {
                    from: Some(from),
                    root_seq: 1,
                }
        },
    )
    .await;
    assert_eq!(laptop.rotation_bundle(), Some(bundle.clone()));
    conn.close();
    root.close().await;

    let phone = person.device("phone", old_phone).await;
    assert_eq!(phone.proof().unwrap().log().root_seq(), 0);
    let mut conn = phone.dial(laptop.id()).await.unwrap();
    conn.ping().await.unwrap();

    let peer = phone.id();
    event(
        &mut of_laptop,
        "the first device brought the second one up to date",
        |event| {
            *event
                == NetEvent::PeerCaughtUp {
                    peer,
                    root_seq: 1,
                    direction: Direction::Incoming,
                }
        },
    )
    .await;
    assert_eq!(phone.proof(), bundle.proof_for(phone.id()));
    assert_eq!(phone.proof().unwrap().log().root_seq(), 1);
    assert_eq!(conn.peer().proof(), laptop.proof().as_ref());
    let stored = DeviceProof::load(&person.file("phone.proof")).unwrap();
    assert_eq!(stored.log().root_seq(), 1);

    phone.close().await;
    laptop.close().await;
}
