use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::{
    OwnRelays, control,
    guests::{Guest, now},
    join_tests::{copy, hosted, join, new_device, relay_only},
    net_tests::{Device, LIMIT, World, online, pass, until},
    server::{RelayServer, RelayServerConfig},
    testing::{free_port, secret},
};
use crate::{
    config::Discovery, friend::FriendPing, locations::Locations, node::Node, person::PersonId,
};

pub(crate) fn machine(world: &World, name: &str) -> Locations {
    let locations = Locations {
        key_file: world.dir.file(&format!("{name}.key")),
        root_dir: world.dir.file(&format!("{name}-has-no-root")),
    };
    let mut bytes = vec![0x01];
    bytes.extend_from_slice(secret(7).0.as_bytes());
    crate::fs::create(&locations.relay_key_file(), &bytes).unwrap();
    locations
}

pub(crate) async fn shared_at(machine: &Locations, port: u16, places: usize) -> RelayServer {
    let mut config = RelayServerConfig::shared(secret(7), machine.clone());
    config.bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    config.port = port;
    config.addresses = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))];
    config.places = places;
    RelayServer::spawn(config).await.unwrap()
}

pub(crate) async fn through_the_relay(world: &World, device: &Device, known: &OwnRelays) -> Node {
    let mut config = device.config(Discovery::OwnRelays, known.clone());
    let name = device.proof.cert().name().to_string();
    config.friends_dir = Some(world.dir.file(&format!("{name}.friends")));
    config.devices_file = Some(world.dir.file(&format!("{name}.devices")));
    let node = Node::bind_adjusted(config, relay_only()).await.unwrap();
    online(&node).await;
    node
}

async fn reaches(from: &Node, to: &Node) -> bool {
    let dialing = async {
        let mut conn = from.dial(to.id()).await.ok()?;
        conn.ping().await.ok()
    };
    tokio::time::timeout(LIMIT, dialing)
        .await
        .ok()
        .flatten()
        .is_some()
}

async fn reach_again(what: &str, from: &Node, to: &Node) {
    let again = async {
        while !reaches(from, to).await {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(LIMIT * 3, again)
        .await
        .unwrap_or_else(|_| panic!("{what}"));
}

pub(crate) async fn befriend_through_the_relay(host: &Node, guest: &Node) -> (PersonId, PersonId) {
    let mut hosting = host.host_friend_invite().unwrap();
    host.announce_invite(hosting.invite()).await.unwrap();
    let invite = copy(hosting.invite());
    assert!(invite.relay().is_some());
    let both = async { tokio::join!(hosting.request(), guest.join_friend(&invite)) };
    let (at_host, at_guest) = tokio::time::timeout(LIMIT, both).await.unwrap();
    let (at_host, at_guest) = (at_host.unwrap(), at_guest.unwrap());
    assert_eq!(at_host.code(), at_guest.code());
    let (of_guest, of_host) = (at_host.person(), at_guest.person());
    let approving = async {
        tokio::join!(
            at_host.approve("Guest".parse().unwrap()),
            at_guest.approve("Host".parse().unwrap())
        )
    };
    let (taken, given) = tokio::time::timeout(LIMIT, approving).await.unwrap();
    taken.unwrap();
    given.unwrap();
    (of_guest, of_host)
}

pub(crate) async fn answers(node: &Node, friend: PersonId) -> bool {
    let ping = tokio::time::timeout(LIMIT, node.ping_friend(friend, LIMIT)).await;
    matches!(ping, Ok(Ok(FriendPing::Answered { .. })))
}

#[tokio::test]
async fn the_devices_of_the_owner_go_on_with_no_step_when_their_relay_starts_again_as_a_shared_relay()
 {
    let owner = World::new("shared-owner");
    let list = owner.list(&[7]);
    let vps = machine(&owner, "vps");
    let port = free_port();
    let pack = owner.store.relay_pack(Some(&pass())).unwrap();
    let (laptop, phone) = (owner.device("laptop"), owner.device("phone"));
    let pack_with_devices = owner.store.relay_pack(Some(&pass())).unwrap();
    vps.import_relay_pack(&pack, now()).unwrap();
    vps.import_relay_pack(&pack_with_devices, now()).unwrap();
    let mut config = RelayServerConfig::relay_only(secret(7), vps.clone());
    config.bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    config.port = port;
    config.addresses = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))];
    let own_relay = RelayServer::spawn(config).await.unwrap();
    let record = vps.own_relay_record().unwrap().unwrap();
    let known = owner.known(&list, std::slice::from_ref(&record));
    let first = through_the_relay(&owner, &laptop, &known).await;
    let second = through_the_relay(&owner, &phone, &known).await;
    assert!(reaches(&first, &second).await);

    own_relay.shutdown().await;
    let shared = shared_at(&vps, port, 16).await;

    assert_eq!(vps.own_relay_record().unwrap().unwrap(), record);
    reach_again(
        "the devices of the owner did not reach each other on the shared relay",
        &first,
        &second,
    )
    .await;

    let mut hosting = hosted(&first, &owner.dir.file("root"));
    first.announce_invite(hosting.invite()).await.unwrap();
    let invite = copy(hosting.invite());
    assert!(invite.relay().is_some());
    let config = new_device(&owner, "tablet", std::slice::from_ref(&invite));
    let tablet = Node::bind_adjusted(config, relay_only()).await.unwrap();
    let proof = join(&mut hosting, &tablet, &invite).await.unwrap();
    assert_eq!(proof.cert().node(), tablet.id());
    until("the new device did not get the relay list", || {
        tablet.own_relays().list().is_some()
    })
    .await;

    let other = World::new("shared-other");
    let planted = other.known(&other.list(&[7]), std::slice::from_ref(&record));
    let desk = other.device("desk");
    let friend = through_the_relay(&other, &desk, &planted).await;
    let (of_friend, of_owner) = befriend_through_the_relay(&first, &friend).await;
    assert!(answers(&first, of_friend).await);
    assert!(answers(&friend, of_owner).await);
    until(
        "the second device of the owner did not get the friend",
        || second.friends().len() == 1,
    )
    .await;
    assert!(answers(&second, of_friend).await);

    shared.shutdown().await;
}

#[tokio::test]
async fn a_shared_relay_needs_only_its_key_and_keeps_its_record_until_its_address_changes() {
    let world = World::new("shared-record");
    let vps = machine(&world, "vps");
    let port = free_port();

    let first = shared_at(&vps, port, 16).await;
    let record = vps.own_relay_record().unwrap().unwrap();
    first.shutdown().await;
    let again = shared_at(&vps, port, 16).await;
    let kept = vps.own_relay_record().unwrap().unwrap();
    again.shutdown().await;
    let other_port = free_port();
    let moved = shared_at(&vps, other_port, 16).await;
    let newer = vps.own_relay_record().unwrap().unwrap();
    moved.shutdown().await;

    assert_eq!(record.relay(), secret(7).public());
    assert_eq!(
        record.addresses(),
        [SocketAddr::from((Ipv4Addr::LOCALHOST, port))]
    );
    assert_eq!(kept, record);
    assert!(newer.seq() > record.seq());
    assert_eq!(
        newer.addresses(),
        [SocketAddr::from((Ipv4Addr::LOCALHOST, other_port))]
    );
    assert!(vps.relay_lists().unwrap().is_none());
    assert!(!vps.proof_file().exists() && !vps.key_file.exists());
}

#[tokio::test]
async fn a_shared_relay_serves_devices_of_two_persons_up_to_its_places_and_no_key_more() {
    let (ann, ben) = (World::new("shared-ann"), World::new("shared-ben"));
    let vps = machine(&ann, "vps");
    let shared = shared_at(&vps, free_port(), 2).await;
    let record = vps.own_relay_record().unwrap().unwrap();
    let of_ann = ann.known(&ann.list(&[7]), std::slice::from_ref(&record));
    let of_ben = ben.known(&ben.list(&[7]), std::slice::from_ref(&record));
    let first = through_the_relay(&ann, &ann.device("desk"), &of_ann).await;
    let second = through_the_relay(&ben, &ben.device("desk"), &of_ben).await;
    until("the relay did not serve the two devices", || {
        shared.serves(first.id()) && shared.serves(second.id())
    })
    .await;

    let phone = ben.device("phone");
    let config = phone.config(Discovery::OwnRelays, of_ben.clone());
    let third = Node::bind_adjusted(config, relay_only()).await.unwrap();
    until("the relay did not refuse the third key", || {
        shared.refused(third.id())
    })
    .await;
    assert!(!shared.serves(third.id()));

    first.close().await;
    until("the third key got no place after a device left", || {
        shared.serves(third.id())
    })
    .await;
    assert!(shared.serves(second.id()));
    shared.shutdown().await;
}

#[tokio::test]
async fn the_endpoint_of_a_shared_relay_answers_an_invite_and_takes_no_pack_and_no_report() {
    let world = World::new("shared-desk");
    let vps = machine(&world, "vps");
    let port = free_port();
    let shared = shared_at(&vps, port, 16).await;
    let record = vps.own_relay_record().unwrap().unwrap();
    let known = world.known(&world.list(&[7]), std::slice::from_ref(&record));
    let node = through_the_relay(&world, &world.device("desk"), &known).await;
    let pack = world.store.relay_pack(Some(&pass())).unwrap();
    let report = crate::sync::reach::Report {
        relay: secret(7).public(),
        record: record.seq(),
        address: SocketAddr::from(([203, 0, 113, 7], port)),
    };
    let tell = async |kind: u8, payload: Vec<u8>| {
        let id = iroh::PublicKey::from_bytes(shared.key().as_bytes()).unwrap();
        let url = format!("https://127.0.0.1:{port}").parse().unwrap();
        let desk = iroh::EndpointAddr::new(id).with_relay_url(url);
        control::tell(node.endpoint(), desk, kind, &payload, LIMIT).await
    };

    let guest = Guest::of("token", now() + 60).to_bytes().to_vec();
    assert_eq!(tell(control::GUEST, guest).await, Some(control::TAKEN));
    assert_eq!(
        tell(control::GUEST, vec![1, 2, 3]).await,
        Some(control::REFUSED)
    );
    assert_eq!(
        tell(control::PACK, pack.to_bytes()).await,
        Some(control::REFUSED)
    );
    assert_eq!(
        tell(control::REACH, report.to_bytes()).await,
        Some(control::REFUSED)
    );

    assert!(shared.guest_ends().is_empty());
    assert!(vps.relay_lists().unwrap().is_none());
    shared.shutdown().await;
}
