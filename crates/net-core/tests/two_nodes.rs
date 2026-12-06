use std::time::Duration;

use net_core::{
    Direction, Discovery, Error, Events, Identity, LocalDirectory, NetEvent, Node, NodeConfig,
    Route,
};

async fn node(directory: &LocalDirectory) -> Node {
    let config = NodeConfig {
        identity: Identity::generate(),
        discovery: Discovery::Local(directory.clone()),
        port: None,
        proof: None,
    };
    Node::bind(config).await.unwrap()
}

async fn wait_for(events: &mut Events, wanted: NetEvent) {
    let waiting = async {
        while let Some(event) = events.next().await {
            if event == wanted {
                return;
            }
        }
        panic!("the node closed before {wanted:?}");
    };
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .unwrap_or_else(|_| panic!("no {wanted:?} within 5 s"));
}

#[tokio::test]
async fn a_node_has_the_id_of_its_identity() {
    let identity = Identity::generate();
    let id = identity.id();

    let node = Node::bind(NodeConfig {
        identity,
        discovery: Discovery::Local(LocalDirectory::new()),
        port: None,
        proof: None,
    })
    .await
    .unwrap();

    assert_eq!(node.id(), id);
}

#[tokio::test]
async fn a_local_node_is_online_at_once_and_reports_no_relay() {
    let node = node(&LocalDirectory::new()).await;
    let mut events = node.events();

    let first = tokio::time::timeout(Duration::from_secs(5), events.next())
        .await
        .expect("no event within 5 s");

    assert_eq!(first, Some(NetEvent::Online { relays: Vec::new() }));
}

#[tokio::test]
async fn a_node_dials_another_by_key_and_gets_its_ping_answered() {
    let directory = LocalDirectory::new();
    let (dialer, listener) = (node(&directory).await, node(&directory).await);
    let mut events = listener.events();

    let mut conn = dialer.dial(listener.id()).await.unwrap();
    conn.ping().await.unwrap();

    assert_eq!(conn.peer().node(), listener.id());
    assert_eq!(conn.peer().person(), None);
    assert_eq!(conn.peer().proof(), None);
    assert!(
        matches!(conn.route(), Some(Route::Direct(addr)) if addr.ip().is_loopback()),
        "{:?}",
        conn.route()
    );
    wait_for(
        &mut events,
        NetEvent::Connected {
            peer: dialer.id(),
            direction: Direction::Incoming,
        },
    )
    .await;
    wait_for(
        &mut events,
        NetEvent::PeerIdentified {
            peer: dialer.id(),
            person: None,
            direction: Direction::Incoming,
        },
    )
    .await;
}

#[tokio::test]
async fn closing_a_connection_is_reported_to_the_other_node() {
    let directory = LocalDirectory::new();
    let (dialer, listener) = (node(&directory).await, node(&directory).await);
    let mut events = listener.events();
    let mut conn = dialer.dial(listener.id()).await.unwrap();
    conn.ping().await.unwrap();

    conn.close();

    wait_for(
        &mut events,
        NetEvent::Disconnected {
            peer: dialer.id(),
            direction: Direction::Incoming,
        },
    )
    .await;
}

#[tokio::test]
async fn a_ping_fails_after_the_other_node_closed() {
    let directory = LocalDirectory::new();
    let (dialer, listener) = (node(&directory).await, node(&directory).await);
    let mut conn = dialer.dial(listener.id()).await.unwrap();
    conn.ping().await.unwrap();

    listener.close().await;

    assert!(conn.ping().await.is_err());
}

#[tokio::test]
async fn dialing_a_key_nobody_registered_fails_quickly() {
    let dialer = node(&LocalDirectory::new()).await;
    let stranger = Identity::generate().id();

    let dialing = tokio::time::timeout(Duration::from_secs(5), dialer.dial(stranger)).await;

    let error = dialing
        .expect("the dial did not fail within 5 s")
        .unwrap_err();
    assert!(matches!(error, Error::Connect(_)), "{error}");
}

#[tokio::test]
async fn a_closed_node_can_no_longer_be_dialed() {
    let directory = LocalDirectory::new();
    let (dialer, listener) = (node(&directory).await, node(&directory).await);
    let listener_id = listener.id();

    listener.close().await;

    let dialing = tokio::time::timeout(Duration::from_secs(5), dialer.dial(listener_id)).await;
    assert!(dialing.expect("the dial did not fail within 5 s").is_err());
}

#[tokio::test]
async fn nodes_of_different_directories_do_not_find_each_other() {
    let dialer = node(&LocalDirectory::new()).await;
    let listener = node(&LocalDirectory::new()).await;

    let dialing = tokio::time::timeout(Duration::from_secs(5), dialer.dial(listener.id())).await;

    assert!(dialing.expect("the dial did not fail within 5 s").is_err());
}
