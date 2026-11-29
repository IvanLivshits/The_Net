use std::{
    net::{SocketAddr, UdpSocket},
    time::Duration,
};

use iroh::SecretKey;
use net_core::{NetOpts, dial, listen};

fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn offline(port: Option<u16>) -> NetOpts {
    NetOpts {
        relay: None,
        offline: true,
        port,
    }
}

#[tokio::test]
async fn two_offline_nodes_exchange_pings() {
    let port = free_port();
    let listener_key = SecretKey::generate();
    let listener_id = listener_key.public();
    let mut listener = tokio::spawn(listen(listener_key, offline(Some(port))));

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let dialing = tokio::time::timeout(
        Duration::from_secs(30),
        dial(
            SecretKey::generate(),
            offline(None),
            listener_id,
            2,
            vec![addr],
        ),
    );

    let result = tokio::select! {
        result = dialing => result,
        stopped = &mut listener => panic!("listener stopped early: {stopped:?}"),
    };

    listener.abort();
    result.expect("dial timed out").expect("dial failed");
}

#[tokio::test]
async fn dialing_the_right_address_with_the_wrong_key_fails() {
    let port = free_port();
    let mut listener = tokio::spawn(listen(SecretKey::generate(), offline(Some(port))));

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let wrong_id = SecretKey::generate().public();
    let dialing = tokio::time::timeout(
        Duration::from_secs(30),
        dial(
            SecretKey::generate(),
            offline(None),
            wrong_id,
            1,
            vec![addr],
        ),
    );

    let result = tokio::select! {
        result = dialing => result,
        stopped = &mut listener => panic!("listener stopped early: {stopped:?}"),
    };

    listener.abort();
    assert!(result.expect("dial timed out").is_err());
}
