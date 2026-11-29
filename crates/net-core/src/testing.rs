use std::net::{SocketAddr, UdpSocket};

use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey, TransportAddr,
    endpoint::{Connection, presets},
};

use crate::ping::ALPN;

pub(crate) struct Pair {
    pub(crate) outgoing: Connection,
    pub(crate) incoming: Connection,
    pub(crate) listener_addr: SocketAddr,
    _dialer: Endpoint,
    _listener: Endpoint,
}

pub(crate) fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn endpoint(addr: SocketAddr) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .secret_key(SecretKey::generate())
        .bind_addr(addr)
        .unwrap()
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .unwrap()
}

pub(crate) async fn connected_pair() -> Pair {
    let listener_addr = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let listener = endpoint(listener_addr).await;
    let dialer = endpoint(SocketAddr::from(([127, 0, 0, 1], 0))).await;

    let target = EndpointAddr::from_parts(listener.id(), [TransportAddr::Ip(listener_addr)]);
    let (outgoing, incoming) = tokio::join!(dialer.connect(target, ALPN), async {
        listener.accept().await.unwrap().await
    });

    Pair {
        outgoing: outgoing.unwrap(),
        incoming: incoming.unwrap(),
        listener_addr,
        _dialer: dialer,
        _listener: listener,
    }
}
