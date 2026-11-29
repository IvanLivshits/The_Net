use iroh::{
    TransportAddr,
    endpoint::{Connection, PathEvent},
};
use n0_future::StreamExt;

pub(crate) fn current_path(conn: &Connection) -> String {
    let paths = conn.paths();
    match paths.iter().find(|p| p.is_selected()) {
        Some(p) => describe(p.remote_addr()),
        None => "unknown".into(),
    }
}

fn describe(addr: &TransportAddr) -> String {
    match addr {
        TransportAddr::Relay(url) => format!("RELAY {url}"),
        TransportAddr::Ip(ip) => format!("DIRECT {ip}"),
        other => format!("{other}",),
    }
}

pub(crate) fn watch_paths(conn: &Connection, label: String) {
    let mut events = conn.path_events();
    tokio::spawn(async move {
        while let Some(ev) = events.next().await {
            match ev {
                PathEvent::Opened { remote_addr, .. } => {
                    println!("  [{label}] path opened   {}", describe(&remote_addr))
                }
                PathEvent::Closed { remote_addr, .. } => {
                    println!("  [{label}] path closed   {}", describe(&remote_addr))
                }
                PathEvent::Selected { remote_addr, .. } => {
                    println!("  [{label}] now using  -> {}", describe(&remote_addr))
                }
                PathEvent::Lagged { missed, .. } => {
                    println!("  [{label}] ({missed} path events missed)")
                }
                _ => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use iroh::{RelayUrl, TransportAddr};

    use super::{current_path, describe};
    use crate::testing::connected_pair;

    #[tokio::test]
    async fn current_path_is_the_direct_address_of_the_peer() {
        let pair = connected_pair().await;

        assert_eq!(
            current_path(&pair.outgoing),
            format!("DIRECT {}", pair.listener_addr)
        );
    }

    #[test]
    fn describes_an_ip_address_as_direct() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 4000));

        assert_eq!(describe(&TransportAddr::Ip(addr)), "DIRECT 127.0.0.1:4000");
    }

    #[test]
    fn describes_a_relay_url_as_relay() {
        let url: RelayUrl = "https://relay.example".parse().unwrap();

        let text = describe(&TransportAddr::Relay(url));

        assert!(text.starts_with("RELAY https://relay.example"), "{text}");
    }
}
