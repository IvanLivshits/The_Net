use iroh::{
    TransportAddr,
    endpoint::{Connection, PathEvent},
};
use n0_future::StreamExt;
use tokio::sync::broadcast;

use crate::{
    config::RelayAddr,
    event::{NetEvent, Route},
    id::NodeId,
};

pub(crate) fn current_route(conn: &Connection) -> Option<Route> {
    let paths = conn.paths();
    paths
        .iter()
        .find(|path| path.is_selected())
        .map(|path| route(path.remote_addr()))
}

pub(crate) fn current_rtt(conn: &Connection) -> Option<std::time::Duration> {
    let paths = conn.paths();
    let selected = paths.iter().find(|path| path.is_selected())?;
    conn.rtt(selected.id())
}

fn route(addr: &TransportAddr) -> Route {
    match addr {
        TransportAddr::Relay(url) => Route::Relay(RelayAddr::new(url.clone())),
        TransportAddr::Ip(ip) => Route::Direct(*ip),
        other => Route::Other(other.to_string()),
    }
}

pub(crate) fn watch_paths(conn: &Connection, peer: NodeId, events: broadcast::Sender<NetEvent>) {
    let mut path_events = conn.path_events();
    tokio::spawn(async move {
        while let Some(path_event) = path_events.next().await {
            let event = match path_event {
                PathEvent::Opened { remote_addr, .. } => NetEvent::RouteOpened {
                    peer,
                    route: route(&remote_addr),
                },
                PathEvent::Closed { remote_addr, .. } => NetEvent::RouteClosed {
                    peer,
                    route: route(&remote_addr),
                },
                PathEvent::Selected { remote_addr, .. } => NetEvent::RouteSelected {
                    peer,
                    route: route(&remote_addr),
                },
                PathEvent::Lagged { missed, .. } => NetEvent::RouteEventsMissed { peer, missed },
                _ => continue,
            };
            let _ = events.send(event);
        }
    });
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use iroh::{RelayUrl, TransportAddr};

    use super::route;
    use crate::{config::RelayAddr, event::Route};

    #[test]
    fn an_ip_address_is_a_direct_route() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 4000));

        assert_eq!(route(&TransportAddr::Ip(addr)), Route::Direct(addr));
    }

    #[test]
    fn a_relay_url_is_a_relay_route() {
        let url: RelayUrl = "https://relay.example".parse().unwrap();

        let route = route(&TransportAddr::Relay(url.clone()));

        assert_eq!(route, Route::Relay(RelayAddr::new(url)));
    }
}
