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
