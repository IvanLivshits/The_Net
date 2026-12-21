use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use net_core::{Node, NodeId};

use crate::{
    context::print_events,
    output::{
        THIS_DEVICE_IS_REVOKED, access_line, current_route_text, dial_event_line, dial_refusal,
        event_line, peer_line, person_line, ping_line,
    },
    quorum::approve_shares,
};

pub(crate) async fn listen(node: &Node) -> Result<()> {
    println!("node key : {}", node.id());
    if let Some(proof) = node.proof() {
        println!("{}", person_line(&proof));
    }
    println!("{}", access_line(node.access()));
    println!("\n waiting for connections. on the other machine run:");
    println!(" net dial {}\n", node.id());

    tokio::select! {
        _ = print_events(node.events(), event_line) => bail!(THIS_DEVICE_IS_REVOKED),
        _ = approve_shares(node.share_requests()) => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}

pub(crate) async fn dial(node: &Node, key: NodeId, count: u32) -> Result<()> {
    println!("me       : {}", node.id().short());
    println!("dialing  : {key}");
    let printing = tokio::spawn(print_events(node.events(), dial_event_line));

    let started = Instant::now();
    let mut conn = match node.dial(key).await {
        Ok(conn) => conn,
        Err(error) => {
            printing.abort();
            if let Some(refusal) = dial_refusal(&error, key, node.proof().is_some()) {
                bail!(refusal);
            }
            return Err(error.into());
        }
    };
    println!(
        "connected in {:?} via {}",
        started.elapsed(),
        current_route_text(conn.route().as_ref())
    );
    println!("{}\n", peer_line(conn.peer().node(), conn.peer().person()));

    let mut answered = 0u32;
    for seq in 0..count {
        match conn.ping().await {
            Ok(rtt) => {
                answered += 1;
                println!("{}", ping_line(seq, rtt, conn.route().as_ref()));
            }
            Err(error) => println!("ping {seq:>3}  failed: {:#}", anyhow::Error::from(error)),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    println!("\n{answered}/{count} pings answered");
    conn.close();
    printing.abort();
    if answered == 0 {
        bail!("no ping got through");
    }
    Ok(())
}
