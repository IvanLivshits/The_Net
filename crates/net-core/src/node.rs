use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey, TransportAddr, endpoint::presets,
};

use crate::{
    config::NetOpts,
    paths::{current_path, watch_paths},
    ping::{ALPN, ping, serve},
};

async fn bind(secret: SecretKey, opts: &NetOpts, accept: bool) -> Result<Endpoint> {
    let mut builder = if opts.offline {
        Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled)
    } else {
        Endpoint::builder(presets::N0)
    };

    builder = builder.secret_key(secret);

    if let Some(url) = opts.relay.clone() {
        builder = builder.relay_mode(RelayMode::Custom(url.into()));
    }

    if let Some(port) = opts.port {
        builder = builder
            .bind_addr(SocketAddr::from(([0, 0, 0, 0], port)))
            .context("bad bind address")?;
    }

    if accept {
        builder = builder.alpns(vec![ALPN.to_vec()]);
    }

    let endpoint = builder.bind().await.context("binding endpoint")?;

    if !opts.offline
        && tokio::time::timeout(Duration::from_secs(10), endpoint.online())
            .await
            .is_err()
    {
        eprintln!(
            "warning: no relay reachable within 10s. Dialing by key alone won't work; \n\
                \x20         use --addr with a direct address, or --relay with your own relay."
        );
    }
    Ok(endpoint)
}

fn print_self(endpoint: &Endpoint) {
    let addr = endpoint.addr();

    println!("node key : {}", endpoint.id());

    for relay in addr.relay_urls() {
        println!("relay    : {relay}");
    }

    for ip in addr.ip_addrs() {
        println!("direct    : {ip}");
    }
}

pub async fn listen(secret: SecretKey, opts: NetOpts) -> Result<()> {
    let endpoint = bind(secret, &opts, true).await?;

    print_self(&endpoint);

    println!("\n waiting for connections. on the other machine run:");

    if opts.offline {
        let hint = endpoint
            .addr()
            .ip_addrs()
            .next()
            .map(|a| a.to_string())
            .unwrap_or_default();

        println!(" net --offline dial {} --addr {hint}\n", endpoint.id());
    } else {
        println!(" net dial {}\n", endpoint.id());
    }

    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };

                tokio::spawn(async move {
                    match incoming.await {
                        Ok(conn) => {
                            if let Err(e) = serve(conn).await {
                                eprintln!("connection error: {e:#}");
                            }
                        }
                        Err(e) => eprintln!("handshake failed: {e:#}"),
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    endpoint.close().await;
    Ok(())
}

pub async fn dial(
    secret: SecretKey,
    opts: NetOpts,
    key: EndpointId,
    count: u32,
    addrs: Vec<SocketAddr>,
) -> Result<()> {
    let endpoint = bind(secret, &opts, false).await?;
    let result = dial_inner(&endpoint, key, count, addrs).await;
    endpoint.close().await;
    result
}

async fn dial_inner(
    endpoint: &Endpoint,
    key: EndpointId,
    count: u32,
    addrs: Vec<SocketAddr>,
) -> Result<()> {
    println!("me       : {}", endpoint.id().fmt_short());
    println!("dialing  : {key}");

    let target = EndpointAddr::from_parts(key, addrs.into_iter().map(TransportAddr::Ip));

    let started = Instant::now();
    let conn = tokio::time::timeout(Duration::from_secs(20), endpoint.connect(target, ALPN))
        .await
        .context("timed out connecting (is the other node running `net listen`?)")?
        .context("connecting")?;
    println!(
        "connected in {:?} via {}\n",
        started.elapsed(),
        current_path(&conn)
    );
    watch_paths(&conn, "remote".into());

    let mut ok = 0u32;
    for seq in 0..count {
        let t = Instant::now();
        match ping(&conn, seq).await {
            Ok(()) => {
                ok += 1;
                println!(
                    "ping {seq:>3}  rtt {:>6.1} ms  via {}",
                    ms(t.elapsed()),
                    current_path(&conn)
                );
            }
            Err(e) => println!("ping {seq:>3}  failed: {e:#}"),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    println!("\n{ok}/{count} pings answered");
    conn.close(0u32.into(), b"bye");
    if ok == 0 {
        bail!("no ping got through");
    }
    Ok(())
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh::SecretKey;

    use super::{bind, ms};
    use crate::config::NetOpts;

    fn offline() -> NetOpts {
        NetOpts {
            relay: None,
            offline: true,
            port: None,
        }
    }

    fn assert_close(actual: f64, expected: f64) {
        assert!((actual - expected).abs() < 1e-9, "{actual} != {expected}");
    }

    #[tokio::test]
    async fn bind_gives_the_endpoint_the_identity_of_the_key() {
        let secret = SecretKey::generate();
        let id = secret.public();

        let endpoint = bind(secret, &offline(), false).await.unwrap();

        assert_eq!(endpoint.id(), id);
    }

    #[tokio::test]
    async fn offline_bind_does_not_wait_for_a_relay() {
        let bound = tokio::time::timeout(
            Duration::from_secs(5),
            bind(SecretKey::generate(), &offline(), true),
        )
        .await;

        assert!(bound.is_ok(), "offline bind took longer than 5 s");
    }

    #[test]
    fn ms_of_zero_is_zero() {
        assert_close(ms(Duration::ZERO), 0.0);
    }

    #[test]
    fn ms_converts_whole_seconds() {
        assert_close(ms(Duration::from_secs(2)), 2000.0);
    }

    #[test]
    fn ms_keeps_fractions_of_a_millisecond() {
        assert_close(ms(Duration::from_micros(250)), 0.25);
    }
}
