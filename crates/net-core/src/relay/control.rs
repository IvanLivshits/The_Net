use std::time::Duration;

use iroh::{Endpoint, EndpointAddr};

pub(crate) const ALPN: &[u8] = b"thenet/relay-control/0";
pub(crate) const GUEST: u8 = 0x0A;
pub(crate) const PACK: u8 = 0x09;
pub(crate) const REACH: u8 = 0x08;
pub(crate) const TAKEN: u8 = 0x01;
#[cfg(any(feature = "relay", test))]
pub(crate) const FULL: u8 = 0x02;
#[cfg(any(feature = "relay", test))]
pub(crate) const REFUSED: u8 = 0x03;

pub(crate) async fn tell(
    endpoint: &Endpoint,
    address: EndpointAddr,
    kind: u8,
    payload: &[u8],
    limit: Duration,
) -> Option<u8> {
    let telling = async {
        let conn = endpoint.connect(address, ALPN).await.ok()?;
        let (mut send, mut recv) = conn.open_bi().await.ok()?;
        let mut bytes = vec![kind];
        bytes.extend_from_slice(payload);
        send.write_all(&bytes).await.ok()?;
        send.finish().ok()?;
        let reply = recv.read_to_end(1).await.ok()?;
        conn.close(0u32.into(), b"done");
        reply.first().copied()
    };
    tokio::time::timeout(limit, telling).await.ok().flatten()
}

#[cfg(any(feature = "relay", test))]
pub(crate) mod desk {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::{Arc, RwLock},
        time::Duration,
    };

    use iroh::{
        Endpoint, RelayConfig, RelayMap, RelayMode, SecretKey,
        endpoint::{Connection, PortmapperConfig, presets},
    };
    use tokio::task::JoinHandle;

    use super::{ALPN, FULL, GUEST, PACK, REACH, REFUSED, TAKEN};
    use crate::{
        error::{Error, Result},
        id::NodeId,
        invite::Invite,
        locations::Locations,
        relay::{
            RelayKey, RelayPack, RelaySecret,
            admitted::MAX_PACK_BYTES,
            guests::{self, Guest},
            names,
            reach::{Seen, is_outside},
            server::Door,
            tls,
        },
        sync::reach::Report,
    };

    const NOT_ADMITTED: u32 = 1;
    #[cfg(not(test))]
    const IDLE: Duration = Duration::from_secs(30);
    #[cfg(test)]
    const IDLE: Duration = Duration::from_secs(3);
    const READ: Duration = Duration::from_secs(10);

    pub(crate) struct Desk {
        endpoint: Endpoint,
        serving: JoinHandle<()>,
    }

    impl std::fmt::Debug for Desk {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Desk").finish_non_exhaustive()
        }
    }

    impl Desk {
        pub(crate) async fn open(
            secret: &RelaySecret,
            relay: SocketAddr,
            door: Arc<Door>,
            locations: Locations,
        ) -> Result<Self> {
            let failed = |error: &dyn std::fmt::Display| Error::RelayStart(error.to_string());
            let listed = Arc::new(RwLock::new(vec![secret.public()]));
            let endpoint = Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Custom(RelayMap::empty()))
                .clear_address_lookup()
                .portmapper_config(PortmapperConfig::Disabled)
                .ca_tls_config(tls::trust(listed, Arc::from(Vec::new())))
                .dns_resolver(names::Names::default().resolver())
                .secret_key(SecretKey::from_bytes(secret.0.as_bytes()))
                .alpns(vec![ALPN.to_vec()])
                .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .map_err(|error| failed(&error))?
                .bind()
                .await
                .map_err(|error| failed(&error))?;
            let url = names::url_of(relay)
                .ok_or_else(|| Error::RelayStart("the relay has no address".to_string()))?;
            let mut config = RelayConfig::new(url.clone(), Some(Default::default()));
            if let Some(quic) = config.quic.as_mut() {
                quic.port = relay.port();
            }
            endpoint.insert_relay(url, Arc::new(config)).await;
            let serving = tokio::spawn(serve(endpoint.clone(), door, locations, secret.public()));
            Ok(Self { endpoint, serving })
        }

        pub(crate) async fn close(self) {
            self.serving.abort();
            self.endpoint.close().await;
        }
    }

    async fn serve(endpoint: Endpoint, door: Arc<Door>, locations: Locations, key: RelayKey) {
        while let Some(incoming) = endpoint.accept().await {
            let (door, locations) = (door.clone(), locations.clone());
            tokio::spawn(async move {
                let Ok(Ok(conn)) = tokio::time::timeout(READ, incoming).await else {
                    return;
                };
                let id = conn.remote_id();
                if !door.is_member(&id) && door.may_reload() {
                    door.reload().await;
                }
                if !door.is_member(&id) {
                    conn.close(NOT_ADMITTED.into(), b"not admitted");
                    return;
                }
                hear(conn, &door, &locations, key).await;
            });
        }
    }

    async fn hear(conn: Connection, door: &Arc<Door>, locations: &Locations, key: RelayKey) {
        let peer = NodeId::new(conn.remote_id());
        while let Ok(Ok((mut send, mut recv))) = tokio::time::timeout(IDLE, conn.accept_bi()).await
        {
            const LIMIT: usize = 1 + crate::fs::in_memory(MAX_PACK_BYTES);
            let Ok(Ok(bytes)) = tokio::time::timeout(READ, recv.read_to_end(LIMIT)).await else {
                break;
            };
            let reply = match bytes.split_first() {
                Some((&GUEST, rest)) if door.is_open() => match Guest::from_bytes(rest) {
                    Some(_) => TAKEN,
                    None => REFUSED,
                },
                _ if door.is_open() => REFUSED,
                Some((&GUEST, rest)) => guest(door, rest),
                Some((&PACK, rest)) => pack(door, locations, rest).await,
                Some((&REACH, rest)) => reach(locations, key, peer, rest).await,
                _ => REFUSED,
            };
            let _ = send.write_all(&[reply]).await;
            let _ = send.finish();
        }
    }

    fn guest(door: &Door, bytes: &[u8]) -> u8 {
        let Some(mut guest) = Guest::from_bytes(bytes) else {
            return REFUSED;
        };
        guest.until = guest.until.min(guests::now() + Invite::LIFETIME.as_secs());
        match door.admit(guest) {
            true => TAKEN,
            false => FULL,
        }
    }

    async fn reach(locations: &Locations, key: RelayKey, by: NodeId, bytes: &[u8]) -> u8 {
        let Some(report) = Report::from_bytes(bytes) else {
            return REFUSED;
        };
        let locations = locations.clone();
        let stored = tokio::task::spawn_blocking(move || {
            let record = locations.relay_record_of(key).ok().flatten()?;
            let fits = report.relay == key
                && report.record == record.seq()
                && record.addresses().contains(&report.address)
                && is_outside(report.address.ip());
            let seen = Seen {
                relay: key,
                address: report.address,
                record: report.record,
                by,
                at: guests::now(),
            };
            (fits && seen.store(&locations.guests_file()).is_ok()).then_some(())
        })
        .await;
        match stored {
            Ok(Some(())) => TAKEN,
            _ => REFUSED,
        }
    }

    async fn pack(door: &Arc<Door>, locations: &Locations, bytes: &[u8]) -> u8 {
        let Ok(pack) = RelayPack::from_bytes(bytes) else {
            return REFUSED;
        };
        let locations = locations.clone();
        let taken = tokio::task::spawn_blocking(move || {
            locations.holds_relay_pack(&pack)
                || locations.import_relay_pack(&pack, guests::now()).is_ok()
        })
        .await;
        match taken {
            Ok(true) => {
                door.reload().await;
                TAKEN
            }
            _ => REFUSED,
        }
    }
}
