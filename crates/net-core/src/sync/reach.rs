use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use iroh::endpoint::{Connection, RecvStream, SendStream};

use super::{PEER_TIMEOUT, Syncer};
use crate::{
    id::NodeId,
    relay::{
        RelayKey, control,
        guests::now,
        reach::{Seen, is_outside, sees_from_outside},
    },
    service::{CLOSED_STREAM, REACH},
};

const KEY: usize = 32;
const LIMIT: usize = KEY + 8 + 1 + 16 + 2;
const TAKEN: u8 = 0x01;
const NOT_TAKEN: u8 = 0x00;
const V4: u8 = 4;
const V6: u8 = 6;

#[cfg(not(test))]
const SETTLE: Duration = Duration::from_millis(500);
#[cfg(test)]
const SETTLE: Duration = Duration::from_millis(50);
const SETTLE_TRIES: u32 = 10;
const LOOK: Duration = Duration::from_secs(5);
const REPORT_EVERY: Duration = Duration::from_secs(6 * 60 * 60);
const AGAIN: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) relay: RelayKey,
    pub(crate) record: u64,
    pub(crate) address: SocketAddr,
}

impl Report {
    pub(crate) fn to_bytes(self) -> Vec<u8> {
        let mut bytes = self.relay.as_bytes().to_vec();
        bytes.extend_from_slice(&self.record.to_be_bytes());
        match self.address.ip() {
            IpAddr::V4(ip) => {
                bytes.push(V4);
                bytes.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                bytes.push(V6);
                bytes.extend_from_slice(&ip.octets());
            }
        }
        bytes.extend_from_slice(&self.address.port().to_be_bytes());
        bytes
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (key, rest) = bytes.split_at_checked(KEY)?;
        let (record, rest) = rest.split_at_checked(8)?;
        let (family, rest) = rest.split_first()?;
        let (ip, port) = match (*family, rest.len()) {
            (V4, 6) => {
                let (octets, port) = rest.split_first_chunk::<4>()?;
                (IpAddr::V4(Ipv4Addr::from(*octets)), port)
            }
            (V6, 18) => {
                let (octets, port) = rest.split_first_chunk::<16>()?;
                (IpAddr::V6(Ipv6Addr::from(*octets)), port)
            }
            _ => return None,
        };
        Some(Self {
            relay: RelayKey::from_bytes(key.try_into().ok()?).ok()?,
            record: u64::from_be_bytes(record.try_into().ok()?),
            address: SocketAddr::new(ip, u16::from_be_bytes(port.try_into().ok()?)),
        })
    }
}

impl Syncer {
    fn seen_from_outside(&self) -> Vec<Report> {
        let own: Vec<IpAddr> = self
            .endpoint
            .addr()
            .ip_addrs()
            .map(|address| address.ip())
            .collect();
        let known = self.relays.known();
        self.relays
            .in_use()
            .into_iter()
            .filter(|(_, address)| sees_from_outside(*address, &own))
            .filter_map(|(relay, address)| {
                let record = known.records().iter().find(|one| one.relay() == relay)?;
                Some(Report {
                    relay,
                    record: record.seq(),
                    address,
                })
            })
            .collect()
    }

    pub(crate) async fn report_reach(self: Arc<Self>) {
        let here = self.own_relay.as_ref().map(|own| own.0);
        let mut told: HashMap<RelayKey, (Report, Instant)> = HashMap::new();
        let mut silent: HashMap<RelayKey, Instant> = HashMap::new();
        loop {
            tokio::time::sleep(LOOK).await;
            if self.own.person().is_none() {
                continue;
            }
            for report in self.seen_from_outside() {
                let relay = report.relay;
                let fresh =
                    |(held, at): &(Report, Instant)| *held == report && at.elapsed() < REPORT_EVERY;
                let waits = silent.get(&relay).is_some_and(|at| at.elapsed() < AGAIN);
                let skipped = Some(relay) == here || self.relays.is_shared(&relay);
                if skipped || waits || told.get(&relay).is_some_and(fresh) {
                    continue;
                }
                let desks = self.relays.desks(|key| *key == relay);
                let Some((_, desk)) = desks.into_iter().next() else {
                    continue;
                };
                let bytes = report.to_bytes();
                let reply =
                    control::tell(&self.endpoint, desk, control::REACH, &bytes, PEER_TIMEOUT);
                match reply.await {
                    Some(_) => {
                        silent.remove(&relay);
                        told.insert(relay, (report, Instant::now()));
                    }
                    None => {
                        silent.insert(relay, Instant::now());
                    }
                }
            }
        }
    }

    pub(crate) async fn offer_reach(self: Arc<Self>, conn: Connection) {
        if self.own.person().is_none() || self.relays.in_use().is_empty() {
            return;
        }
        let mut reports = Vec::new();
        for _ in 0..SETTLE_TRIES {
            reports = self.seen_from_outside();
            if !reports.is_empty() || conn.close_reason().is_some() {
                break;
            }
            tokio::time::sleep(SETTLE).await;
        }
        for report in reports {
            let telling = async {
                let (mut send, mut recv) = conn.open_bi().await.ok()?;
                let mut bytes = vec![REACH];
                bytes.extend_from_slice(&report.to_bytes());
                send.write_all(&bytes).await.ok()?;
                send.finish().ok()?;
                recv.read_to_end(1).await.ok()
            };
            let _ = tokio::time::timeout(PEER_TIMEOUT, telling).await;
        }
    }

    #[cfg(test)]
    pub(crate) async fn tell_reach(&self, peer: NodeId, report: Report) -> Option<u8> {
        let (_, conn) = self
            .registry
            .connections()
            .into_iter()
            .find(|(open, _)| *open == peer)?;
        let (mut send, mut recv) = conn.open_bi().await.ok()?;
        let mut bytes = vec![REACH];
        bytes.extend_from_slice(&report.to_bytes());
        send.write_all(&bytes).await.ok()?;
        send.finish().ok()?;
        let reply = tokio::time::timeout(PEER_TIMEOUT, recv.read_to_end(1)).await;
        reply.ok()?.ok()?.first().copied()
    }

    fn takes(&self, report: Report) -> Option<PathBuf> {
        let (key, base) = self.own_relay.as_ref()?;
        let known = self.relays.known();
        let record = known.records().iter().find(|one| one.relay() == *key)?;
        let fits = report.relay == *key
            && report.record == record.seq()
            && record.addresses().contains(&report.address)
            && is_outside(report.address.ip());
        fits.then(|| base.clone())
    }

    pub(crate) async fn answer_reach(
        self: &Arc<Self>,
        mut send: SendStream,
        mut recv: RecvStream,
        peer: NodeId,
    ) {
        let answering = async {
            let bytes = recv.read_to_end(LIMIT).await.ok()?;
            let report = Report::from_bytes(&bytes)?;
            let base = self.takes(report)?;
            let seen = Seen {
                relay: report.relay,
                address: report.address,
                record: report.record,
                by: peer,
                at: now(),
            };
            tokio::task::spawn_blocking(move || seen.store(&base))
                .await
                .ok()?
                .ok()
        };
        let reply = match tokio::time::timeout(PEER_TIMEOUT, answering).await {
            Ok(Some(())) => TAKEN,
            Ok(None) => NOT_TAKEN,
            Err(_) => {
                let _ = send.reset(CLOSED_STREAM.into());
                return;
            }
        };
        let _ = send.write_all(&[reply]).await;
        let _ = send.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::Report;
    use crate::relay::testing::relay_key;

    #[test]
    fn a_report_has_fixed_bytes_and_a_damaged_one_does_not_parse() {
        let v4 = Report {
            relay: relay_key(7),
            record: 0x0102,
            address: "203.0.113.7:40001".parse().unwrap(),
        };
        let v6 = Report {
            address: "[2001:db8::7]:443".parse().unwrap(),
            ..v4
        };

        let bytes = v4.to_bytes();
        assert_eq!(bytes.len(), 32 + 8 + 1 + 4 + 2);
        assert_eq!(&bytes[..32], relay_key(7).as_bytes());
        assert_eq!(bytes[32..40], [0, 0, 0, 0, 0, 0, 1, 2]);
        assert_eq!(bytes[40..], [4, 203, 0, 113, 7, 0x9c, 0x41]);
        assert_eq!(Report::from_bytes(&bytes), Some(v4));
        assert_eq!(v6.to_bytes().len(), 32 + 8 + 1 + 16 + 2);
        assert_eq!(Report::from_bytes(&v6.to_bytes()), Some(v6));

        assert_eq!(Report::from_bytes(&bytes[..46]), None);
        assert_eq!(Report::from_bytes(&[bytes.as_slice(), &[0]].concat()), None);
        let mut other_family = bytes.clone();
        other_family[40] = 6;
        assert_eq!(Report::from_bytes(&other_family), None);
        assert_eq!(Report::from_bytes(&[]), None);
    }

    #[test]
    fn each_proper_prefix_of_a_report_is_refused() {
        for address in ["203.0.113.7:40001", "[2001:db8::7]:443"] {
            let report = Report {
                relay: relay_key(7),
                record: 0x0102,
                address: address.parse().unwrap(),
            };

            crate::short_input::each_proper_prefix_is_refused(&report.to_bytes(), |prefix| {
                Report::from_bytes(prefix).is_none()
            });
        }
    }
}
