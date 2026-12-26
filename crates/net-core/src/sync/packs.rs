use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use super::Syncer;
use crate::{
    event::NetEvent,
    relay::{RelayKey, RelayPack, control},
    root_store::RootStore,
};

#[cfg(not(test))]
const LOOK: Duration = Duration::from_secs(5);
#[cfg(test)]
const LOOK: Duration = Duration::from_millis(100);
#[cfg(not(test))]
const AGAIN: Duration = Duration::from_secs(60);
#[cfg(test)]
const AGAIN: Duration = Duration::from_millis(400);
const ANSWER: Duration = Duration::from_secs(15);

type Stamp = (u32, u64, u64, u64);

fn stamp(pack: &RelayPack) -> Stamp {
    let admitted = pack.admitted();
    (
        admitted.root_seq(),
        admitted.version(),
        pack.revoked().map_or(0, |list| list.version()),
        pack.relays().version(),
    )
}

fn current(dir: PathBuf) -> Option<RelayPack> {
    RootStore::new(&dir).held_relay_pack().ok().flatten()
}

impl Syncer {
    pub(crate) async fn bring_packs(self: Arc<Self>) {
        let Some(dir) = self.own.files().registry.clone() else {
            return;
        };
        let here = self.own_relay.as_ref().map(|own| own.0);
        let mut brought: HashMap<RelayKey, Stamp> = HashMap::new();
        let mut silent: HashMap<RelayKey, Instant> = HashMap::new();
        loop {
            tokio::time::sleep(LOOK).await;
            let relays = &self.relays;
            let desks = relays.desks(|key| Some(*key) != here && !relays.is_shared(key));
            if desks.is_empty() {
                continue;
            }
            let dir = dir.clone();
            let Ok(Some(pack)) = tokio::task::spawn_blocking(move || current(dir)).await else {
                continue;
            };
            let (now, bytes) = (stamp(&pack), pack.to_bytes());
            for (relay, desk) in desks {
                let waits = silent.get(&relay).is_some_and(|at| at.elapsed() < AGAIN);
                if waits || brought.get(&relay) == Some(&now) {
                    continue;
                }
                let told = control::tell(&self.endpoint, desk, control::PACK, &bytes, ANSWER);
                match told.await {
                    Some(reply) => {
                        silent.remove(&relay);
                        brought.insert(relay, now);
                        let _ = self.events.send(match reply {
                            control::TAKEN => NetEvent::RelayTookLists {
                                relay,
                                admitted: now.1,
                                revoked: now.2,
                            },
                            _ => NetEvent::RelayRefusedLists { relay },
                        });
                    }
                    None => {
                        silent.insert(relay, Instant::now());
                    }
                }
            }
        }
    }
}
