use net_core::{Locations, RelayKey, SharedRelay};

use super::Session;
use crate::bridge::Services;

pub(super) fn told(
    mut services: Services,
    shared: Option<&SharedRelay>,
    locations: &Locations,
) -> Services {
    services.shared = shared.map(|relay| {
        let relays = match locations.proof_file().exists() {
            true => locations.own_relays().ok(),
            false => None,
        };
        relay.line_for(relays.as_ref())
    });
    services
}

impl Session {
    pub fn shared_relay(&self) -> Option<&SharedRelay> {
        self.shared.as_ref()
    }

    pub(super) fn shared_key(&self) -> Option<RelayKey> {
        self.shared.as_ref().map(SharedRelay::key)
    }
}
