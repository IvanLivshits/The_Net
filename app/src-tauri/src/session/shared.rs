use net_core::{Invite, Locations, RelayKey, SharedRelay};
use serde::Serialize;

use super::{Session, sentence};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct JoinPlace {
    pub shared: Option<&'static str>,
}

impl Session {
    pub fn join_place(&self, invite: &str) -> Result<JoinPlace, String> {
        let invite = Invite::parse(invite.trim()).map_err(|error| sentence(&error.to_string()))?;
        let named = self
            .shared
            .as_ref()
            .is_some_and(|relay| relay.is_named_by(&invite));
        Ok(JoinPlace {
            shared: named.then_some(SharedRelay::NOTICE),
        })
    }

    pub fn shared_relay(&self) -> Option<&SharedRelay> {
        self.shared.as_ref()
    }

    pub(super) fn shared_key(&self) -> Option<RelayKey> {
        self.shared.as_ref().map(SharedRelay::key)
    }
}
