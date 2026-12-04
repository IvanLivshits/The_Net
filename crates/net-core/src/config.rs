use std::str::FromStr;

use iroh::RelayUrl;

use crate::{error::Error, identity::Identity};

/// What a node needs to start.
#[derive(Debug)]
pub struct NodeConfig {
    /// The secret key of the node.
    pub identity: Identity,
    /// A relay to use instead of the default ones.
    pub relay: Option<RelayAddr>,
    /// The UDP port to bind. A free one is picked when not set.
    pub port: Option<u16>,
}

/// The address of a relay server, for example `https://relay.example`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayAddr(RelayUrl);

impl RelayAddr {
    pub(crate) fn url(&self) -> RelayUrl {
        self.0.clone()
    }
}

impl FromStr for RelayAddr {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse()
            .map(Self)
            .map_err(|_| Error::InvalidRelayAddr(text.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use iroh::RelayUrl;

    use super::RelayAddr;
    use crate::error::Error;

    #[test]
    fn parses_a_relay_address() {
        let addr: RelayAddr = "https://relay.example".parse().unwrap();
        let url: RelayUrl = "https://relay.example".parse().unwrap();

        assert_eq!(addr.url(), url);
    }

    #[test]
    fn rejects_text_that_is_not_an_address() {
        let error = "not an address".parse::<RelayAddr>().unwrap_err();

        assert!(matches!(error, Error::InvalidRelayAddr(text) if text == "not an address"));
    }
}
