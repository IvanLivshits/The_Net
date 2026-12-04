use std::{fmt, str::FromStr};

use iroh::EndpointId;

use crate::error::Error;

/// The public key of a node. Nodes find and authenticate each other by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeId(EndpointId);

impl NodeId {
    /// The first characters of the key, enough to tell nodes apart in output.
    pub fn short(&self) -> String {
        self.0.fmt_short().to_string()
    }

    pub(crate) fn new(id: EndpointId) -> Self {
        Self(id)
    }

    pub(crate) fn endpoint_id(self) -> EndpointId {
        self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for NodeId {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse()
            .map(Self)
            .map_err(|_| Error::InvalidNodeId(text.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::NodeId;
    use crate::error::Error;

    const KEY: &str = "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a";

    #[test]
    fn parses_a_key_and_prints_it_back() {
        let id: NodeId = KEY.parse().unwrap();

        assert_eq!(id.to_string(), KEY);
    }

    #[test]
    fn short_is_the_beginning_of_the_key() {
        let id: NodeId = KEY.parse().unwrap();

        assert_eq!(id.short(), &KEY[..10]);
    }

    #[test]
    fn rejects_text_that_is_not_a_key() {
        let error = "hello".parse::<NodeId>().unwrap_err();

        assert!(matches!(error, Error::InvalidNodeId(text) if text == "hello"));
    }

    #[test]
    fn wraps_an_endpoint_id_without_changing_it() {
        let endpoint_id = SecretKey::generate().public();

        let id = NodeId::new(endpoint_id);

        assert_eq!(id.endpoint_id(), endpoint_id);
        assert_eq!(id.to_string(), endpoint_id.to_string());
    }
}
