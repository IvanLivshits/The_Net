use iroh::RelayUrl;

#[derive(Debug, Clone)]
pub struct NetOpts {
    pub relay: Option<RelayUrl>,
    pub offline: bool,
    pub port: Option<u16>,
}
