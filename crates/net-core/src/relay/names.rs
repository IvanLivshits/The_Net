use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use iroh::{
    RelayUrl,
    dns::{BoxIter, DnsError, DnsResolver, Resolver, TxtRecordData},
};
use n0_future::boxed::BoxFuture;

const HEAD: &str = "v6-";
const TAIL: &str = ".relay.thenet.invalid";

pub(crate) fn name_of(ip: Ipv6Addr) -> String {
    format!("{HEAD}{:032x}{TAIL}", u128::from(ip))
}

pub(crate) fn ip_of(name: &str) -> Option<Ipv6Addr> {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let hex = name.strip_prefix(HEAD)?.strip_suffix(TAIL)?;
    let exact = hex.len() == 32 && hex.bytes().all(|byte| byte.is_ascii_hexdigit());
    exact
        .then(|| u128::from_str_radix(hex, 16).ok())
        .flatten()
        .map(Ipv6Addr::from)
}

// iroh-relay 1.5.0 cannot connect to a relay whose URL holds an IPv6 address. Its client
// takes the TLS server name from `Url::host_str`, which gives `[::1]` with the brackets,
// and `rustls::pki_types::ServerName::try_from` refuses that text, so the connection ends
// with `ConnectError::InvalidTlsServername` (iroh-relay, src/client/tls.rs,
// `tls_servername`). Until that is fixed, the URL of an IPv6 relay address holds a name
// under `.invalid` that carries the address, and `Names` gives the address back from
// memory. An IPv4 address stays in the URL as it is.
// The bug is https://github.com/n0-computer/iroh/issues/4792. Remove the names when it is fixed.
pub(crate) fn url_of(address: SocketAddr) -> Option<RelayUrl> {
    let url = match address {
        SocketAddr::V4(address) => format!("https://{address}"),
        SocketAddr::V6(address) => format!("https://{}:{}", name_of(*address.ip()), address.port()),
    };
    url.parse().ok()
}

pub(crate) fn shown(url: &RelayUrl) -> String {
    let named = url.host_str().and_then(ip_of);
    match (named, url.port()) {
        (Some(ip), Some(port)) => format!("https://[{ip}]:{port}/"),
        (Some(ip), None) => format!("https://[{ip}]/"),
        (None, _) => url.to_string(),
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Names {
    answered: Arc<AtomicUsize>,
    refused: Arc<AtomicUsize>,
}

impl Names {
    pub(crate) fn resolver(&self) -> DnsResolver {
        DnsResolver::custom(self.clone())
    }

    #[cfg(test)]
    pub(crate) fn answered(&self) -> usize {
        self.answered.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn refused(&self) -> usize {
        self.refused.load(Ordering::SeqCst)
    }

    fn count(&self, host: &str) -> Option<Ipv6Addr> {
        let ip = ip_of(host);
        let counter = match ip {
            Some(_) => &self.answered,
            None => &self.refused,
        };
        counter.fetch_add(1, Ordering::SeqCst);
        ip
    }
}

fn ready<T: Send + 'static>(
    items: impl Iterator<Item = T> + Send + 'static,
) -> BoxFuture<Result<BoxIter<T>, DnsError>> {
    let items: BoxIter<T> = Box::new(items);
    Box::pin(std::future::ready(Ok(items)))
}

impl Resolver for Names {
    fn lookup_ipv4(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv4Addr>, DnsError>> {
        self.count(&host);
        ready(std::iter::empty())
    }

    fn lookup_ipv6(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv6Addr>, DnsError>> {
        ready(self.count(&host).into_iter())
    }

    fn lookup_txt(&self, host: String) -> BoxFuture<Result<BoxIter<TxtRecordData>, DnsError>> {
        self.count(&host);
        ready(std::iter::empty())
    }

    fn clear_cache(&self) {}

    fn reset(&self) -> Box<dyn Resolver> {
        Box::new(self.clone())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv6Addr, SocketAddr};

    use iroh::dns::Resolver;

    use super::{Names, ip_of, name_of, shown, url_of};

    #[test]
    fn the_name_of_an_ipv6_address_is_under_invalid_and_gives_the_exact_address_back() {
        let ip: Ipv6Addr = "2001:db8:1:2::7".parse().unwrap();
        let name = name_of(ip);
        assert_eq!(
            name,
            "v6-20010db8000100020000000000000007.relay.thenet.invalid"
        );
        assert_eq!(ip_of(&name), Some(ip));
        assert_eq!(ip_of(&format!("{name}.")), Some(ip));
        assert_eq!(ip_of(&name.to_uppercase()), Some(ip));
        assert_eq!(
            ip_of(&name_of(Ipv6Addr::LOCALHOST)),
            Some(Ipv6Addr::LOCALHOST)
        );

        for other in [
            "relay.example",
            "example.invalid",
            "relay.thenet.invalid",
            "v6-.relay.thenet.invalid",
            "v6-20010db800010002000000000000000.relay.thenet.invalid",
            "v6-20010db80001000200000000000000070.relay.thenet.invalid",
            "v6-+0010db8000100020000000000000007.relay.thenet.invalid",
            "v6-20010db8000100020000000000000007.relay.thenet.invalid.example",
            "x.v6-20010db8000100020000000000000007.relay.thenet.invalid",
            "v6-20010db8000100020000000000000007.relay.thenet.example",
            "dns.iroh.link",
            "::1",
            "",
        ] {
            assert_eq!(ip_of(other), None, "{other}");
        }
    }

    #[test]
    fn only_an_ipv6_address_gets_a_name_in_its_url() {
        let v4: SocketAddr = "203.0.113.7:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::7]:7842".parse().unwrap();

        let plain = url_of(v4).unwrap();
        assert_eq!(plain.to_string(), "https://203.0.113.7/");
        assert_eq!(shown(&plain), "https://203.0.113.7/");
        let named = url_of(v6).unwrap();
        assert_eq!(
            named.to_string(),
            "https://v6-20010db8000000000000000000000007.relay.thenet.invalid:7842/"
        );
        assert_eq!(shown(&named), "https://[2001:db8::7]:7842/");
        assert_ne!(url_of("[2001:db8::8]:7842".parse().unwrap()), Some(named));
    }

    #[tokio::test]
    async fn the_resolver_answers_only_its_own_names_and_only_from_memory() {
        let names = Names::default();
        let ip: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let own = super::name_of(ip);

        let v6: Vec<Ipv6Addr> = names.lookup_ipv6(own.clone()).await.unwrap().collect();
        assert_eq!(v6, [ip]);
        assert_eq!(names.lookup_ipv4(own.clone()).await.unwrap().count(), 0);
        assert_eq!(names.lookup_txt(own).await.unwrap().count(), 0);
        assert_eq!((names.answered(), names.refused()), (3, 0));

        for other in [
            "relay.example",
            "dns.iroh.link",
            "localhost",
            "example.invalid",
        ] {
            assert_eq!(
                names.lookup_ipv4(other.to_string()).await.unwrap().count(),
                0
            );
            assert_eq!(
                names.lookup_ipv6(other.to_string()).await.unwrap().count(),
                0
            );
            assert_eq!(
                names.lookup_txt(other.to_string()).await.unwrap().count(),
                0
            );
        }
        assert_eq!((names.answered(), names.refused()), (3, 12));
    }
}
