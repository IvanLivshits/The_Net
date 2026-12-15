use std::{
    io,
    net::{SocketAddr, TcpStream},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use iroh::tls::CaTlsConfig;
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};

use super::RelayKey;
use crate::invite::{Pin, pin_of_bytes};

const ED25519_SPKI: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const NOT_A_CERTIFICATE: &str = "the relay did not show a certificate that can be read";
const NOT_ED25519: &str = "the key of the certificate of the relay is not an Ed25519 key";
const NOT_LISTED: &str = "the key of the certificate is not a relay key of this person";
const TLS_1_2: &str = "a relay is used only over TLS 1.3";
const OTHER_SCHEME: &str = "the relay did not sign the handshake with Ed25519";

#[derive(Debug, Clone)]
pub(crate) enum Trusted {
    One(RelayKey),
    Pinned(Pin),
    Listed(Arc<RwLock<Vec<RelayKey>>>, Arc<[Pin]>),
}

impl Trusted {
    fn holds(&self, key: &[u8; 32]) -> bool {
        match self {
            Self::One(one) => one.as_bytes() == key,
            Self::Pinned(pin) => pin_of_bytes(key) == *pin,
            Self::Listed(listed, pins) => {
                listed
                    .read()
                    .is_ok_and(|listed| listed.iter().any(|one| one.as_bytes() == key))
                    || (!pins.is_empty() && pins.contains(&pin_of_bytes(key)))
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct Pinned {
    trusted: Trusted,
    provider: Arc<CryptoProvider>,
}

impl Pinned {
    pub(crate) fn new(trusted: Trusted, provider: Arc<CryptoProvider>) -> Self {
        Self { trusted, provider }
    }
}

fn refused(reason: &'static str) -> rustls::Error {
    rustls::Error::General(reason.to_string())
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let cert =
            webpki::EndEntityCert::try_from(end_entity).map_err(|_| refused(NOT_A_CERTIFICATE))?;
        let spki = cert.subject_public_key_info();
        let spki: &[u8] = spki.as_ref();
        let key = spki
            .strip_prefix(&ED25519_SPKI)
            .and_then(|key| <[u8; 32]>::try_from(key).ok())
            .ok_or_else(|| refused(NOT_ED25519))?;
        if self.trusted.holds(&key) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(refused(NOT_LISTED))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(refused(TLS_1_2))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(refused(OTHER_SCHEME));
        }
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

pub(crate) fn trust(listed: Arc<RwLock<Vec<RelayKey>>>, pins: Arc<[Pin]>) -> CaTlsConfig {
    CaTlsConfig::custom_server_cert_verifier(Arc::new(move |provider| {
        Ok(Arc::new(Pinned::new(
            Trusted::Listed(listed.clone(), pins.clone()),
            provider,
        )))
    }))
}

fn client(verifier: Pinned) -> Result<ClientConfig, rustls::Error> {
    let provider = verifier.provider.clone();
    Ok(ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth())
}

#[cfg(test)]
pub(crate) fn answers(address: SocketAddr, key: RelayKey, limit: Duration) -> bool {
    answers_to(address, Trusted::One(key), limit)
}

pub(crate) fn answers_to(address: SocketAddr, trusted: Trusted, limit: Duration) -> bool {
    let provider = iroh::tls::default_provider();
    let Ok(config) = client(Pinned::new(trusted, provider)) else {
        return false;
    };
    handshake(address, config, limit).is_ok()
}

pub(crate) fn handshake(
    address: SocketAddr,
    config: ClientConfig,
    limit: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + limit;
    let left = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    };
    let mut stream = TcpStream::connect_timeout(&address, left()?)?;
    let name = ServerName::IpAddress(address.ip().into());
    let mut tls = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
    while tls.is_handshaking() {
        stream.set_read_timeout(Some(left()?))?;
        stream.set_write_timeout(Some(left()?))?;
        tls.complete_io(&mut stream)?;
    }
    tls.send_close_notify();
    let _ = tls.complete_io(&mut stream);
    Ok(())
}

#[cfg(test)]
mod tests;
