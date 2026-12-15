use std::{
    io,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    sync::{Arc, RwLock},
    time::Duration,
};

use rustls::{
    ClientConfig, DigitallySignedStruct, ServerConfig, ServerConnection, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    version::{TLS12, TLS13},
};

use super::{
    NOT_ED25519, NOT_LISTED, OTHER_SCHEME, Pinned, TLS_1_2, Trusted, answers, answers_to, client,
    handshake,
};
use crate::relay::testing::{
    ed25519_cert, ed25519_key, provider, relay_key, relay_tls, self_signed, server_config,
};

const LIMIT: Duration = Duration::from_secs(5);

fn serve(config: ServerConfig) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let config = Arc::new(config);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let _ = stream.set_read_timeout(Some(LIMIT));
            let Ok(mut tls) = ServerConnection::new(config.clone()) else {
                break;
            };
            while tls.is_handshaking() {
                if tls.complete_io(&mut stream).is_err() {
                    break;
                }
            }
            let _ = tls.complete_io(&mut stream);
        }
    });
    address
}

#[derive(Debug)]
struct Loose(Pinned);

impl ServerCertVerifier for Loose {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ]
    }
}

fn pinned(seed: u8) -> Pinned {
    Pinned::new(Trusted::One(relay_key(seed)), provider())
}

fn loose(seed: u8) -> ClientConfig {
    ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Loose(pinned(seed))))
        .with_no_client_auth()
}

fn reason(result: io::Result<()>) -> String {
    let error = result.unwrap_err();
    match error.get_ref() {
        Some(inner) => format!("{inner:?}"),
        None => format!("{error:?}"),
    }
}

fn p256() -> (rcgen::KeyPair, PrivateKeyDer<'static>) {
    let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(pair.serialize_der()));
    (pair, key)
}

#[test]
fn a_relay_that_holds_its_key_answers_and_any_other_key_is_refused() {
    let address = serve(relay_tls(7));

    assert!(answers(address, relay_key(7), LIMIT));
    assert!(!answers(address, relay_key(8), LIMIT));
    let refused = reason(handshake(address, client(pinned(8)).unwrap(), LIMIT));
    assert!(refused.contains(NOT_LISTED), "{refused}");

    let listed = Arc::new(RwLock::new(vec![relay_key(8), relay_key(7)]));
    let of_the_list = |listed: &Arc<RwLock<Vec<_>>>| {
        let verifier = Pinned::new(Trusted::Listed(listed.clone(), Arc::from([])), provider());
        handshake(address, client(verifier).unwrap(), LIMIT)
    };
    of_the_list(&listed).unwrap();
    listed.write().unwrap().retain(|key| *key != relay_key(7));
    let removed = reason(of_the_list(&listed));
    assert!(removed.contains(NOT_LISTED), "{removed}");
}

#[test]
fn a_server_with_the_certificate_of_a_relay_and_without_its_key_is_refused() {
    let stolen = server_config(ed25519_cert(7), ed25519_key(8), &[&TLS13]);
    let address = serve(stolen);

    assert!(!answers(address, relay_key(7), LIMIT));
    let refused = reason(handshake(address, client(pinned(7)).unwrap(), LIMIT));
    assert!(refused.contains("BadSignature"), "{refused}");
    let refused = reason(handshake(address, loose(7), LIMIT));
    assert!(refused.contains("BadSignature"), "{refused}");
}

#[test]
fn a_relay_known_by_the_hash_of_its_key_answers_only_with_that_key_and_its_signature() {
    use crate::invite::pin_of;

    let by_pin = |seed: u8| Pinned::new(Trusted::Pinned(pin_of(&relay_key(seed))), provider());
    let address = serve(relay_tls(7));

    handshake(address, client(by_pin(7)).unwrap(), LIMIT).unwrap();
    assert!(answers_to(
        address,
        Trusted::Pinned(pin_of(&relay_key(7))),
        LIMIT
    ));
    assert!(!answers_to(
        address,
        Trusted::Pinned(pin_of(&relay_key(8))),
        LIMIT
    ));
    let refused = reason(handshake(address, client(by_pin(8)).unwrap(), LIMIT));
    assert!(refused.contains(NOT_LISTED), "{refused}");
    assert_ne!(pin_of(&relay_key(7)), pin_of(&relay_key(8)));
    assert_ne!(pin_of(&relay_key(7))[..], relay_key(7).as_bytes()[..16]);

    let stolen = serve(server_config(ed25519_cert(7), ed25519_key(8), &[&TLS13]));
    let refused = reason(handshake(stolen, client(by_pin(7)).unwrap(), LIMIT));
    assert!(refused.contains("BadSignature"), "{refused}");

    let none = Arc::new(RwLock::new(Vec::new()));
    let pins: Arc<[_]> = Arc::from([pin_of(&relay_key(7))]);
    let guest =
        |pins: &Arc<[_]>| Pinned::new(Trusted::Listed(none.clone(), pins.clone()), provider());
    handshake(address, client(guest(&pins)).unwrap(), LIMIT).unwrap();
    let other: Arc<[_]> = Arc::from([pin_of(&relay_key(8))]);
    let refused = reason(handshake(address, client(guest(&other)).unwrap(), LIMIT));
    assert!(refused.contains(NOT_LISTED), "{refused}");
}

#[test]
fn a_listed_key_with_another_signature_algorithm_is_refused() {
    let (_, other) = p256();
    let address = serve(server_config(ed25519_cert(7), other, &[&TLS13]));

    assert!(!answers(address, relay_key(7), LIMIT));
    let refused = reason(handshake(address, loose(7), LIMIT));
    assert!(refused.contains(OTHER_SCHEME), "{refused}");
}

#[test]
fn tls_1_2_is_refused() {
    let address = serve(server_config(ed25519_cert(7), ed25519_key(7), &[&TLS12]));

    assert!(!answers(address, relay_key(7), LIMIT));
    let only_1_3 = reason(handshake(address, client(pinned(7)).unwrap(), LIMIT));
    assert!(!only_1_3.contains(TLS_1_2), "{only_1_3}");
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pinned(7)))
        .with_no_client_auth();
    let refused = reason(handshake(address, config, LIMIT));
    assert!(refused.contains(TLS_1_2), "{refused}");
}

#[test]
fn a_key_that_is_not_ed25519_is_refused() {
    let (pair, key) = p256();
    let address = serve(server_config(self_signed(&pair), key, &[&TLS13]));

    assert!(!answers(address, relay_key(7), LIMIT));
    let refused = reason(handshake(address, loose(7), LIMIT));
    assert!(refused.contains(NOT_ED25519), "{refused}");
}

#[test]
fn a_host_that_does_not_answer_is_not_a_relay() {
    let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let closed = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap()
    };
    let started = std::time::Instant::now();

    assert!(!answers(closed, relay_key(7), LIMIT));
    assert!(!answers(
        silent.local_addr().unwrap(),
        relay_key(7),
        Duration::from_millis(300)
    ));
    assert!(started.elapsed() < Duration::from_secs(3));
}
