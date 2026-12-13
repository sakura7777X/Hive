//! Mutual TLS between agents on the road, using raw public keys (RFC 7250) instead of
//! certificates: each side presents its Ed25519 device key directly.
//!
//! - The **client** pins the server: the expected key for the server's virtual IP comes
//!   from the roster (`PinStore`). Anything else is rejected during the handshake.
//! - The **server** accepts any Ed25519 key in the handshake, then the request layer
//!   requires the letter's sender key (from its badge chain) to equal that TLS key.
//! - TLS 1.3 only. The ring provider only (no aws-lc).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use hive_crypto::DeviceKey;
use hive_proto::keys::PublicKey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key,
};
use rustls::pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};

const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The process-wide crypto provider (ring). Call once early; repeated calls are harmless.
// `ring` is used on purpose (no cmake/nasm toolchain needed on Windows). rustls marks it
// deprecated only because it lacks post-quantum key exchange; revisit with aws-lc-rs later.
#[allow(deprecated)]
pub fn install_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// SubjectPublicKeyInfo DER for an Ed25519 key.
pub fn ed25519_spki(public: &[u8; 32]) -> Vec<u8> {
    let mut v = ED25519_SPKI_PREFIX.to_vec();
    v.extend_from_slice(public);
    v
}

/// The Ed25519 key inside an SPKI, if it is exactly an Ed25519 SPKI.
pub fn key_from_spki(spki: &[u8]) -> Option<PublicKey> {
    if spki.len() == 44 && spki[..12] == ED25519_SPKI_PREFIX {
        let mut k = [0u8; 32];
        k.copy_from_slice(&spki[12..]);
        Some(PublicKey::Ed25519(k))
    } else {
        None
    }
}

/// PKCS#8 v2 (RFC 8410) encoding of an Ed25519 key, as ring expects.
fn ed25519_pkcs8(seed: &[u8; 32], public: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![
        0x30, 0x53, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    v.extend_from_slice(seed);
    v.extend_from_slice(&[0xa1, 0x23, 0x03, 0x21, 0x00]);
    v.extend_from_slice(public);
    v
}

fn certified_key(key: &DeviceKey) -> anyhow::Result<Arc<CertifiedKey>> {
    let PublicKey::Ed25519(public) = key.public() else {
        anyhow::bail!("device keys are Ed25519");
    };
    let seed = key.expose_seed();
    let mut der = ed25519_pkcs8(&seed, &public);
    let signing =
        rustls::crypto::ring::sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(der.as_slice()))
            .map_err(|e| anyhow::anyhow!("tls key: {e}"))?;
    zeroize::Zeroize::zeroize(&mut der);
    let spki = CertificateDer::from(ed25519_spki(&public));
    Ok(Arc::new(CertifiedKey::new(vec![spki], signing)))
}

fn verify13(
    algs: &WebPkiSupportedAlgorithms,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    if key_from_spki(cert.as_ref()).is_none() {
        return Err(Error::General("peer key is not Ed25519".into()));
    }
    verify_tls13_signature_with_raw_key(
        message,
        &SubjectPublicKeyInfoDer::from(cert.as_ref()),
        dss,
        algs,
    )
}

/// Expected server keys by road address.
#[derive(Debug, Default)]
pub struct PinStore {
    by_ip: RwLock<HashMap<IpAddr, PublicKey>>,
}

impl PinStore {
    pub fn set(&self, ip: IpAddr, key: PublicKey) {
        if let Ok(mut m) = self.by_ip.write() {
            m.insert(ip, key);
        }
    }

    pub fn replace_all(&self, entries: impl IntoIterator<Item = (IpAddr, PublicKey)>) {
        if let Ok(mut m) = self.by_ip.write() {
            m.clear();
            m.extend(entries);
        }
    }

    pub fn get(&self, ip: &IpAddr) -> Option<PublicKey> {
        self.by_ip.read().ok().and_then(|m| m.get(ip).cloned())
    }
}

#[derive(Debug)]
struct PinnedServer {
    pins: Arc<PinStore>,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let ServerName::IpAddress(ip) = server_name else {
            return Err(Error::General("peers are addressed by road IP".into()));
        };
        let ip: IpAddr = (*ip).into();
        let expected = self
            .pins
            .get(&ip)
            .ok_or_else(|| Error::General(format!("no pinned key for {ip}")))?;
        let presented = key_from_spki(end_entity.as_ref())
            .ok_or_else(|| Error::General("peer key is not Ed25519".into()))?;
        if presented == expected {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::General(format!("unexpected key at {ip}")))
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify13(&self.algs, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct AnyPeerKey {
    algs: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for AnyPeerKey {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        // Identity is checked per request against the letter's badge chain.
        key_from_spki(end_entity.as_ref())
            .map(|_| ClientCertVerified::assertion())
            .ok_or_else(|| Error::General("peer key is not Ed25519".into()))
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify13(&self.algs, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// TLS config for the peer API server (client keys required).
pub fn server_config(key: &DeviceKey) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let p = provider();
    let algs = p.signature_verification_algorithms;
    let mut cfg = rustls::ServerConfig::builder_with_provider(p)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(AnyPeerKey { algs }))
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(certified_key(key)?),
        ));
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// TLS config for calling other agents (server keys pinned via `pins`).
pub fn client_config(key: &DeviceKey, pins: Arc<PinStore>) -> anyhow::Result<rustls::ClientConfig> {
    let p = provider();
    let algs = p.signature_verification_algorithms;
    let mut cfg = rustls::ClientConfig::builder_with_provider(p)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServer { pins, algs }))
        .with_client_cert_resolver(Arc::new(
            rustls::client::AlwaysResolvesClientRawPublicKeys::new(certified_key(key)?),
        ));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// The client key a TLS connection presented (server side, after the handshake).
pub fn peer_key(conn: &rustls::ServerConnection) -> Option<PublicKey> {
    conn.peer_certificates()
        .and_then(|c| c.first())
        .and_then(|c| key_from_spki(c.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn spki_roundtrip() {
        let k = PublicKey::Ed25519([7; 32]);
        let PublicKey::Ed25519(raw) = &k else {
            unreachable!()
        };
        assert_eq!(key_from_spki(&ed25519_spki(raw)), Some(k));
        assert_eq!(key_from_spki(&[0u8; 44]), None);
    }

    /// Full handshake over a local socket: pinned server key works, wrong pin fails,
    /// and the server sees the client's key.
    #[tokio::test]
    async fn mutual_raw_key_handshake() {
        install_provider();
        let server_key = DeviceKey::generate();
        let client_key = DeviceKey::generate();
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config(&server_key).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_client = client_key.public();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let seen = peer_key(tls.get_ref().1).unwrap();
                    assert_eq!(seen, expected_client);
                    let mut b = [0u8; 4];
                    tls.read_exact(&mut b).await.unwrap();
                    tls.write_all(b"pong").await.unwrap();
                    tls.flush().await.unwrap();
                }
            }
        });

        // correct pin
        let pins = Arc::new(PinStore::default());
        pins.set(addr.ip(), server_key.public());
        let connector =
            tokio_rustls::TlsConnector::from(Arc::new(client_config(&client_key, pins).unwrap()));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::IpAddress(addr.ip().into()), tcp)
            .await
            .unwrap();
        tls.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        tls.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"pong");

        // wrong pin
        let pins = Arc::new(PinStore::default());
        pins.set(addr.ip(), DeviceKey::generate().public());
        let connector =
            tokio_rustls::TlsConnector::from(Arc::new(client_config(&client_key, pins).unwrap()));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert!(
            connector
                .connect(ServerName::IpAddress(addr.ip().into()), tcp)
                .await
                .is_err()
        );
        server.await.unwrap();
    }
}
