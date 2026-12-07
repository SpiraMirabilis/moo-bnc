//! TCP/TLS plumbing: upstream connector and client-side listener config.

use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}
pub type BoxStream = Box<dyn Stream>;

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Enable TCP keepalive so dead upstream/client links are noticed eventually.
pub fn tune_socket(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true);
    let ka = socket2::TcpKeepalive::new().with_time(Duration::from_secs(60)).with_interval(Duration::from_secs(20));
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    let ka = ka.with_retries(4);
    let _ = socket2::SockRef::from(tcp).set_tcp_keepalive(&ka);
}

/// Connect to an M*.
pub async fn connect_upstream(host: &str, port: u16, tls: bool, verify: bool) -> Result<BoxStream> {
    let tcp = TcpStream::connect((host, port)).await.with_context(|| format!("connecting to {host}:{port}"))?;
    tune_socket(&tcp);
    if !tls {
        return Ok(Box::new(tcp));
    }
    let name = ServerName::try_from(host.to_string()).context("invalid TLS server name")?;
    let stream = tokio_rustls::TlsConnector::from(Arc::new(client_tls_config(verify)?))
        .connect(name, tcp)
        .await
        .with_context(|| format!("TLS handshake with {host}:{port}"))?;
    Ok(Box::new(stream))
}

/// TLS client config using the webpki roots, or accepting any certificate.
pub fn client_tls_config(verify: bool) -> Result<rustls::ClientConfig> {
    let builder = rustls::ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions()?;
    Ok(if verify {
        let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder.dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(provider(), None))).with_no_client_auth()
    })
}

/// TLS client config that accepts exactly the certificate with this SHA-256
/// fingerprint (as printed by `mbnc info`), e.g. for a self-signed bouncer.
pub fn client_tls_config_pinned(fingerprint: &str) -> Result<rustls::ClientConfig> {
    let pin = normalize_fingerprint(fingerprint);
    anyhow::ensure!(pin.len() == 64, "a SHA-256 fingerprint has 64 hex digits");
    Ok(rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider(), Some(pin))))
        .with_no_client_auth())
}

fn normalize_fingerprint(f: &str) -> String {
    f.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_lowercase()
}

/// This machine's host name, if the `hostname` command knows it.
pub fn hostname() -> Option<String> {
    let out = std::process::Command::new("hostname").output().ok()?;
    let h = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !h.is_empty()).then_some(h)
}

/// SHA-256 of a DER certificate, as colon-separated upper-case hex.
pub fn fingerprint(cert_der: &[u8]) -> String {
    let sha256 = provider()
        .cipher_suites
        .iter()
        .filter_map(|s| match s {
            rustls::SupportedCipherSuite::Tls13(s) => Some(s.common.hash_provider),
            _ => None,
        })
        .find(|h| h.algorithm() == rustls::crypto::hash::HashAlgorithm::SHA256)
        .expect("ring provides SHA-256");
    let digest = sha256.hash(cert_der);
    digest.as_ref().iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// Fingerprint of the first certificate in a PEM file.
pub fn file_fingerprint(cert: &Path) -> Result<String> {
    let der = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("reading {}", cert.display()))?
        .next()
        .with_context(|| format!("no certificate in {}", cert.display()))?
        .with_context(|| format!("parsing {}", cert.display()))?;
    Ok(fingerprint(&der))
}

/// Create a self-signed certificate at `cert`/`key` unless both exist.
/// Returns true if one was generated.
pub fn ensure_self_signed(cert: &Path, key: &Path, names: &[String]) -> Result<bool> {
    if cert.exists() && key.exists() {
        return Ok(false);
    }
    let mut sans: Vec<String> = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
    for n in names {
        if !n.is_empty() && !sans.contains(n) {
            sans.push(n.clone());
        }
    }
    let mut params = rcgen::CertificateParams::new(sans).context("certificate names")?;
    params.distinguished_name.push(rcgen::DnType::CommonName, "mbnc");
    // rcgen's default validity runs to 4096; keep it simpler for clients.
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2124, 1, 1);
    let key_pair = rcgen::KeyPair::generate().context("generating a key")?;
    let c = params.self_signed(&key_pair).context("signing the certificate")?;
    for p in [cert, key] {
        if let Some(dir) = p.parent() {
            crate::registry::create_private_dir(dir)?;
        }
    }
    write_private(key, key_pair.serialize_pem().as_bytes())?;
    std::fs::write(cert, c.pem()).with_context(|| format!("writing {}", cert.display()))?;
    Ok(true)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path).with_context(|| format!("writing {}", path.display()))?;
    f.write_all(bytes)?;
    Ok(())
}

/// Build the TLS acceptor for client connections.
pub fn tls_acceptor(cert: &Path, key: &Path) -> Result<tokio_rustls::TlsAcceptor> {
    acceptor_for(CertReloader::load(cert, key)?)
}

/// Build a TLS acceptor that serves whatever certificate `certs` holds now.
pub fn acceptor_for(certs: Arc<CertReloader>) -> Result<tokio_rustls::TlsAcceptor> {
    let config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(certs);
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// The listener's certificate, re-read from disk when the files change, so
/// a renewed certificate (Tailscale, certbot, ...) is picked up without a
/// restart.
#[derive(Debug)]
pub struct CertReloader {
    cert: PathBuf,
    key: PathBuf,
    current: RwLock<(Arc<CertifiedKey>, Stamp)>,
}

type Stamp = (Option<SystemTime>, Option<SystemTime>);

impl CertReloader {
    pub fn load(cert: &Path, key: &Path) -> Result<Arc<CertReloader>> {
        let stamp = stamp(cert, key);
        let ck = load_certified_key(cert, key)?;
        Ok(Arc::new(CertReloader {
            cert: cert.to_path_buf(),
            key: key.to_path_buf(),
            current: RwLock::new((Arc::new(ck), stamp)),
        }))
    }

    /// Reload if either file's mtime changed. Returns true if a new
    /// certificate is now in use. On error the old certificate stays.
    pub fn reload_if_changed(&self) -> Result<bool> {
        let stamp = stamp(&self.cert, &self.key);
        if self.current.read().unwrap().1 == stamp {
            return Ok(false);
        }
        let ck = load_certified_key(&self.cert, &self.key)?;
        *self.current.write().unwrap() = (Arc::new(ck), stamp);
        Ok(true)
    }

    pub fn cert_path(&self) -> &Path {
        &self.cert
    }

    pub fn key_path(&self) -> &Path {
        &self.key
    }

    /// SHA-256 fingerprint of the certificate currently served.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.current.read().unwrap().0.cert[0])
    }
}

impl ResolvesServerCert for CertReloader {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().unwrap().0.clone())
    }
}

fn stamp(cert: &Path, key: &Path) -> Stamp {
    let m = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    (m(cert), m(key))
}

fn load_certified_key(cert: &Path, key: &Path) -> Result<CertifiedKey> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("reading {}", cert.display()))?
        .collect::<Result<_, _>>()
        .with_context(|| format!("parsing {}", cert.display()))?;
    anyhow::ensure!(!certs.is_empty(), "no certificates found in {}", cert.display());
    let key_der = PrivateKeyDer::from_pem_file(key).with_context(|| format!("reading {}", key.display()))?;
    let signing_key = provider()
        .key_provider
        .load_private_key(key_der)
        .with_context(|| format!("loading private key {}", key.display()))?;
    let ck = CertifiedKey::new(certs, signing_key);
    ck.keys_match().with_context(|| format!("{} does not match {}", key.display(), cert.display()))?;
    Ok(ck)
}

/// Accepts any certificate, or with a pin only the one with that SHA-256
/// fingerprint (lower-case hex, no colons). Without a pin it's used only
/// when a world sets `verify_cert: false` (lots of MUDs run self-signed
/// certs). Signatures are still checked, so the handshake is genuine — but
/// without a pin the peer's identity is not.
#[derive(Debug)]
struct NoVerify(Arc<CryptoProvider>, Option<String>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Some(pin) = &self.1 {
            if normalize_fingerprint(&fingerprint(end_entity)) != *pin {
                return Err(rustls::Error::General("certificate fingerprint does not match the pinned one".into()));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
