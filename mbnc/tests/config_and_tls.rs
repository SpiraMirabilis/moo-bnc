//! Config loading/validation and TLS certificate hot reload.

use mbnc::config::{Config, TlsSource};
use mbnc::net::CertReloader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// A valid argon2 PHC string (the password doesn't matter here).
const HASH: &str = "$argon2id$v=19$m=1024,t=1,p=1$dGVzdC1zYWx0LTEyMzQ1Ng$y0n6Grzx2Yw2rG5tCIXCuqTKPu0nEwbrCs3dnbCXcd8";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data").join(name)
}

fn load(dir: &Path, body: &str) -> anyhow::Result<Config> {
    let p = dir.join("mbnc.toml");
    std::fs::write(&p, format!("password_hash = \"{HASH}\"\n{body}")).unwrap();
    Config::load(&p)
}

#[test]
fn plaintext_rules() {
    let d = tempfile::tempdir().unwrap();
    // Loopback-only listeners don't need TLS or allow_plaintext.
    load(d.path(), "listen = \"127.0.0.1:7777\"\n[telnet]\nlisten = \"127.0.0.1:7778\"\n").unwrap();
    // Anything else does.
    let e = load(d.path(), "listen = \"0.0.0.0:7777\"\n").unwrap_err();
    assert!(format!("{e:#}").contains("allow_plaintext"), "{e:#}");
    let e = load(d.path(), "listen = \"127.0.0.1:7777\"\n[telnet]\nlisten = \"0.0.0.0:7778\"\n").unwrap_err();
    assert!(format!("{e:#}").contains("telnet door"), "{e:#}");
    // Explicitly allowed.
    let c = load(d.path(), "listen = \"0.0.0.0:7777\"\nallow_plaintext = true\n[telnet]\nlisten = \"0.0.0.0:7778\"\n")
        .unwrap();
    assert!(!c.telnet_tls());
    assert_eq!(c.telnet.unwrap().command_prefix, "/mbnc");
}

#[test]
fn tls_sources() {
    let d = tempfile::tempdir().unwrap();
    // Files: paths are relative to the config, and required.
    let c = load(d.path(), "listen = \"0.0.0.0:7777\"\n[tls]\ncert = \"c.pem\"\nkey = \"k.pem\"\n").unwrap();
    let t = c.tls.as_ref().unwrap();
    assert_eq!(t.source, TlsSource::Files);
    assert_eq!(t.cert, d.path().join("c.pem"));
    let e = load(d.path(), "listen = \"0.0.0.0:7777\"\n[tls]\n").unwrap_err();
    assert!(format!("{e:#}").contains("needs `cert` and `key`"), "{e:#}");
    // Tailscale: files default to data_dir/tls.
    let c = load(
        d.path(),
        "listen = \"0.0.0.0:7777\"\n[tls]\nsource = \"tailscale\"\n[telnet]\nlisten = \"0.0.0.0:7778\"\n",
    )
    .unwrap();
    let t = c.tls.as_ref().unwrap();
    assert_eq!(t.source, TlsSource::Tailscale);
    assert_eq!(t.cert, d.path().join("data/tls/tailscale.crt"));
    assert_eq!(t.key, d.path().join("data/tls/tailscale.key"));
    // The door inherits TLS.
    assert!(c.telnet_tls());
}

#[test]
fn letsencrypt_config() {
    let d = tempfile::tempdir().unwrap();
    let base = "listen = \"0.0.0.0:7777\"\n[tls]\nsource = \"letsencrypt\"\n";
    let err = |extra: &str| format!("{:#}", load(d.path(), &format!("{base}{extra}")).unwrap_err());
    assert!(err("").contains("needs `domain`"));
    assert!(err("domain = \"1.2.3.4\"\naccept_terms = true\n").contains("public domain name"));
    assert!(err("domain = \"bnc.example.com\"\n").contains("accept_terms = true"));

    let c = load(d.path(), &format!("{base}domain = \"bnc.example.com\"\naccept_terms = true\n")).unwrap();
    let t = c.tls.unwrap();
    assert_eq!(t.source, TlsSource::LetsEncrypt);
    assert_eq!(t.cert, d.path().join("data/tls/letsencrypt.crt"));
    assert_eq!(t.key, d.path().join("data/tls/letsencrypt.key"));
    assert_eq!(t.acme_listen, "0.0.0.0:80");
    assert!(!t.staging && t.acme_webroot.is_none());

    // Staging and other CAs keep their own files; the webroot is resolved.
    let c = load(
        d.path(),
        &format!("{base}domain = \"bnc.example.com\"\naccept_terms = true\nstaging = true\nacme_webroot = \"www\"\n"),
    )
    .unwrap();
    let t = c.tls.unwrap();
    assert_eq!(t.cert, d.path().join("data/tls/letsencrypt-staging.crt"));
    assert_eq!(t.acme_webroot, Some(d.path().join("www")));
    let c = load(
        d.path(),
        &format!("{base}domain = \"bnc.example.com\"\naccept_terms = true\nacme_directory = \"https://ca/dir\"\n"),
    )
    .unwrap();
    assert_eq!(c.tls.unwrap().cert, d.path().join("data/tls/acme.crt"));
}

#[test]
fn locate_prefers_explicit() {
    let p = PathBuf::from("/nonexistent/x.toml");
    assert_eq!(mbnc::config::locate(Some(&p)).unwrap(), p);
}

/// Fingerprint of the leaf certificate the server presents.
async fn presented(port: u16) -> Vec<u8> {
    let cfg = mbnc::net::client_tls_config(false).unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.unwrap();
    let cert = tls.get_ref().1.peer_certificates().unwrap()[0].to_vec();
    let _ = tls.write_all(b"").await;
    let mut b = [0u8; 1];
    let _ = tokio::time::timeout(Duration::from_millis(10), tls.read(&mut b)).await;
    cert
}

#[tokio::test]
async fn certificate_hot_reload() {
    let d = tempfile::tempdir().unwrap();
    let (cert, key) = (d.path().join("c.crt"), d.path().join("c.key"));
    std::fs::copy(fixture("test-a.crt"), &cert).unwrap();
    std::fs::copy(fixture("test-a.key"), &key).unwrap();

    let certs = CertReloader::load(&cert, &key).unwrap();
    let acceptor = mbnc::net::acceptor_for(certs.clone()).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut s) = acc.accept(tcp).await {
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let first = presented(port).await;
    assert!(!certs.reload_if_changed().unwrap(), "nothing changed yet");

    // Renewal: new files written in place (with a later mtime).
    tokio::time::sleep(Duration::from_millis(20)).await;
    std::fs::copy(fixture("test-b.crt"), &cert).unwrap();
    std::fs::copy(fixture("test-b.key"), &key).unwrap();
    let t = std::time::SystemTime::now() + Duration::from_secs(5);
    for p in [&cert, &key] {
        std::fs::File::options().write(true).open(p).unwrap().set_modified(t).unwrap();
    }
    assert!(certs.reload_if_changed().unwrap());
    let second = presented(port).await;
    assert_ne!(first, second, "new certificate served without a restart");

    // A broken renewal keeps the old certificate.
    std::fs::write(&key, "garbage").unwrap();
    std::fs::File::options().write(true).open(&key).unwrap().set_modified(t + Duration::from_secs(5)).unwrap();
    assert!(certs.reload_if_changed().is_err());
    assert_eq!(presented(port).await, second);
}

#[tokio::test]
async fn self_signed_and_pinning() {
    let d = tempfile::tempdir().unwrap();
    let c = load(d.path(), "listen = \"0.0.0.0:7777\"\n[tls]\nsource = \"self-signed\"\n").unwrap();
    let t = c.tls.as_ref().unwrap();
    assert_eq!(t.cert, d.path().join("data/tls/self-signed.crt"));
    let names = mbnc::self_signed_names(&c);
    assert!(mbnc::net::ensure_self_signed(&t.cert, &t.key, &names).unwrap());
    assert!(!mbnc::net::ensure_self_signed(&t.cert, &t.key, &names).unwrap(), "kept, not regenerated");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&t.key).unwrap().permissions().mode() & 0o777, 0o600);
    }

    let certs = CertReloader::load(&t.cert, &t.key).unwrap();
    let fp = certs.fingerprint();
    assert_eq!(fp, mbnc::net::file_fingerprint(&t.cert).unwrap());
    assert_eq!(fp.len(), 32 * 3 - 1);
    let acceptor = mbnc::net::acceptor_for(certs).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut s) = acc.accept(tcp).await {
                    let _ = s.write_all(b"hi").await;
                }
            });
        }
    });

    let connect = |cfg: rustls::ClientConfig| async move {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await
    };
    // The right pin (any case, with or without colons) is accepted...
    assert!(connect(mbnc::net::client_tls_config_pinned(&fp).unwrap()).await.is_ok());
    assert!(connect(mbnc::net::client_tls_config_pinned(&fp.replace(':', "").to_lowercase()).unwrap()).await.is_ok());
    // ...a wrong one isn't, and neither is ordinary verification.
    let wrong = format!("00{}", &fp[2..]);
    assert!(connect(mbnc::net::client_tls_config_pinned(&wrong).unwrap()).await.is_err());
    assert!(connect(mbnc::net::client_tls_config(true).unwrap()).await.is_err());
}
