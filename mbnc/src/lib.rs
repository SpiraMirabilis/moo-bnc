//! mbnc — a bouncer for MUDs, MOOs and other M*s.

pub mod acme;
pub mod backlog;
pub mod certinfo;
pub mod client;
pub mod config;
pub mod doctor;
pub mod door;
pub mod net;
pub mod registry;
pub mod service;
pub mod session;
pub mod setup;
pub mod tailscale;
pub mod telnet;
pub mod tlscmd;
pub mod tui;

use anyhow::{Context, Result};
use config::{Config, TlsSource};
use registry::Registry;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// How often certificate files are checked for changes.
const CERT_CHECK_INTERVAL: Duration = Duration::from_secs(60);
/// How often `tailscale cert` is re-run (it only renews when needed).
const TAILSCALE_RENEW_INTERVAL: Duration = Duration::from_secs(24 * 3600);

/// Bind the configured addresses and serve until SIGINT/SIGTERM.
pub async fn run(cfg: Config) -> Result<()> {
    run_until(cfg, shutdown_signal()).await
}

/// Bind the configured addresses and serve until `shutdown` resolves.
pub async fn run_until(cfg: Config, shutdown: impl Future<Output = ()>) -> Result<()> {
    tokio::pin!(shutdown);
    let main = tokio::select! {
        l = bind_when_available(&cfg.listen) => l?,
        _ = &mut shutdown => return Ok(()),
    };
    let door = match &cfg.telnet {
        Some(t) => Some(tokio::select! {
            l = bind_when_available(&t.listen) => l?,
            _ = &mut shutdown => return Ok(()),
        }),
        None => None,
    };
    serve_with(main, door, cfg, shutdown).await
}

/// Bind `addr`, waiting while the address doesn't exist yet. That happens
/// when listening on a Tailscale or VPN address at boot, before the
/// interface is up.
async fn bind_when_available(addr: &str) -> Result<TcpListener> {
    let mut warned = false;
    loop {
        match TcpListener::bind(addr).await {
            Ok(l) => {
                if warned {
                    info!(%addr, "address is available now");
                }
                return Ok(l);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {
                if !warned {
                    warn!(%addr, "address not available yet (is the network or Tailscale up?); waiting for it");
                    warned = true;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                return Err(e)
                    .with_context(|| format!("binding {addr}: the port is in use (is mbnc already running?)"));
            }
            Err(e) => return Err(e).with_context(|| format!("binding {addr}")),
        }
    }
}

/// Serve on an already-bound listener until `shutdown` resolves.
pub async fn serve(listener: TcpListener, cfg: Config, shutdown: impl Future<Output = ()>) -> Result<()> {
    serve_with(listener, None, cfg, shutdown).await
}

#[derive(Clone, Copy)]
enum Kind {
    Framed,
    Door,
}

/// Serve the framed protocol on `listener`, and the telnet door on `door`
/// if given, until `shutdown` resolves.
pub async fn serve_with(
    listener: TcpListener,
    door: Option<TcpListener>,
    cfg: Config,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let cfg = Arc::new(cfg);
    let acceptor = match &cfg.tls {
        Some(t) => {
            match t.source {
                TlsSource::Tailscale => fetch_tailscale_cert(&t.cert, &t.key).await?,
                TlsSource::SelfSigned => {
                    if net::ensure_self_signed(&t.cert, &t.key, &self_signed_names(&cfg))? {
                        info!(cert = %t.cert.display(), "generated a self-signed certificate");
                    }
                }
                TlsSource::LetsEncrypt => {
                    let domain = t.domain.clone().unwrap_or_default();
                    if net::ensure_self_signed(&t.cert, &t.key, &[domain])? {
                        warn!("serving a temporary self-signed certificate until Let's Encrypt issues one");
                    }
                }
                TlsSource::Files => {}
            }
            let certs = net::CertReloader::load(&t.cert, &t.key)?;
            info!(fingerprint = %certs.fingerprint(), "TLS certificate");
            tokio::spawn(watch_cert(certs.clone(), t.source));
            if t.source == TlsSource::LetsEncrypt {
                let c = certs.clone();
                tokio::spawn(acme::keep_current(t.clone(), move || match c.reload_if_changed() {
                    Ok(_) => info!(fingerprint = %c.fingerprint(), "now serving the new certificate"),
                    Err(e) => warn!("loading the new certificate: {e:#}"),
                }));
            }
            Some(net::acceptor_for(certs)?)
        }
        None => {
            warn!("TLS disabled: client connections are unencrypted");
            None
        }
    };
    let door_acceptor = if cfg.telnet_tls() { acceptor.clone() } else { None };
    let reg = Registry::load(cfg.clone())?;
    info!(addr = %listener.local_addr()?, tls = acceptor.is_some(), "listening");
    if let Some(d) = &door {
        info!(addr = %d.local_addr()?, tls = door_acceptor.is_some(), "telnet door listening");
    }

    tokio::pin!(shutdown);
    loop {
        let (r, kind) = tokio::select! {
            r = listener.accept() => (r, Kind::Framed),
            r = accept_opt(&door) => (r, Kind::Door),
            _ = &mut shutdown => break,
        };
        let (tcp, peer) = match r {
            Ok(x) => x,
            Err(e) => {
                warn!("accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        net::tune_socket(&tcp);
        let acc = match kind {
            Kind::Framed => acceptor.clone(),
            Kind::Door => door_acceptor.clone(),
        };
        tokio::spawn(accept(tcp, peer, kind, acc, reg.clone(), cfg.clone()));
    }

    info!("shutting down; flushing backlogs");
    let mut flushes = tokio::task::JoinSet::new();
    for h in reg.all() {
        flushes.spawn(async move { h.shutdown().await });
    }
    if tokio::time::timeout(Duration::from_secs(10), flushes.join_all()).await.is_err() {
        warn!("some sessions did not flush in time");
    }
    Ok(())
}

async fn accept_opt(l: &Option<TcpListener>) -> std::io::Result<(TcpStream, SocketAddr)> {
    match l {
        Some(l) => l.accept().await,
        None => std::future::pending().await,
    }
}

async fn accept(
    tcp: TcpStream,
    peer: SocketAddr,
    kind: Kind,
    acceptor: Option<tokio_rustls::TlsAcceptor>,
    reg: Arc<Registry>,
    cfg: Arc<Config>,
) {
    let Some(acc) = acceptor else {
        return match kind {
            Kind::Framed => client::handle(tcp, peer, reg, cfg).await,
            Kind::Door => door::handle(tcp, peer, reg, cfg).await,
        };
    };
    match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(tcp)).await {
        Ok(Ok(tls)) => match kind {
            Kind::Framed => client::handle(tls, peer, reg, cfg).await,
            Kind::Door => door::handle(tls, peer, reg, cfg).await,
        },
        Ok(Err(e)) => info!(%peer, "TLS handshake failed: {e}"),
        Err(_) => info!(%peer, "TLS handshake timed out"),
    }
}

/// Names for a self-signed certificate: this machine's host name and the
/// listen addresses.
pub fn self_signed_names(cfg: &Config) -> Vec<String> {
    let mut v: Vec<String> = net::hostname().into_iter().collect();
    let mut listens = vec![cfg.listen.as_str()];
    listens.extend(cfg.telnet.as_ref().map(|t| t.listen.as_str()));
    for l in listens {
        let host = l.rsplit_once(':').map(|(h, _)| h.trim_matches(['[', ']'])).unwrap_or(l);
        if !host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_unspecified()) && !v.iter().any(|x| x == host) {
            v.push(host.to_string());
        }
    }
    v
}

/// Fetch the Tailscale certificate. If that fails but an earlier copy
/// exists, carry on with it: it may well still be valid.
async fn fetch_tailscale_cert(cert: &std::path::Path, key: &std::path::Path) -> Result<()> {
    let (c, k) = (cert.to_path_buf(), key.to_path_buf());
    match tokio::task::spawn_blocking(move || tailscale::fetch_cert(&c, &k)).await? {
        Ok(name) => {
            info!(%name, "fetched Tailscale certificate");
            Ok(())
        }
        Err(e) if cert.exists() && key.exists() => {
            warn!("could not renew the Tailscale certificate, using the existing one: {e:#}");
            Ok(())
        }
        Err(e) => Err(e.context("getting a TLS certificate from Tailscale")),
    }
}

/// Pick up renewed certificates, and renew Tailscale's ourselves.
async fn watch_cert(certs: Arc<net::CertReloader>, source: TlsSource) {
    let mut next_renew = tokio::time::Instant::now() + TAILSCALE_RENEW_INTERVAL;
    loop {
        tokio::time::sleep(CERT_CHECK_INTERVAL).await;
        if source == TlsSource::Tailscale && tokio::time::Instant::now() >= next_renew {
            next_renew += TAILSCALE_RENEW_INTERVAL;
            let (c, k) = (certs.cert_path().to_path_buf(), certs.key_path().to_path_buf());
            match tokio::task::spawn_blocking(move || tailscale::fetch_cert(&c, &k)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => warn!("renewing the Tailscale certificate: {e:#}"),
                Err(e) => warn!("renewing the Tailscale certificate: {e}"),
            }
        }
        match certs.reload_if_changed() {
            Ok(true) => info!(cert = %certs.cert_path().display(), "loaded renewed TLS certificate"),
            Ok(false) => {}
            Err(e) => warn!("TLS certificate changed but could not be loaded (keeping the old one): {e:#}"),
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
