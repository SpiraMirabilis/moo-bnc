//! `mbnc doctor` (is everything set up right?) and `mbnc info` (how do I
//! connect?).

use crate::config::{self, Config, TlsSource};
use crate::{net, tailscale};
use anyhow::Result;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Default)]
struct Report {
    problems: usize,
}

impl Report {
    fn ok(&mut self, msg: impl AsRef<str>) {
        println!("  [ok] {}", msg.as_ref());
    }
    fn note(&mut self, msg: impl AsRef<str>) {
        println!("  [--] {}", msg.as_ref());
    }
    fn bad(&mut self, msg: impl AsRef<str>, fix: impl AsRef<str>) {
        self.problems += 1;
        println!("  [!!] {}", msg.as_ref());
        for l in fix.as_ref().lines() {
            println!("       {l}");
        }
    }
}

/// Run the checks. Returns false if anything needs fixing.
pub async fn doctor(explicit: Option<&Path>) -> Result<bool> {
    let mut r = Report::default();
    println!("Config");
    let path = match config::locate(explicit) {
        Ok(p) => p,
        Err(e) => {
            r.bad(format!("{e:#}"), "");
            return Ok(false);
        }
    };
    let cfg = match Config::load(&path) {
        Ok(c) => {
            r.ok(format!("{} loads, and the password hash is valid", path.display()));
            c
        }
        Err(e) => {
            r.bad(format!("{}: {e:#}", path.display()), "Fix the file, or recreate it with `mbnc setup`.");
            return Ok(false);
        }
    };

    println!("TLS");
    check_tls(&cfg, &mut r);

    println!("Data");
    check_data(&cfg, &mut r);

    println!("Listeners");
    let tls = cfg.tls.is_some();
    check_listener("mbnc protocol", &cfg.listen, tls, false, &mut r).await;
    if let Some(t) = &cfg.telnet {
        check_listener("telnet door", &t.listen, cfg.telnet_tls(), true, &mut r).await;
    } else {
        r.note("no telnet door configured (add a [telnet] section to use ordinary MUD clients)");
    }

    println!("Service");
    check_service(&mut r);

    println!();
    if r.problems == 0 {
        println!("Everything looks fine.\n");
        print_connect_info(&cfg);
    } else {
        println!("{} problem{} found.", r.problems, if r.problems == 1 { "" } else { "s" });
    }
    Ok(r.problems == 0)
}

fn check_tls(cfg: &Config, r: &mut Report) {
    let Some(t) = &cfg.tls else {
        let mut open = vec![cfg.listen.as_str()];
        open.extend(cfg.telnet.as_ref().map(|t| t.listen.as_str()));
        if open.iter().all(|l| config::is_loopback(l)) {
            r.ok("no TLS; fine, since only this machine can connect");
        } else {
            r.note(
                "no TLS: passwords cross the network unencrypted. Fine over Tailscale/WireGuard or an SSH tunnel only.",
            );
        }
        return;
    };
    if t.source == TlsSource::Tailscale {
        if !tailscale::installed() {
            r.bad("source = \"tailscale\", but the `tailscale` command isn't available", "Install Tailscale.");
            return;
        }
        match tailscale::self_info() {
            Ok(i) => r.ok(format!("Tailscale is up; this machine is {}", i.dns_name)),
            Err(e) => r.bad(format!("{e:#}"), "Run `tailscale up`."),
        }
        if !t.cert.exists() {
            match tailscale::fetch_cert(&t.cert, &t.key) {
                Ok(_) => r.ok("fetched the Tailscale certificate"),
                Err(e) => {
                    r.bad("could not fetch the Tailscale certificate", format!("{e:#}"));
                    return;
                }
            }
        }
    }
    if t.source == TlsSource::LetsEncrypt {
        check_letsencrypt(t, r);
        if !t.cert.exists() {
            return;
        }
    }
    if t.source == TlsSource::SelfSigned && !t.cert.exists() {
        r.note("no self-signed certificate yet; mbnc makes one on its first start");
        return;
    }
    match net::CertReloader::load(&t.cert, &t.key) {
        Ok(c) => {
            r.ok(format!("certificate {} and its key load", t.cert.display()));
            if t.source == TlsSource::SelfSigned {
                r.ok(format!("self-signed; fingerprint {}", c.fingerprint()));
            }
            check_expiry(t, r);
        }
        Err(e) => r.bad(
            format!("{e:#}"),
            match t.source {
                TlsSource::Files => "Check the cert/key paths in [tls].",
                TlsSource::Tailscale => {
                    "mbnc re-fetches it on start; or run `mbnc doctor` again after fixing Tailscale."
                }
                TlsSource::SelfSigned => "Delete both files; mbnc makes a new pair on its next start.",
                TlsSource::LetsEncrypt => "Run `mbnc tls renew --force` to get a new certificate.",
            },
        ),
    }
}

fn check_expiry(t: &config::TlsConfig, r: &mut Report) {
    let Ok(c) = crate::certinfo::read(&t.cert) else { return };
    if t.source == TlsSource::LetsEncrypt && c.self_signed {
        return; // reported by check_letsencrypt
    }
    let fix = match t.source {
        TlsSource::Files => "Renew it (e.g. `certbot renew`); mbnc picks up the new files by itself.",
        TlsSource::Tailscale => "mbnc renews it daily; check that `tailscale cert` works.",
        TlsSource::SelfSigned => "Delete both files; mbnc makes a new pair on its next start.",
        TlsSource::LetsEncrypt => "mbnc renews it automatically; run `mbnc tls renew` to see why it hasn't.",
    };
    match c.days_left() {
        d if d < 0 => r.bad(format!("the certificate {}", c.expiry_text()), fix),
        d if d < 7 => r.bad(format!("the certificate is about to expire: {}", c.expiry_text()), fix),
        d if d < 14 && t.source != TlsSource::LetsEncrypt => r.note(format!("the certificate is {}", c.expiry_text())),
        _ => r.ok(format!("the certificate is {}", c.expiry_text())),
    }
    if !c.self_signed && c.is_staging() && !t.staging {
        r.bad("the certificate comes from a Let's Encrypt *staging* server; clients won't trust it", fix);
    }
}

fn check_letsencrypt(t: &config::TlsConfig, r: &mut Report) {
    let domain = t.domain.as_deref().unwrap_or_default();
    if t.staging {
        r.note("using the Let's Encrypt staging server: certificates won't be trusted by clients");
    }
    match (domain, 80).to_socket_addrs() {
        Ok(addrs) => {
            let ips: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
            r.ok(format!("{domain} resolves to {}", ips.join(", ")));
        }
        Err(e) => r.bad(
            format!("{domain} doesn't resolve: {e}"),
            "Create a DNS A/AAAA record for it pointing at this machine's public address.",
        ),
    }
    match &t.acme_webroot {
        Some(w) if w.is_dir() => r.ok(format!("challenges go into the web root {}", w.display())),
        Some(w) => r.bad(format!("acme_webroot {} isn't a directory", w.display()), "Fix acme_webroot in [tls]."),
        None => match std::net::TcpListener::bind(&t.acme_listen) {
            Ok(_) => r.ok(format!("mbnc can listen on {} for the Let's Encrypt challenge", t.acme_listen)),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => r.bad(
                format!("mbnc may not listen on {} (ports below 1024 need privileges)", t.acme_listen),
                format!(
                    "sudo setcap cap_net_bind_service=+ep {}
                     or set acme_listen = \"0.0.0.0:8080\" and forward port 80 to 8080,
                     or set acme_webroot to an existing web server's document root.",
                    std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "<mbnc>".into())
                ),
            ),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => r.note(format!(
                "{} is in use: fine if mbnc is issuing a certificate right now; if it's a web server, set acme_webroot",
                t.acme_listen
            )),
            Err(e) => r.bad(format!("can't listen on {}: {e}", t.acme_listen), "Fix acme_listen in [tls]."),
        },
    }
    match crate::acme::needs_certificate(t) {
        None => {}
        Some(why) => r.note(format!(
            "Let's Encrypt: {why}. mbnc requests one while it runs; `mbnc tls renew` does it now and shows any error."
        )),
    }
}

fn check_service(r: &mut Report) {
    use service_manager::ServiceStatus;
    let user = if cfg!(windows) { None } else { crate::service::status(false) };
    let system = crate::service::status(true);
    match (user, system) {
        (Some(ServiceStatus::Running), _) => r.ok("installed as a user service, and running"),
        (_, Some(ServiceStatus::Running)) => r.ok("installed as a system service, and running"),
        (Some(ServiceStatus::Stopped(_)), _) | (_, Some(ServiceStatus::Stopped(_))) => {
            r.note("installed as a service, but stopped. Start it with `mbnc service start` (add --system if needed).")
        }
        _ => r.note("not installed as a service. To run it in the background at boot: `mbnc service install`"),
    }
}

fn check_data(cfg: &Config, r: &mut Report) {
    let d = &cfg.data_dir;
    if !d.exists() {
        r.note(format!("{} doesn't exist yet; mbnc creates it on first start", d.display()));
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).map(|m| m.permissions().mode() & 0o777).ok();
        match mode(d) {
            Some(m) if m & 0o077 != 0 => r.bad(
                format!("{} is readable by other users (mode {m:o})", d.display()),
                format!("chmod 700 {}", d.display()),
            ),
            _ => r.ok(format!("{} is private", d.display())),
        }
        let sj = d.join("sessions.json");
        if let Some(m) = mode(&sj).filter(|m| m & 0o077 != 0) {
            r.bad(
                format!("{} holds login commands and is readable by others (mode {m:o})", sj.display()),
                format!("chmod 600 {}", sj.display()),
            );
        }
    }
    #[cfg(not(unix))]
    r.ok(format!("{} exists", d.display()));
    if let Ok(b) = std::fs::read(d.join("sessions.json")) {
        let n = serde_json::from_slice::<serde_json::Value>(&b)
            .ok()
            .and_then(|v| v["sessions"].as_array().map(|a| a.len()))
            .unwrap_or(0);
        r.ok(format!("{n} saved session{}", if n == 1 { "" } else { "s" }));
    }
}

async fn check_listener(what: &str, listen: &str, tls: bool, door: bool, r: &mut Report) {
    match probe(listen, tls, door).await {
        Ok(()) => return r.ok(format!("{what}: mbnc is answering on {listen}{}", if tls { " (TLS)" } else { "" })),
        Err(ProbeError::NotMbnc(why)) => {
            return r.bad(
                format!("{what}: something answers on {listen}, but it doesn't look like mbnc ({why})"),
                "Another program may be using the port; pick another one in the config.",
            )
        }
        Err(ProbeError::Unreachable) => {}
    }
    match std::net::TcpListener::bind(listen) {
        Ok(_) => r.note(format!("{what}: mbnc isn't running ({listen} is free). Start it with `mbnc`.")),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => r.bad(
            format!("{what}: {listen} is in use by another program"),
            "Pick another port in the config, or stop the other program.",
        ),
        Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => r.bad(
            format!("{what}: {listen} isn't an address of this machine right now"),
            "If it's a Tailscale/VPN address, bring that up (mbnc waits for it). Otherwise fix `listen`.",
        ),
        Err(e) => r.bad(format!("{what}: can't use {listen}: {e}"), ""),
    }
}

enum ProbeError {
    Unreachable,
    NotMbnc(String),
}

/// Connect to a listener and check that mbnc is what answers.
async fn probe(listen: &str, tls: bool, door: bool) -> Result<(), ProbeError> {
    let addr = connectable(listen).ok_or(ProbeError::Unreachable)?;
    let tcp = tokio::time::timeout(PROBE_TIMEOUT, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| ProbeError::Unreachable)?
        .map_err(|_| ProbeError::Unreachable)?;
    let mut stream: net::BoxStream = if tls {
        let cfg = net::client_tls_config(false).map_err(|e| ProbeError::NotMbnc(e.to_string()))?;
        let name = rustls_pki_types::ServerName::from(addr.ip());
        let s = tokio::time::timeout(PROBE_TIMEOUT, tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp))
            .await
            .map_err(|_| ProbeError::NotMbnc("TLS handshake timed out".into()))?
            .map_err(|e| ProbeError::NotMbnc(format!("TLS: {e}")))?;
        Box::new(s)
    } else {
        Box::new(tcp)
    };
    if door {
        let mut got = Vec::new();
        let mut buf = [0u8; 512];
        while !String::from_utf8_lossy(&got).contains("mbnc") {
            let n = tokio::time::timeout(PROBE_TIMEOUT, stream.read(&mut buf))
                .await
                .map_err(|_| ProbeError::NotMbnc("no greeting".into()))?
                .map_err(|e| ProbeError::NotMbnc(e.to_string()))?;
            if n == 0 || got.len() > 4096 {
                return Err(ProbeError::NotMbnc("unexpected greeting".into()));
            }
            got.extend_from_slice(&buf[..n]);
        }
        Ok(())
    } else {
        match tokio::time::timeout(PROBE_TIMEOUT, mbnc_proto::read_frame(&mut stream)).await {
            Ok(Ok(Some(f))) => match f.parse_server() {
                Ok(mbnc_proto::ServerMsg::Hello { .. }) => Ok(()),
                _ => Err(ProbeError::NotMbnc("unexpected first message".into())),
            },
            _ => Err(ProbeError::NotMbnc("no hello".into())),
        }
    }
}

/// The address to connect to for a listen address (wildcards -> loopback).
fn connectable(listen: &str) -> Option<SocketAddr> {
    let mut a = listen.to_socket_addrs().ok()?.next()?;
    if a.ip().is_unspecified() {
        a.set_ip(if a.is_ipv4() { IpAddr::from([127, 0, 0, 1]) } else { IpAddr::from([0u16, 0, 0, 0, 0, 0, 0, 1]) });
    }
    Some(a)
}

/// The host name people should type to reach `listen`.
fn public_host(cfg: &Config, listen: &str) -> String {
    if let Some(t) = &cfg.tls {
        match t.source {
            TlsSource::Tailscale => {
                if let Ok(i) = tailscale::self_info() {
                    return i.dns_name;
                }
            }
            TlsSource::LetsEncrypt => {
                if let Some(d) = &t.domain {
                    return d.clone();
                }
            }
            // A real certificate: clients must use a name it covers.
            TlsSource::Files => {
                if let Ok(c) = crate::certinfo::read(&t.cert) {
                    if let Some(n) = c.names.iter().find(|n| !c.self_signed && !n.starts_with("*.")) {
                        return n.clone();
                    }
                }
            }
            TlsSource::SelfSigned => {}
        }
    }
    let host = listen.rsplit_once(':').map(|(h, _)| h.trim_matches(['[', ']'])).unwrap_or(listen);
    match host.parse::<IpAddr>() {
        Ok(ip) if ip.is_unspecified() => net::hostname().unwrap_or_else(|| "<this machine's address>".into()),
        _ => host.to_string(),
    }
}

pub fn port_of(listen: &str) -> &str {
    listen.rsplit_once(':').map(|(_, p)| p).unwrap_or("?")
}

fn print_self_signed_note(cfg: &Config) {
    if let Some(t) = cfg.tls.as_ref().filter(|t| t.source == TlsSource::SelfSigned) {
        match net::file_fingerprint(&t.cert) {
            Ok(fp) => {
                println!("    The certificate is self-signed, so your client may warn about it the first time.");
                println!("    Accept it if its SHA-256 fingerprint is:");
                println!("      {fp}");
            }
            Err(_) => {
                println!("    The self-signed certificate is created when mbnc first starts; run `mbnc info` then.")
            }
        }
    }
}

/// How to point a client at this bouncer.
pub fn print_connect_info(cfg: &Config) {
    println!("How to connect");
    if let Some(t) = &cfg.telnet {
        let host = public_host(cfg, &t.listen);
        let port = port_of(&t.listen);
        let tls = cfg.telnet_tls();
        println!("  From any MUD client (Mudlet, TinTin++, MUSHclient, telnet):");
        println!("    Host: {host}   Port: {port}   TLS/SSL: {}", if tls { "on" } else { "off" });
        println!("    Log in with your bouncer password, then type `open` to add a game.");
        println!("    To skip the menu, have your client send:  connect <password> <character>");
        if tls {
            println!("    TinTin++:  #ssl mbnc {host} {port}");
        } else {
            println!("    TinTin++:  #session mbnc {host} {port}");
        }
        if config::is_loopback(&t.listen) {
            println!("    (Only reachable from this computer.)");
        }
        if tls {
            print_self_signed_note(cfg);
        }
    }
    println!("  From a client that speaks the mbnc protocol:");
    println!(
        "    {}:{}{}",
        public_host(cfg, &cfg.listen),
        port_of(&cfg.listen),
        if cfg.tls.is_some() { " (TLS)" } else { " (no TLS)" }
    );
    if let Some(t) = cfg.tls.as_ref().filter(|t| t.source == TlsSource::SelfSigned) {
        if let Ok(fp) = net::file_fingerprint(&t.cert) {
            println!("    mbnc-cli: --tls --pin {fp}");
        }
    }
}
