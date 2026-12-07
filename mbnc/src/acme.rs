//! Let's Encrypt certificates (`[tls] source = "letsencrypt"`), via ACME
//! with the HTTP-01 challenge.
//!
//! The account key and the certificate live in `data_dir/tls/`. Issuance
//! needs `http://<domain>/.well-known/acme-challenge/...` to reach mbnc:
//! either port 80 forwarded to `acme_listen` (bound only while a
//! certificate is being issued), or an existing web server whose document
//! root is `acme_webroot`.

use crate::certinfo;
use crate::config::TlsConfig;
use anyhow::{bail, Context, Result};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{info, warn};

pub const TERMS_URL: &str = "https://letsencrypt.org/repository/";

/// Why a new certificate is needed, or None if the current one is fine.
pub fn needs_certificate(t: &TlsConfig) -> Option<String> {
    let domain = t.domain.as_deref().unwrap_or_default();
    if !t.cert.exists() || !t.key.exists() {
        return Some("no certificate yet".into());
    }
    let c = match certinfo::read(&t.cert) {
        Ok(c) => c,
        Err(e) => return Some(format!("the current certificate is unreadable ({e:#})")),
    };
    if c.self_signed {
        Some("a temporary self-signed certificate is in use".into())
    } else if !c.covers(domain) {
        Some(format!("the current certificate doesn't cover {domain}"))
    } else if c.is_staging() != t.staging {
        Some(if t.staging { "switching to the staging server" } else { "replacing a staging certificate" }.into())
    } else if c.wants_renewal() {
        Some(format!("the certificate is due for renewal ({})", c.expiry_text()))
    } else {
        None
    }
}

fn account_path(t: &TlsConfig) -> PathBuf {
    let dir = t.cert.parent().unwrap_or(Path::new("."));
    let stem = t.cert.file_stem().and_then(|s| s.to_str()).unwrap_or("letsencrypt");
    dir.join(format!("{stem}-account.json"))
}

fn builder(t: &TlsConfig) -> Result<instant_acme::AccountBuilder> {
    Ok(match &t.acme_root {
        Some(root) => Account::builder_with_root(root).with_context(|| format!("loading {}", root.display()))?,
        None => Account::builder()?,
    })
}

fn directory_url(t: &TlsConfig) -> &str {
    match &t.acme_directory {
        Some(u) => u,
        None if t.staging => LetsEncrypt::Staging.url(),
        None => LetsEncrypt::Production.url(),
    }
}

async fn account(t: &TlsConfig) -> Result<Account> {
    let path = account_path(t);
    if let Ok(bytes) = std::fs::read(&path) {
        let creds: AccountCredentials =
            serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
        return builder(t)?.from_credentials(creds).await.context("loading the ACME account");
    }
    let contact = t.email.as_deref().filter(|e| !e.trim().is_empty()).map(|e| format!("mailto:{}", e.trim()));
    let contact: Vec<&str> = contact.iter().map(String::as_str).collect();
    let (account, creds) = builder(t)?
        .create(
            &NewAccount { contact: &contact, terms_of_service_agreed: t.accept_terms, only_return_existing: false },
            directory_url(t).to_owned(),
            None,
        )
        .await
        .with_context(|| format!("creating an account with {}", directory_url(t)))?;
    write_private(&path, &serde_json::to_vec_pretty(&creds)?)?;
    info!(path = %path.display(), "created ACME account");
    Ok(account)
}

/// Get a certificate for `t.domain` and write it to `t.cert` / `t.key`.
pub async fn obtain(t: &TlsConfig) -> Result<()> {
    let domain = t.domain.clone().context("[tls] domain is not set")?;
    anyhow::ensure!(t.accept_terms, "accept_terms must be true to use Let's Encrypt");
    if let Some(dir) = t.cert.parent() {
        crate::registry::create_private_dir(dir)?;
    }
    let account = account(t).await?;
    let mut order =
        account.new_order(&NewOrder::new(&[Identifier::Dns(domain.clone())])).await.context("starting an order")?;

    let mut responder = Responder::start(t).await?;
    {
        let mut auths = order.authorizations();
        while let Some(a) = auths.next().await {
            let mut a = a.context("fetching the authorization")?;
            match a.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                s => bail!("Let's Encrypt says the authorization for {domain} is {s:?}"),
            }
            let mut ch = a.challenge(ChallengeType::Http01).context("Let's Encrypt offered no HTTP-01 challenge")?;
            responder.add(&ch.token, ch.key_authorization().as_str())?;
            ch.set_ready().await.context("answering the challenge")?;
        }
    }
    let retry = RetryPolicy::default().timeout(Duration::from_secs(120));
    let hint = format!(
        "The CA fetches http://{domain}/.well-known/acme-challenge/...: check that {domain} points at \
         this machine's public address and that port 80 reaches {}.",
        match &t.acme_webroot {
            Some(w) => format!("the web server serving {}", w.display()),
            None => t.acme_listen.clone(),
        }
    );
    // A failed validation comes back either as an error or as a non-ready status.
    let status = order.poll_ready(&retry).await.with_context(|| format!("could not validate {domain}. {hint}"))?;
    responder.stop();
    if status != OrderStatus::Ready {
        bail!("could not validate {domain} (order {status:?}). {hint}");
    }
    let key_pem = order.finalize().await.context("finalizing the order")?;
    let chain_pem = order.poll_certificate(&retry).await.context("downloading the certificate")?;

    write_private(&t.key.with_extension("key.new"), key_pem.as_bytes())?;
    write_private(&t.cert.with_extension("crt.new"), chain_pem.as_bytes())?;
    std::fs::rename(t.key.with_extension("key.new"), &t.key)?;
    std::fs::rename(t.cert.with_extension("crt.new"), &t.cert)?;
    let c = certinfo::read(&t.cert)?;
    info!(%domain, expiry = %c.expiry_text(), "got a certificate from Let's Encrypt");
    Ok(())
}

/// Keep the certificate current: obtain one now if needed, then check
/// twice a day. Failures back off from 10 minutes up to 12 hours, well
/// inside Let's Encrypt's rate limits.
pub async fn keep_current(t: TlsConfig, on_new: impl Fn()) {
    const CHECK: Duration = Duration::from_secs(12 * 3600);
    let mut backoff = Duration::from_secs(600);
    loop {
        let wait = match needs_certificate(&t) {
            None => CHECK,
            Some(why) => {
                info!(domain = t.domain.as_deref().unwrap_or(""), "requesting a Let's Encrypt certificate: {why}");
                match obtain(&t).await {
                    Ok(()) => {
                        on_new();
                        backoff = Duration::from_secs(600);
                        CHECK
                    }
                    Err(e) => {
                        warn!("Let's Encrypt: {e:#}; trying again in {} minutes", backoff.as_secs() / 60);
                        let w = backoff;
                        backoff = (backoff * 2).min(CHECK);
                        w
                    }
                }
            }
        };
        tokio::time::sleep(wait).await;
    }
}

// ----- HTTP-01 responder -----------------------------------------------------

type Tokens = Arc<Mutex<HashMap<String, String>>>;

enum Responder {
    Listen { tokens: Tokens, task: tokio::task::JoinHandle<()> },
    Webroot { dir: PathBuf, files: Vec<PathBuf> },
}

impl Responder {
    async fn start(t: &TlsConfig) -> Result<Responder> {
        if let Some(root) = &t.acme_webroot {
            let dir = root.join(".well-known").join("acme-challenge");
            std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
            return Ok(Responder::Webroot { dir, files: Vec::new() });
        }
        let listener =
            tokio::net::TcpListener::bind(&t.acme_listen).await.map_err(|e| bind_error(&t.acme_listen, e))?;
        let tokens: Tokens = Default::default();
        let task = tokio::spawn(serve_http01(listener, tokens.clone()));
        Ok(Responder::Listen { tokens, task })
    }

    fn add(&mut self, token: &str, key_authorization: &str) -> Result<()> {
        anyhow::ensure!(valid_token(token), "unexpected challenge token from the ACME server");
        match self {
            Responder::Listen { tokens, .. } => {
                tokens.lock().unwrap().insert(token.to_string(), key_authorization.to_string());
            }
            Responder::Webroot { dir, files } => {
                let p = dir.join(token);
                std::fs::write(&p, key_authorization).with_context(|| format!("writing {}", p.display()))?;
                files.push(p);
            }
        }
        Ok(())
    }

    fn stop(&mut self) {
        match self {
            Responder::Listen { task, .. } => task.abort(),
            Responder::Webroot { files, .. } => {
                for f in files.drain(..) {
                    let _ = std::fs::remove_file(f);
                }
            }
        }
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.stop();
    }
}

fn bind_error(addr: &str, e: std::io::Error) -> anyhow::Error {
    let why = match e.kind() {
        std::io::ErrorKind::PermissionDenied => format!(
            "binding {addr} for the Let's Encrypt challenge: permission denied.\n\
             Ports below 1024 need privileges. Either:\n\
             - allow mbnc to bind them:  sudo setcap cap_net_bind_service=+ep {}\n\
             - or set acme_listen = \"0.0.0.0:8080\" in [tls] and forward port 80 to 8080\n\
             - or, if a web server already runs here, set acme_webroot to its document root",
            std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "<path to mbnc>".into())
        ),
        std::io::ErrorKind::AddrInUse => format!(
            "binding {addr} for the Let's Encrypt challenge: something else is listening there (a web server?).\n\
             Set acme_webroot in [tls] to that web server's document root, or use certbot and `mbnc tls certbot`."
        ),
        _ => format!("binding {addr} for the Let's Encrypt challenge: {e}"),
    };
    anyhow::anyhow!(why)
}

/// ACME tokens are base64url; anything else is refused (they become file
/// names with acme_webroot).
fn valid_token(t: &str) -> bool {
    !t.is_empty() && t.len() <= 256 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

async fn serve_http01(listener: tokio::net::TcpListener, tokens: Tokens) {
    loop {
        let Ok((s, peer)) = listener.accept().await else { continue };
        let tokens = tokens.clone();
        tokio::spawn(async move {
            if let Err(e) = tokio::time::timeout(Duration::from_secs(10), answer(s, &tokens)).await {
                tracing::debug!(%peer, "HTTP-01 request timed out: {e}");
            }
        });
    }
}

/// Answer one HTTP request for a challenge token.
async fn answer(mut s: tokio::net::TcpStream, tokens: &Tokens) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 8192 {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let req = String::from_utf8_lossy(&buf);
    let mut parts = req.lines().next().unwrap_or("").split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let body = path
        .strip_prefix("/.well-known/acme-challenge/")
        .filter(|_| method == "GET" || method == "HEAD")
        .and_then(|tok| tokens.lock().unwrap().get(tok).cloned());
    let resp = match body {
        Some(b) => {
            tracing::debug!("answered an HTTP-01 challenge");
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{}",
                b.len(),
                if method == "HEAD" { "" } else { b.as_str() }
            )
        }
        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
    };
    s.write_all(resp.as_bytes()).await?;
    s.shutdown().await
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path).with_context(|| format!("writing {}", path.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http01_responder() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let tokens: Tokens = Default::default();
        tokens.lock().unwrap().insert("tok_EN-1".into(), "tok_EN-1.thumb".into());
        let task = tokio::spawn(serve_http01(l, tokens));
        let get = |path: &'static str| async move {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        };
        let ok = get("/.well-known/acme-challenge/tok_EN-1").await;
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.ends_with("\r\n\r\ntok_EN-1.thumb"));
        assert!(get("/.well-known/acme-challenge/other").await.starts_with("HTTP/1.1 404"));
        assert!(get("/").await.starts_with("HTTP/1.1 404"));
        task.abort();
    }

    #[test]
    fn tokens_are_checked() {
        assert!(valid_token("abc-DEF_123"));
        assert!(!valid_token("../etc/passwd"));
        assert!(!valid_token(""));
    }

    #[test]
    fn renewal_reasons() {
        let d = tempfile::tempdir().unwrap();
        let mut t =
            TlsConfig::new(crate::config::TlsSource::LetsEncrypt, d.path().join("le.crt"), d.path().join("le.key"));
        t.domain = Some("bnc.example.com".into());
        assert_eq!(needs_certificate(&t).as_deref(), Some("no certificate yet"));
        // A self-signed placeholder is always replaced.
        crate::net::ensure_self_signed(&t.cert, &t.key, &["bnc.example.com".into()]).unwrap();
        assert!(needs_certificate(&t).unwrap().contains("self-signed"));
    }
}
