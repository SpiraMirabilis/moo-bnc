use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address to listen on for clients, e.g. "0.0.0.0:7777".
    pub listen: String,
    /// Where session definitions and spilled backlog live.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// Argon2 PHC string; generate with `mbnc hash-password`.
    pub password_hash: String,
    /// TLS for client connections. Required unless `allow_plaintext = true`.
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// Accept unencrypted client connections when no [tls] section is given.
    /// Only sensible behind a VPN / SSH tunnel / stunnel, or for testing.
    #[serde(default)]
    pub allow_plaintext: bool,
    /// Optional second listener that speaks plain telnet, for ordinary MUD
    /// clients (Mudlet, TinTin++, ...). See docs/CLIENTS.md.
    #[serde(default)]
    pub telnet: Option<TelnetConfig>,
    #[serde(default)]
    pub backlog: BacklogConfig,
    #[serde(default)]
    pub reconnect: ReconnectConfig,
}

/// Where the listener's certificate comes from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsSource {
    /// `cert` and `key` name existing PEM files (renewed by someone else).
    #[default]
    Files,
    /// mbnc fetches this machine's certificate with `tailscale cert` at
    /// startup and once a day, into `data_dir/tls/`.
    Tailscale,
    /// mbnc generates a self-signed certificate in `data_dir/tls/` the first
    /// time it starts. Clients check its fingerprint (`mbnc info`).
    SelfSigned,
    /// mbnc gets a certificate for `domain` from Let's Encrypt (ACME HTTP-01)
    /// into `data_dir/tls/`, and renews it before it expires.
    #[serde(rename = "letsencrypt")]
    LetsEncrypt,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    #[serde(default)]
    pub source: TlsSource,
    /// PEM certificate chain. Required for `source = "files"`; defaults to a
    /// file in `data_dir/tls/` otherwise.
    #[serde(default)]
    pub cert: PathBuf,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1). Same defaults as `cert`.
    #[serde(default)]
    pub key: PathBuf,
    /// letsencrypt: the domain name to get a certificate for. It must resolve
    /// to this machine, and port 80 on it must reach `acme_listen`.
    #[serde(default)]
    pub domain: Option<String>,
    /// letsencrypt: optional contact address for the ACME account.
    #[serde(default)]
    pub email: Option<String>,
    /// letsencrypt: you agree to the Let's Encrypt Subscriber Agreement
    /// (https://letsencrypt.org/repository/). Required.
    #[serde(default)]
    pub accept_terms: bool,
    /// letsencrypt: where to answer the HTTP-01 challenge while a
    /// certificate is being issued. Only bound during issuance.
    #[serde(default = "default_acme_listen")]
    pub acme_listen: String,
    /// letsencrypt: instead of listening, write the challenge into this web
    /// server document root (for a machine that already runs a web server).
    #[serde(default)]
    pub acme_webroot: Option<PathBuf>,
    /// letsencrypt: use the staging server (untrusted certificates, generous
    /// rate limits) to test the setup.
    #[serde(default)]
    pub staging: bool,
    /// letsencrypt: use another ACME certificate authority: its directory URL.
    #[serde(default)]
    pub acme_directory: Option<String>,
    /// letsencrypt: a PEM CA certificate to trust for `acme_directory`
    /// (for a private CA).
    #[serde(default)]
    pub acme_root: Option<PathBuf>,
}

pub const DEFAULT_ACME_LISTEN: &str = "0.0.0.0:80";

fn default_acme_listen() -> String {
    DEFAULT_ACME_LISTEN.into()
}

impl TlsConfig {
    /// A `[tls]` section that only names a source and files.
    pub fn new(source: TlsSource, cert: PathBuf, key: PathBuf) -> TlsConfig {
        TlsConfig {
            source,
            cert,
            key,
            domain: None,
            email: None,
            accept_terms: false,
            acme_listen: default_acme_listen(),
            acme_webroot: None,
            staging: false,
            acme_directory: None,
            acme_root: None,
        }
    }
}

/// The telnet front door: a listener for ordinary MUD clients.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelnetConfig {
    /// Address for MUD clients, e.g. "0.0.0.0:7778".
    pub listen: String,
    /// Wrap the door in TLS (using the [tls] certificate). Defaults to on
    /// whenever [tls] is configured.
    #[serde(default)]
    pub tls: Option<bool>,
    /// Lines starting with this are commands for mbnc, not the game.
    #[serde(default = "default_command_prefix")]
    pub command_prefix: String,
    /// Prefix replayed backlog lines with the time they arrived.
    #[serde(default = "default_true")]
    pub backlog_timestamps: bool,
    /// Time zone for those timestamps, e.g. "Europe/Berlin". Defaults to the
    /// bouncer machine's.
    #[serde(default)]
    pub time_zone: Option<String>,
}

impl TelnetConfig {
    pub fn new(listen: impl Into<String>) -> TelnetConfig {
        TelnetConfig {
            listen: listen.into(),
            tls: None,
            command_prefix: default_command_prefix(),
            backlog_timestamps: true,
            time_zone: None,
        }
    }
}

fn default_command_prefix() -> String {
    "/mbnc".into()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BacklogConfig {
    /// Buffered output kept in memory per session before spilling to disk.
    pub memory_bytes: usize,
    /// Size at which the on-disk backlog file is rotated. At most two files
    /// are kept, so up to ~2x this much is retained; older output is dropped.
    pub disk_bytes: u64,
}

impl Default for BacklogConfig {
    fn default() -> Self {
        BacklogConfig { memory_bytes: 1024 * 1024, disk_bytes: 32 * 1024 * 1024 }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ReconnectConfig {
    /// Automatically reconnect (and re-run the login script) when the M*
    /// drops the connection while no client is attached.
    pub enabled: bool,
    pub initial_delay_secs: u64,
    pub max_delay_secs: u64,
    /// Abandon the login script if it hasn't completed after this long.
    pub login_timeout_secs: u64,
    /// Give up on a TCP/TLS connection attempt after this long.
    pub connect_timeout_secs: u64,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        ReconnectConfig {
            enabled: true,
            initial_delay_secs: 10,
            max_delay_secs: 300,
            login_timeout_secs: 60,
            connect_timeout_secs: 30,
        }
    }
}

impl ReconnectConfig {
    pub fn initial_delay(&self) -> Duration {
        Duration::from_secs(self.initial_delay_secs.max(1))
    }
    pub fn max_delay(&self) -> Duration {
        Duration::from_secs(self.max_delay_secs.max(self.initial_delay_secs).max(1))
    }
    pub fn login_timeout(&self) -> Duration {
        Duration::from_secs(self.login_timeout_secs.max(1))
    }
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.connect_timeout_secs.max(1))
    }
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("data")
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading config {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?;
        // Resolve relative paths against the config file's directory.
        let base = path.parent().unwrap_or(Path::new("."));
        cfg.data_dir = base.join(&cfg.data_dir);
        let data_dir = cfg.data_dir.clone();
        if let Some(tls) = cfg.tls.as_mut() {
            let (cert, key) = match tls.source {
                TlsSource::Files => {
                    if tls.cert.as_os_str().is_empty() || tls.key.as_os_str().is_empty() {
                        bail!("[tls] needs `cert` and `key` (or set source = \"letsencrypt\", \"tailscale\" or \"self-signed\")");
                    }
                    (base.join(&tls.cert), base.join(&tls.key))
                }
                TlsSource::Tailscale => (
                    or_default(&tls.cert, base, &data_dir.join("tls").join("tailscale.crt")),
                    or_default(&tls.key, base, &data_dir.join("tls").join("tailscale.key")),
                ),
                TlsSource::SelfSigned => (
                    or_default(&tls.cert, base, &data_dir.join("tls").join("self-signed.crt")),
                    or_default(&tls.key, base, &data_dir.join("tls").join("self-signed.key")),
                ),
                TlsSource::LetsEncrypt => {
                    // Each CA gets its own files (and ACME account, named after them).
                    let stem = match (&tls.acme_directory, tls.staging) {
                        (Some(_), _) => "acme",
                        (None, true) => "letsencrypt-staging",
                        (None, false) => "letsencrypt",
                    };
                    (
                        or_default(&tls.cert, base, &data_dir.join("tls").join(format!("{stem}.crt"))),
                        or_default(&tls.key, base, &data_dir.join("tls").join(format!("{stem}.key"))),
                    )
                }
            };
            for p in [tls.acme_webroot.as_mut(), tls.acme_root.as_mut()].into_iter().flatten() {
                *p = base.join(&*p);
            }
            tls.cert = cert;
            tls.key = key;
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(t) = self.tls.as_ref().filter(|t| t.source == TlsSource::LetsEncrypt) {
            let domain = t.domain.as_deref().unwrap_or("").trim();
            if domain.is_empty() {
                bail!("[tls] source = \"letsencrypt\" needs `domain`, the name clients connect to");
            }
            if domain.parse::<std::net::IpAddr>().is_ok() || !domain.contains('.') {
                bail!("[tls] domain = {domain:?} must be a public domain name, like bnc.example.com");
            }
            if !t.accept_terms {
                bail!(
                    "[tls] source = \"letsencrypt\": read the Let's Encrypt Subscriber Agreement at \
                     https://letsencrypt.org/repository/ and set accept_terms = true"
                );
            }
        }
        if self.tls.is_none() && !self.allow_plaintext && !is_loopback(&self.listen) {
            bail!("no [tls] section configured; set allow_plaintext = true to run without TLS on {}", self.listen);
        }
        if let Some(t) = &self.telnet {
            match t.tls {
                Some(true) if self.tls.is_none() => bail!("[telnet] tls = true needs a [tls] section"),
                _ => {}
            }
            if !self.telnet_tls() && !self.allow_plaintext && !is_loopback(&t.listen) {
                bail!(
                    "the telnet door on {} would be unencrypted; configure [tls] or set allow_plaintext = true",
                    t.listen
                );
            }
            if t.command_prefix.trim().is_empty() {
                bail!("[telnet] command_prefix must not be empty");
            }
        }
        argon2::PasswordHash::new(&self.password_hash)
            .map_err(|e| anyhow::anyhow!("password_hash is not a valid PHC string: {e}"))?;
        Ok(())
    }

    /// Whether the telnet door uses TLS.
    pub fn telnet_tls(&self) -> bool {
        match &self.telnet {
            Some(t) => t.tls.unwrap_or(self.tls.is_some()),
            None => false,
        }
    }
}

fn or_default(p: &Path, base: &Path, default: &Path) -> PathBuf {
    if p.as_os_str().is_empty() {
        default.to_path_buf()
    } else {
        base.join(p)
    }
}

/// True if `addr` (host:port) can only be reached from this machine.
pub fn is_loopback(addr: &str) -> bool {
    if let Ok(sa) = addr.parse::<std::net::SocketAddr>() {
        return sa.ip().is_loopback();
    }
    matches!(addr.rsplit_once(':'), Some(("localhost", _)))
}

// ---------------------------------------------------------------- locations

/// Name of the config file in each of the directories below.
pub const CONFIG_FILE: &str = "mbnc.toml";

/// Per-user config directory: `$XDG_CONFIG_HOME/mbnc` (or `~/.config/mbnc`),
/// `~/Library/Application Support/mbnc` on macOS, `%APPDATA%\mbnc` on Windows.
pub fn user_config_dir() -> Option<PathBuf> {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        env("APPDATA").map(|p| p.join("mbnc"))
    } else if cfg!(target_os = "macos") {
        env("HOME").map(|h| h.join("Library/Application Support/mbnc"))
    } else {
        env("XDG_CONFIG_HOME").or_else(|| env("HOME").map(|h| h.join(".config"))).map(|p| p.join("mbnc"))
    }
}

/// Per-user data directory, for configs written by `mbnc init`:
/// `$XDG_DATA_HOME/mbnc` (or `~/.local/share/mbnc`), or inside the config
/// directory on macOS and Windows.
pub fn user_data_dir() -> Option<PathBuf> {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(any(windows, target_os = "macos")) {
        user_config_dir().map(|d| d.join("data"))
    } else {
        env("XDG_DATA_HOME").or_else(|| env("HOME").map(|h| h.join(".local/share"))).map(|p| p.join("mbnc"))
    }
}

/// Machine-wide config directory, used when mbnc runs as a system service.
pub fn system_config_dir() -> PathBuf {
    if cfg!(windows) {
        let pd = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| r"C:\ProgramData".into());
        pd.join("mbnc")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/mbnc")
    } else {
        PathBuf::from("/etc/mbnc")
    }
}

/// Machine-wide data directory for system installs.
pub fn system_data_dir() -> PathBuf {
    if cfg!(any(windows, target_os = "macos")) {
        system_config_dir().join("data")
    } else {
        PathBuf::from("/var/lib/mbnc")
    }
}

/// Where mbnc looks for its config, in order.
pub fn search_path() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(p) = std::env::var_os("MBNC_CONFIG").filter(|v| !v.is_empty()) {
        v.push(PathBuf::from(p));
    }
    v.push(PathBuf::from(CONFIG_FILE));
    if let Some(d) = user_config_dir() {
        v.push(d.join(CONFIG_FILE));
    }
    v.push(system_config_dir().join(CONFIG_FILE));
    v
}

/// Find the config file: `explicit` if given, else the first existing entry
/// of [`search_path`].
pub fn locate(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    let candidates = search_path();
    if let Some(p) = candidates.iter().find(|p| p.is_file()) {
        return Ok(p.clone());
    }
    let looked: Vec<String> = candidates.iter().map(|p| format!("  {}", p.display())).collect();
    bail!("no config file found. Looked in:\n{}\nRun `mbnc setup` to create one.", looked.join("\n"))
}
