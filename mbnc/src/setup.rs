//! `mbnc init` (first-time setup) and `mbnc passwd`.

use crate::config::{self, Config, CONFIG_FILE};
use crate::tailscale;
use anyhow::{bail, Context, Result};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

pub const DEFAULT_PORT: u16 = 7777;
pub const DEFAULT_DOOR_PORT: u16 = 7778;

/// Where the bouncer will be reachable from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Access {
    /// Only from this computer (127.0.0.1). No TLS needed.
    Local,
    /// From your other devices over Tailscale, with a real certificate.
    Tailscale,
    /// From anywhere, with a self-signed certificate (or --cert/--key).
    Internet,
}

#[derive(Default, clap::Args)]
pub struct InitArgs {
    /// Where you'll connect from. Asked interactively if omitted.
    #[arg(long, value_enum)]
    pub access: Option<Access>,
    /// Write a machine-wide config (for running as a system service).
    #[arg(long)]
    pub system: bool,
    /// Don't ask questions; use defaults and the flags given.
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// Read the bouncer password from stdin instead of prompting
    /// ($MBNC_PASSWORD is also used if set).
    #[arg(long)]
    pub password_stdin: bool,
    /// Override the address for mbnc-protocol clients.
    #[arg(long)]
    pub listen: Option<String>,
    /// Override the address for ordinary MUD clients (the telnet door).
    #[arg(long)]
    pub telnet_listen: Option<String>,
    /// Where sessions and backlog are stored.
    #[arg(long)]
    pub data_dir: Option<PathBuf>,
    /// TLS certificate (PEM) for --access internet.
    #[arg(long, requires = "key")]
    pub cert: Option<PathBuf>,
    /// TLS private key (PEM) for --access internet.
    #[arg(long, requires = "cert")]
    pub key: Option<PathBuf>,
    /// Get a certificate for DOMAIN from Let's Encrypt, and renew it
    /// automatically. DOMAIN must point at this machine and port 80 must
    /// reach it. Implies --access internet.
    #[arg(long, value_name = "DOMAIN", conflicts_with_all = ["cert", "key", "certbot"])]
    pub letsencrypt: Option<String>,
    /// Contact address for the Let's Encrypt account (optional).
    #[arg(long, requires = "letsencrypt")]
    pub email: Option<String>,
    /// Agree to the Let's Encrypt Subscriber Agreement
    /// (https://letsencrypt.org/repository/); needed with --yes.
    #[arg(long)]
    pub accept_terms: bool,
    /// Use the certificate certbot already manages for DOMAIN (in
    /// /etc/letsencrypt). Implies --access internet; run as root.
    #[arg(long, value_name = "DOMAIN", conflicts_with_all = ["cert", "key"])]
    pub certbot: Option<String>,
    /// No TLS even though other machines can connect (sets
    /// allow_plaintext). Only behind a VPN, SSH tunnel or container network.
    #[arg(long, conflicts_with_all = ["cert", "key", "letsencrypt", "certbot"])]
    pub no_tls: bool,
    /// Overwrite an existing config file.
    #[arg(long)]
    pub force: bool,
    /// The password, when the setup wizard collected it.
    #[arg(skip)]
    pub password: Option<String>,
    /// Request a Let's Encrypt certificate during setup (None: ask).
    #[arg(skip)]
    pub request_now: Option<bool>,
    /// Don't print the "Next:" hints (the wizard installs the service).
    #[arg(skip)]
    pub hide_next_steps: bool,
}

/// The config path `init` writes to when `-c` isn't given.
pub fn default_config_path(system: bool) -> Result<PathBuf> {
    if system {
        return Ok(config::system_config_dir().join(CONFIG_FILE));
    }
    config::user_config_dir()
        .map(|d| d.join(CONFIG_FILE))
        .context("can't work out your config directory (is $HOME set?); pass -c PATH")
}

pub fn init(path: &Path, args: InitArgs) -> Result<()> {
    let interactive = !args.yes && std::io::stdin().is_terminal();
    if path.exists() && !args.force {
        bail!(
            "{} already exists.\n\
             To change the password run `mbnc passwd`; to start over, add --force.",
            path.display()
        );
    }
    println!("Setting up mbnc. The config will be written to {}\n", path.display());

    let wants_le = args.letsencrypt.is_some() || args.certbot.is_some();
    if wants_le && args.access.is_some_and(|a| a != Access::Internet) {
        bail!("--letsencrypt and --certbot are for --access internet");
    }
    let access = match args.access {
        Some(a) => a,
        None if wants_le => Access::Internet,
        None if interactive => ask_access()?,
        None => bail!("--access is required with --yes (local, tailscale or internet)"),
    };

    let data_dir = match &args.data_dir {
        Some(d) => absolute(d)?,
        None if args.system => config::system_data_dir(),
        None => config::user_data_dir().context("can't work out your data directory; pass --data-dir")?,
    };

    let (listen_host, tls_section, ts_name) = match access {
        Access::Local => ("127.0.0.1".to_string(), None, None),
        Access::Tailscale => {
            let info = tailscale::self_info().context("Tailscale doesn't seem to be running on this machine")?;
            let ip = tailscale::ipv4(&info).or_else(|| info.ips.first().copied()).context("no Tailscale IP")?;
            let host = if ip.is_ipv6() { format!("[{ip}]") } else { ip.to_string() };
            println!("Tailscale: this machine is {} ({ip}).", info.dns_name);
            (host, Some(TlsChoice::Tailscale), Some(info.dns_name))
        }
        Access::Internet => {
            let tls = match (&args.cert, &args.key, &args.letsencrypt, &args.certbot) {
                (Some(c), Some(k), _, _) => TlsChoice::Files(absolute(c)?, absolute(k)?),
                (_, _, Some(d), _) => lets_encrypt_choice(d, &args, interactive)?,
                (_, _, _, Some(d)) => TlsChoice::Certbot(clean_domain(d)?),
                _ if interactive && !args.no_tls => ask_certificate(&args)?,
                _ => TlsChoice::SelfSigned,
            };
            ("0.0.0.0".to_string(), Some(tls), None)
        }
    };
    let tls_section = if args.no_tls { None } else { tls_section };
    let listen = args.listen.clone().unwrap_or_else(|| format!("{listen_host}:{DEFAULT_PORT}"));
    let telnet_listen = args.telnet_listen.clone().unwrap_or_else(|| format!("{listen_host}:{DEFAULT_DOOR_PORT}"));
    let allow_plaintext =
        tls_section.is_none() && !(config::is_loopback(&listen) && config::is_loopback(&telnet_listen));

    let password = if let Some(p) = args.password.clone() {
        p
    } else if args.password_stdin {
        let mut l = String::new();
        std::io::stdin().lock().read_line(&mut l)?;
        l.trim_end_matches(['\r', '\n']).to_string()
    } else if let Some(p) = std::env::var("MBNC_PASSWORD").ok().filter(|p| !p.is_empty()) {
        p
    } else if interactive {
        new_password()?
    } else {
        bail!("no password given: use --password-stdin or set MBNC_PASSWORD");
    };
    anyhow::ensure!(!password.is_empty(), "the password must not be empty");
    let hash = hash_password(&password)?;

    let text = render_config(&listen, &telnet_listen, &data_dir, &hash, tls_section.as_ref(), allow_plaintext);
    let tls_choice = tls_section;
    write_private(path, text.as_bytes())?;
    crate::registry::create_private_dir(&data_dir)?;

    // Fetch the Tailscale certificate now, so problems show up during setup.
    if let Some(name) = ts_name {
        let cfg = Config::load(path)?;
        let t = cfg.tls.as_ref().expect("tls configured");
        print!("Fetching a certificate for {name} from Tailscale... ");
        std::io::stdout().flush()?;
        match tailscale::fetch_cert(&t.cert, &t.key) {
            Ok(_) => println!("done."),
            Err(e) => {
                println!("failed.\n\n{e:#}\n\nFix that, then run `mbnc doctor` to check.");
            }
        }
    }

    let cfg = Config::load(path).context("checking the config just written")?;
    if let Some(t) = cfg.tls.as_ref().filter(|t| t.source == config::TlsSource::SelfSigned) {
        crate::net::ensure_self_signed(&t.cert, &t.key, &crate::self_signed_names(&cfg))?;
    }
    match &tls_choice {
        Some(TlsChoice::Certbot(domain)) => setup_certbot(path, &cfg, domain, args.system),
        Some(TlsChoice::LetsEncrypt { .. }) => {
            let t = cfg.tls.as_ref().expect("tls configured");
            let now = match args.request_now {
                Some(b) => b,
                None => interactive && ask_yes_no("Request the certificate now, to check that it works?", true)?,
            };
            if now {
                println!("Asking Let's Encrypt for a certificate for {}...", t.domain.as_deref().unwrap_or(""));
                match tokio::runtime::Runtime::new()?.block_on(crate::acme::obtain(t)) {
                    Ok(()) => println!("Got it: {}.", crate::certinfo::read(&t.cert)?.expiry_text()),
                    Err(e) => println!(
                        "That didn't work:\n\n{e:#}\n\nmbnc keeps trying while it runs (with a temporary \
                         self-signed certificate meanwhile). `mbnc tls renew` retries now and shows the error."
                    ),
                }
            } else {
                println!("mbnc will request the certificate when it starts.");
            }
        }
        _ => {}
    }
    #[cfg(unix)]
    if args.system {
        give_to_service_user(path, &cfg.data_dir);
    }
    if matches!(tls_choice, Some(TlsChoice::LetsEncrypt { .. })) {
        println!(
            "\nLet's Encrypt checks the domain over plain HTTP: port 80 must reach this\n\
             machine while mbnc gets or renews a certificate (every couple of months)."
        );
    }
    if access == Access::Internet {
        println!(
            "\nFor other machines to reach the bouncer, ports {} and {} must be open in\n\
             this machine's firewall (and forwarded by your router, at home).",
            crate::doctor::port_of(&cfg.listen),
            cfg.telnet.as_ref().map(|t| crate::doctor::port_of(&t.listen)).unwrap_or("?")
        );
    }
    println!("\nWrote {}.\n", path.display());
    crate::doctor::print_connect_info(&cfg);
    if args.hide_next_steps {
        return Ok(());
    }
    println!(
        "\nNext:\n  Start it now:            mbnc{}\n  Check everything:        mbnc{} doctor",
        cfg_flag(path),
        cfg_flag(path)
    );
    Ok(())
}

/// `-c PATH` if `path` isn't where mbnc would find it anyway.
fn cfg_flag(path: &Path) -> String {
    match config::locate(None) {
        Ok(found) if same_file(&found, path) => String::new(),
        _ => format!(" -c {}", path.display()),
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

enum TlsChoice {
    Tailscale,
    SelfSigned,
    Files(PathBuf, PathBuf),
    LetsEncrypt {
        domain: String,
        email: Option<String>,
    },
    /// certbot's certificate, copied to data_dir/tls/certbot.{crt,key}.
    Certbot(String),
}

pub fn clean_domain(d: &str) -> Result<String> {
    let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = d.contains('.')
        && d.parse::<std::net::IpAddr>().is_err()
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    anyhow::ensure!(ok, "{d:?} isn't a domain name like bnc.example.com");
    Ok(d)
}

fn lets_encrypt_choice(domain: &str, args: &InitArgs, interactive: bool) -> Result<TlsChoice> {
    let domain = clean_domain(domain)?;
    if !args.accept_terms {
        println!("Let's Encrypt requires agreeing to its Subscriber Agreement:\n  {}", crate::acme::TERMS_URL);
        if !interactive {
            bail!("add --accept-terms to agree to it");
        }
        if !ask_yes_no("Do you agree to it?", false)? {
            bail!("can't use Let's Encrypt without agreeing; choose another kind of certificate");
        }
    }
    let email = match &args.email {
        Some(e) => Some(e.clone()),
        None if interactive => {
            let e = prompt("Email for expiry notices from Let's Encrypt (optional, Enter to skip): ")?;
            (!e.is_empty()).then_some(e)
        }
        None => None,
    };
    Ok(TlsChoice::LetsEncrypt { domain, email })
}

fn ask_certificate(args: &InitArgs) -> Result<TlsChoice> {
    println!("\nWhich TLS certificate should clients see?");
    println!("  1) A new one from Let's Encrypt (needs a domain name pointing here, and port 80)");
    println!("  2) One certbot already manages for this machine (in /etc/letsencrypt)");
    println!("  3) Self-signed: works anywhere; clients confirm its fingerprint once");
    println!("  4) Certificate files I have (PEM)");
    loop {
        match prompt("Choice [3]: ")?.as_str() {
            "1" => {
                let d = prompt("Domain name (e.g. bnc.example.com): ")?;
                match clean_domain(&d) {
                    Ok(d) => return lets_encrypt_choice(&d, args, true),
                    Err(e) => println!("{e}"),
                }
            }
            "2" => {
                let d = prompt("certbot certificate name (usually the domain): ")?;
                match clean_domain(&d) {
                    Ok(d) => return Ok(TlsChoice::Certbot(d)),
                    Err(e) => println!("{e}"),
                }
            }
            "" | "3" => return Ok(TlsChoice::SelfSigned),
            "4" => {
                let c = absolute(Path::new(&prompt("Certificate (full chain) file: ")?))?;
                let k = absolute(Path::new(&prompt("Private key file: ")?))?;
                return Ok(TlsChoice::Files(c, k));
            }
            _ => println!("Please type 1, 2, 3 or 4."),
        }
    }
}

fn ask_yes_no(q: &str, default: bool) -> Result<bool> {
    loop {
        let a = prompt(&format!("{q} [{}] ", if default { "Y/n" } else { "y/N" }))?.to_ascii_lowercase();
        match a.as_str() {
            "" => return Ok(default),
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => println!("Please answer y or n."),
        }
    }
}

/// Copy certbot's certificate into data_dir and install the renewal hook,
/// or explain how to.
fn setup_certbot(path: &Path, cfg: &Config, domain: &str, system: bool) {
    let t = cfg.tls.as_ref().expect("tls configured");
    let owner = if system { Some("mbnc".to_string()) } else { crate::tlscmd::service_user(path) };
    let le = Path::new("/etc/letsencrypt");
    let res = match &owner {
        Some(o) => crate::tlscmd::import_certbot(le, domain, &t.cert, &t.key, o),
        None => Err(anyhow::anyhow!("can't tell which user mbnc runs as")),
    };
    match res {
        Ok(hook) => println!(
            "Copied certbot's certificate for {domain} into {}, and installed\n{} so each renewal is copied too.",
            t.cert.parent().unwrap_or(Path::new(".")).display(),
            hook.display()
        ),
        Err(e) => println!(
            "\nCould not copy certbot's certificate yet: {e:#}\n\nOnce certbot has a certificate for {domain}, run:\n    {}\n",
            crate::tlscmd::sudo_command(path, domain, owner.as_deref())
        ),
    }
}

fn toml_str(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

fn render_config(
    listen: &str,
    telnet_listen: &str,
    data_dir: &Path,
    hash: &str,
    tls: Option<&TlsChoice>,
    allow_plaintext: bool,
) -> String {
    let tls = match tls {
        None if allow_plaintext => "# No TLS (allow_plaintext above): only safe behind a VPN, an SSH tunnel\n\
                 # or a container network.\n"
            .to_string(),
        None => "# No TLS: the listeners above are only reachable from this machine.\n\
                 # To serve other machines, see `mbnc init --help` or the README.\n"
            .to_string(),
        Some(TlsChoice::Tailscale) => "# mbnc fetches this machine's certificate from Tailscale and renews it.\n\
                 [tls]\nsource = \"tailscale\"\n"
            .to_string(),
        Some(TlsChoice::SelfSigned) => "# mbnc made a self-signed certificate in data_dir/tls/. Clients check its\n\
                 # fingerprint (`mbnc info`). To use a real certificate instead, replace\n\
                 # this with: cert = \"...\" and key = \"...\"\n\
                 [tls]\nsource = \"self-signed\"\n"
            .to_string(),
        Some(TlsChoice::LetsEncrypt { domain, email }) => format!(
            "# mbnc gets a certificate for `domain` from Let's Encrypt into data_dir/tls/\n\
             # and renews it automatically. Let's Encrypt checks the domain over HTTP:\n\
             # port 80 must reach acme_listen while a certificate is being issued.\n\
             # If a web server already uses port 80, set acme_webroot to its document root.\n\
             [tls]\nsource = \"letsencrypt\"\ndomain = {}\n{}\
             # You agreed to the Let's Encrypt Subscriber Agreement: {}\n\
             accept_terms = true\n\
             # acme_listen = \"0.0.0.0:80\"\n\
             # staging = true    # for testing: untrusted certificates, looser rate limits\n",
            toml_str(domain),
            match email {
                Some(e) => format!("email = {}\n", toml_str(e)),
                None => "# email = \"you@example.com\"\n".into(),
            },
            crate::acme::TERMS_URL,
        ),
        Some(TlsChoice::Certbot(domain)) => {
            let dir = data_dir.join("tls");
            format!(
                "# certbot's certificate for {domain}, copied here by `mbnc tls certbot {domain}`.\n\
                 # A certbot deploy hook copies each renewal; mbnc reloads it by itself.\n\
                 [tls]\ncert = {}\nkey = {}\n",
                toml_str(&dir.join("certbot.crt").to_string_lossy()),
                toml_str(&dir.join("certbot.key").to_string_lossy())
            )
        }
        Some(TlsChoice::Files(c, k)) => format!(
            "# Certificate files. mbnc reloads them when they change (no restart needed).\n\
             [tls]\ncert = {}\nkey = {}\n",
            toml_str(&c.to_string_lossy()),
            toml_str(&k.to_string_lossy())
        ),
    };
    format!(
        "# mbnc configuration, written by `mbnc init`. Relative paths are resolved\n\
         # against this file's directory. Check it with `mbnc doctor`.\n\
         \n\
         # For clients that speak the mbnc protocol.\n\
         listen = {listen}\n\
         \n\
         # Sessions (including the login commands you give it, in plain text)\n\
         # and buffered output.\n\
         data_dir = {data_dir}\n\
         \n\
         # Change with `mbnc passwd`.\n\
         password_hash = {hash}\n\
         {plain}\
         \n\
         # The telnet door, for ordinary MUD clients (Mudlet, TinTin++, ...).\n\
         [telnet]\n\
         listen = {telnet_listen}\n\
         \n\
         {tls}\
         \n\
         # [backlog] and [reconnect] tune buffering and auto-reconnect; see\n\
         # mbnc.example.toml for the options and their defaults.\n",
        plain = if allow_plaintext { "allow_plaintext = true\n" } else { "" },
        listen = toml_str(listen),
        data_dir = toml_str(&data_dir.to_string_lossy()),
        hash = toml_str(hash),
        telnet_listen = toml_str(telnet_listen),
    )
}

fn ask_access() -> Result<Access> {
    println!("Where will you connect to the bouncer from?");
    println!("  1) Only this computer");
    println!("  2) My other devices, over Tailscale (recommended for a home server)");
    println!("  3) Anywhere on the internet (needs a TLS certificate and an open port)");
    let ts = tailscale::installed();
    loop {
        let def = if ts { "2" } else { "1" };
        let a = prompt(&format!("Choice [{def}]: "))?;
        match if a.is_empty() { def } else { a.as_str() } {
            "1" => return Ok(Access::Local),
            "2" => return Ok(Access::Tailscale),
            "3" => return Ok(Access::Internet),
            _ => println!("Please type 1, 2 or 3."),
        }
    }
}

fn prompt(p: &str) -> Result<String> {
    print!("{p}");
    std::io::stdout().flush()?;
    let mut l = String::new();
    if std::io::stdin().lock().read_line(&mut l)? == 0 {
        bail!("no input");
    }
    Ok(l.trim().to_string())
}

/// Ask for a new password twice.
fn new_password() -> Result<String> {
    loop {
        let a = read_secret("Choose a bouncer password: ")?;
        if a.is_empty() {
            println!("The password must not be empty.");
            continue;
        }
        let b = read_secret("Type it again: ")?;
        if a == b {
            return Ok(a);
        }
        println!("Those didn't match; try again.");
    }
}

/// Read a password without echoing it (from the terminal when there is
/// one, else a line from stdin).
pub fn read_secret(prompt: &str) -> Result<String> {
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password(prompt).context("reading the password");
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

pub fn hash_password(pw: &str) -> Result<String> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use rand_core::OsRng;
    let salt = SaltString::generate(&mut OsRng);
    Ok(argon2::Argon2::default().hash_password(pw.as_bytes(), &salt).map_err(|e| anyhow::anyhow!("{e}"))?.to_string())
}

/// `mbnc passwd`: replace `password_hash` in the config, keeping the rest of
/// the file (comments included) as it is.
pub fn passwd(path: &Path, password_stdin: bool) -> Result<()> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let pw = if password_stdin {
        let mut l = String::new();
        std::io::stdin().lock().read_line(&mut l)?;
        l.trim_end_matches(['\r', '\n']).to_string()
    } else {
        new_password()?
    };
    anyhow::ensure!(!pw.is_empty(), "the password must not be empty");
    let new = replace_password_hash(&text, &hash_password(&pw)?)?;
    write_private(path, new.as_bytes())?;
    Config::load(path)?;
    println!("Password changed. Restart mbnc for it to take effect.");
    Ok(())
}

fn replace_password_hash(text: &str, hash: &str) -> Result<String> {
    let mut found = false;
    let mut in_table = false;
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let t = line.trim_start();
        if t.starts_with('[') {
            in_table = true;
        }
        let key = t.split('=').next().unwrap_or("").trim();
        if !in_table && !found && key == "password_hash" && t.contains('=') {
            out.push_str(&format!("password_hash = {}\n", toml_str(hash)));
            found = true;
        } else {
            out.push_str(line);
        }
    }
    if !found {
        bail!("no top-level password_hash line found in the config");
    }
    Ok(out)
}

/// Write a file only its owner can read (it may hold secrets).
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let tmp = path.with_extension("toml.tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

/// Distro packages run mbnc as the `mbnc` system user. If that user exists,
/// let it read the config and own the data directory.
#[cfg(unix)]
/// Is there an `mbnc` system user (made by the deb/rpm packages)?
pub fn service_user_exists() -> bool {
    cfg!(unix) && std::process::Command::new("id").arg("mbnc").output().map(|o| o.status.success()).unwrap_or(false)
}

/// `mbnc setup`: the full-screen wizard, then the same steps as `mbnc init`.
pub fn wizard(explicit: Option<&Path>) -> Result<()> {
    if !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        bail!(
            "`mbnc setup` needs a terminal. To set up from a script, use `mbnc init --yes` (see `mbnc init --help`)."
        );
    }
    let Some(o) = crate::tui::run(explicit)? else {
        println!("Setup cancelled; nothing was written.");
        return Ok(());
    };
    init(&o.path, o.args)?;
    if o.install_service && o.system && packaged_unit(&o.path) {
        // The deb/rpm package ships its own unit for /etc/mbnc/mbnc.toml.
        println!();
        let ok = std::process::Command::new("systemctl")
            .args(["enable", "--now", "mbnc"])
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            println!("Started the packaged mbnc service; it starts at boot too.");
        } else {
            println!("Could not start it; try:  sudo systemctl enable --now mbnc");
        }
    } else if o.install_service {
        println!();
        let run_as = (o.system && service_user_exists()).then(|| "mbnc".to_string());
        let cmd = crate::service::ServiceCmd::Install { system: o.system, force: false, run_as };
        if let Err(e) = crate::service::run(cmd, Some(&o.path)) {
            println!(
                "Could not install the background service: {e:#}\n\nYou can run mbnc yourself instead:  mbnc{}",
                cfg_flag(&o.path)
            );
        }
    } else {
        println!("\nStart it with:  mbnc{}", cfg_flag(&o.path));
    }
    println!("Check everything with:  mbnc{} doctor", cfg_flag(&o.path));
    Ok(())
}

/// Is there a systemd unit from the deb/rpm package that uses `config`?
fn packaged_unit(config: &Path) -> bool {
    cfg!(target_os = "linux")
        && config == config::system_config_dir().join(CONFIG_FILE)
        && ["/lib/systemd/system/mbnc.service", "/usr/lib/systemd/system/mbnc.service"]
            .iter()
            .any(|p| Path::new(p).exists())
}

fn give_to_service_user(config: &Path, data_dir: &Path) {
    use std::process::Command;
    if !service_user_exists() {
        return;
    }
    let run = |args: &[&std::ffi::OsStr]| Command::new(args[0]).args(&args[1..]).status().map(|s| s.success());
    let ok = run(&["chown".as_ref(), "root:mbnc".as_ref(), config.as_os_str()]).unwrap_or(false)
        && run(&["chmod".as_ref(), "640".as_ref(), config.as_os_str()]).unwrap_or(false)
        && run(&["chown".as_ref(), "-R".as_ref(), "mbnc:mbnc".as_ref(), data_dir.as_os_str()]).unwrap_or(false);
    if ok {
        println!("Gave the `mbnc` service user access to {} and {}.", config.display(), data_dir.display());
    } else {
        eprintln!("Warning: could not hand {} to the `mbnc` user; run this as root.", data_dir.display());
    }
}

fn absolute(p: &Path) -> Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwd_keeps_comments() {
        let text = "# hi\nlisten = \"x\"\n# pw\npassword_hash = \"old\" # c\n[tls]\npassword_hash = \"no\"\n";
        let new = replace_password_hash(text, "NEW").unwrap();
        assert_eq!(new, "# hi\nlisten = \"x\"\n# pw\npassword_hash = \"NEW\"\n[tls]\npassword_hash = \"no\"\n");
    }

    #[test]
    fn rendered_configs_load() {
        let d = tempfile::tempdir().unwrap();
        let hash = hash_password("pw").unwrap();
        let p = d.path().join("mbnc.toml");
        let dd = d.path().join("data dir \"quoted\"");
        let cases: [(&str, Option<TlsChoice>); 8] = [
            (
                "0.0.0.0",
                Some(TlsChoice::LetsEncrypt { domain: "bnc.example.com".into(), email: Some("a@example.com".into()) }),
            ),
            ("0.0.0.0", Some(TlsChoice::LetsEncrypt { domain: "bnc.example.com".into(), email: None })),
            ("0.0.0.0", Some(TlsChoice::Certbot("bnc.example.com".into()))),
            ("127.0.0.1", None),
            ("0.0.0.0", None),
            ("0.0.0.0", Some(TlsChoice::SelfSigned)),
            ("100.64.0.1", Some(TlsChoice::Tailscale)),
            ("0.0.0.0", Some(TlsChoice::Files(d.path().join("c.crt"), d.path().join("c.key")))),
        ];
        for (host, tls) in cases {
            let plain = tls.is_none() && host != "127.0.0.1";
            let t = render_config(&format!("{host}:7777"), &format!("{host}:7778"), &dd, &hash, tls.as_ref(), plain);
            std::fs::write(&p, t).unwrap();
            let c = Config::load(&p).unwrap();
            assert_eq!(c.data_dir, dd);
            assert_eq!(c.telnet.unwrap().listen, format!("{host}:7778"));
            if let Some(t) = c.tls.filter(|t| t.source == config::TlsSource::LetsEncrypt) {
                assert_eq!(t.domain.as_deref(), Some("bnc.example.com"));
                assert!(t.accept_terms);
                assert_eq!(t.cert, dd.join("tls/letsencrypt.crt"));
            }
        }
    }

    #[test]
    fn domains() {
        assert_eq!(clean_domain(" BNC.Example.com. ").unwrap(), "bnc.example.com");
        for bad in ["localhost", "1.2.3.4", "a..b", "-a.b", "a/b.c", "a b.c", ""] {
            assert!(clean_domain(bad).is_err(), "{bad:?}");
        }
    }
}
