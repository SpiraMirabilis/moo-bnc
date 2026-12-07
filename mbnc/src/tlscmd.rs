//! `mbnc tls ...`: certificate chores.

use crate::config::{self, Config, TlsSource};
use crate::{acme, certinfo};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

#[derive(Debug, clap::Subcommand)]
pub enum TlsCmd {
    /// Show the certificate mbnc serves.
    Show,
    /// With source = "letsencrypt": get a new certificate now if one is due
    /// (or always, with --force), and show any error.
    Renew {
        #[arg(long)]
        force: bool,
    },
    /// Use a certificate that certbot already manages for DOMAIN. Copies it
    /// where mbnc can read it and installs a certbot deploy hook that
    /// copies each renewal too. Run as root.
    Certbot {
        domain: String,
        /// The user mbnc runs as. Default: the `mbnc` service user for a
        /// system config, else the config file's owner.
        #[arg(long)]
        owner: Option<String>,
        /// certbot's directory.
        #[arg(long, default_value = "/etc/letsencrypt")]
        letsencrypt_dir: PathBuf,
    },
}

pub fn run(cmd: TlsCmd, explicit_config: Option<&Path>) -> Result<()> {
    let path = config::locate(explicit_config)?;
    let cfg = Config::load(&path)?;
    match cmd {
        TlsCmd::Show => show(&cfg),
        TlsCmd::Renew { force } => {
            let t = match &cfg.tls {
                Some(t) if t.source == TlsSource::LetsEncrypt => t,
                _ => bail!("`mbnc tls renew` is for [tls] source = \"letsencrypt\""),
            };
            match acme::needs_certificate(t) {
                None if !force => {
                    println!("The certificate is current; nothing to do (use --force to renew anyway).");
                    return show(&cfg);
                }
                why => println!(
                    "Requesting a certificate for {} from Let's Encrypt{}...",
                    t.domain.as_deref().unwrap_or(""),
                    why.map(|w| format!(" ({w})")).unwrap_or_default()
                ),
            }
            tokio::runtime::Runtime::new()?.block_on(acme::obtain(t))?;
            println!("Done. A running mbnc picks up the new certificate within a minute.");
            show(&cfg)
        }
        TlsCmd::Certbot { domain, owner, letsencrypt_dir } => {
            let owner = owner.or_else(|| service_user(&path)).context("can't tell who mbnc runs as; pass --owner")?;
            let dest = cfg.data_dir.join("tls");
            let (cert, key) = (dest.join("certbot.crt"), dest.join("certbot.key"));
            let hook = import_certbot(&letsencrypt_dir, &domain, &cert, &key, &owner).map_err(|e| {
                if is_root() {
                    e
                } else {
                    e.context(format!("run this as root:\n    {}", sudo_command(&path, &domain, Some(&owner))))
                }
            })?;
            println!("Copied the certificate for {domain} to {}.", dest.display());
            println!("Installed {}; certbot runs it after each renewal.", hook.display());
            let points_there =
                cfg.tls.as_ref().is_some_and(|t| t.source == TlsSource::Files && t.cert == cert && t.key == key);
            if !points_there {
                println!(
                    "\nNow make {} use it, replacing any [tls] section with:\n\n[tls]\ncert = {}\nkey = {}\n",
                    path.display(),
                    toml::Value::String(cert.to_string_lossy().into()),
                    toml::Value::String(key.to_string_lossy().into()),
                );
                println!("then restart mbnc.");
            }
            Ok(())
        }
    }
}

fn show(cfg: &Config) -> Result<()> {
    let Some(t) = &cfg.tls else {
        println!("TLS is off.");
        return Ok(());
    };
    let c = certinfo::read(&t.cert)?;
    println!("Certificate: {}", t.cert.display());
    println!("  for:     {}", c.names.join(", "));
    println!("  issuer:  {}", if c.self_signed { "self-signed".to_string() } else { c.issuer.clone() });
    println!("  {}", c.expiry_text());
    println!("  SHA-256: {}", crate::net::file_fingerprint(&t.cert)?);
    if t.source == TlsSource::LetsEncrypt {
        match acme::needs_certificate(t) {
            Some(why) => println!("  Let's Encrypt: {why}; mbnc will request a new one."),
            None => println!("  Let's Encrypt: renews automatically when a third of its lifetime is left."),
        }
    }
    Ok(())
}

/// The user a service using this config runs as.
pub fn service_user(config: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        let mbnc_user =
            std::process::Command::new("id").arg("mbnc").output().map(|o| o.status.success()).unwrap_or(false);
        let canon = std::fs::canonicalize(config).unwrap_or_else(|_| config.to_path_buf());
        if mbnc_user && canon.starts_with(config::system_config_dir()) {
            return Some("mbnc".into());
        }
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata(config).ok()?.uid();
        let out = std::process::Command::new("id").args(["-nu", &uid.to_string()]).output().ok()?;
        let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (out.status.success() && !name.is_empty()).then_some(name)
    }
    #[cfg(not(unix))]
    {
        let _ = config;
        None
    }
}

/// Copy certbot's certificate for `domain` to `cert`/`key`, owned by
/// `owner`, and install a deploy hook that repeats that after renewals.
/// Returns the hook's path.
pub fn import_certbot(le_dir: &Path, domain: &str, cert: &Path, key: &Path, owner: &str) -> Result<PathBuf> {
    if !cfg!(unix) {
        bail!(
            "On Windows, point [tls] cert and key straight at certbot's files, e.g.\n\
             cert = 'C:\\Certbot\\live\\{domain}\\fullchain.pem'\n\
             key = 'C:\\Certbot\\live\\{domain}\\privkey.pem'"
        );
    }
    anyhow::ensure!(
        !domain.is_empty() && !domain.contains(['/', '\\', '\'']) && domain != "." && domain != "..",
        "invalid domain {domain:?}"
    );
    let live = le_dir.join("live").join(domain);
    let (src_cert, src_key) = (live.join("fullchain.pem"), live.join("privkey.pem"));
    if let Err(e) = std::fs::metadata(&src_key) {
        let hint = if e.kind() == std::io::ErrorKind::PermissionDenied || !is_root() {
            "certbot's files are only readable by root.".to_string()
        } else {
            format!("Is there a certbot certificate named {domain}? `sudo certbot certificates` lists them.")
        };
        bail!("can't read {}: {hint}", src_key.display());
    }
    let dest = cert.parent().context("certificate path has no directory")?;
    crate::registry::create_private_dir(dest)?;
    chown(owner, dest)?;
    copy_owned(&src_cert, cert, owner, 0o644)?;
    copy_owned(&src_key, key, owner, 0o600)?;
    // Fail now, not at the next renewal, if what we copied is unusable.
    crate::net::CertReloader::load(cert, key).context("checking the copied certificate")?;

    let hooks = le_dir.join("renewal-hooks").join("deploy");
    std::fs::create_dir_all(&hooks).with_context(|| format!("creating {}", hooks.display()))?;
    let hook = hooks.join(format!("mbnc-{domain}.sh"));
    std::fs::write(&hook, hook_script(domain, cert, key, owner))
        .with_context(|| format!("writing {}", hook.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(hook)
}

/// The full `sudo mbnc ... tls certbot` command for this config.
pub fn sudo_command(config: &Path, domain: &str, owner: Option<&str>) -> String {
    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "mbnc".into());
    format!(
        "sudo {} -c {} tls certbot {domain}{}",
        sh_quote(&exe),
        sh_quote(&config.to_string_lossy()),
        owner.map(|o| format!(" --owner {}", sh_quote(o))).unwrap_or_default()
    )
}

fn hook_script(domain: &str, cert: &Path, key: &Path, owner: &str) -> String {
    let q = |p: &Path| sh_quote(&p.to_string_lossy());
    let (c, k, o) = (q(cert), q(key), sh_quote(owner));
    format!(
        "#!/bin/sh\n\
         # Installed by `mbnc tls certbot`. After certbot renews {domain}, copy the\n\
         # certificate where mbnc (running as {owner}) can read it. mbnc notices\n\
         # the new files by itself, without a restart.\n\
         set -e\n\
         case \"$RENEWED_LINEAGE\" in */live/{domain}) ;; *) exit 0 ;; esac\n\
         install -m 0644 \"$RENEWED_LINEAGE/fullchain.pem\" {c}.new\n\
         install -m 0600 \"$RENEWED_LINEAGE/privkey.pem\" {k}.new\n\
         chown {o} {c}.new {k}.new\n\
         mv -f {k}.new {k}\n\
         mv -f {c}.new {c}\n"
    )
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn copy_owned(src: &Path, dst: &Path, owner: &str, mode: u32) -> Result<()> {
    let tmp = dst.with_extension("new");
    let bytes = std::fs::read(src).with_context(|| format!("reading {}", src.display()))?;
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, mode);
        let mut f = opts.open(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(&bytes)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    }
    let _ = mode;
    chown(owner, &tmp)?;
    std::fs::rename(&tmp, dst).with_context(|| format!("replacing {}", dst.display()))?;
    Ok(())
}

fn chown(owner: &str, p: &Path) -> Result<()> {
    if !cfg!(unix) {
        return Ok(());
    }
    let ok = std::process::Command::new("chown").arg(owner).arg(p).status().map(|s| s.success()).unwrap_or(false);
    anyhow::ensure!(ok, "could not give {} to {owner}", p.display());
    Ok(())
}

fn is_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn me() -> String {
        let out = std::process::Command::new("id").arg("-un").output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn certbot_import_and_hook() {
        let d = tempfile::tempdir().unwrap();
        let le = d.path().join("letsencrypt");
        let live = le.join("live/bnc.example.com");
        std::fs::create_dir_all(&live).unwrap();
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
        std::fs::copy(data.join("test-a.crt"), live.join("fullchain.pem")).unwrap();
        std::fs::copy(data.join("test-a.key"), live.join("privkey.pem")).unwrap();

        let dest = d.path().join("mbnc data/tls");
        let (cert, key) = (dest.join("certbot.crt"), dest.join("certbot.key"));
        let hook = import_certbot(&le, "bnc.example.com", &cert, &key, &me()).unwrap();
        assert_eq!(std::fs::read(&cert).unwrap(), std::fs::read(live.join("fullchain.pem")).unwrap());
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(hook, le.join("renewal-hooks/deploy/mbnc-bnc.example.com.sh"));

        // A renewal: certbot updates the lineage and runs the hook.
        std::fs::copy(data.join("test-b.crt"), live.join("fullchain.pem")).unwrap();
        std::fs::copy(data.join("test-b.key"), live.join("privkey.pem")).unwrap();
        let ok = std::process::Command::new("sh").arg(&hook).env("RENEWED_LINEAGE", &live).status().unwrap();
        assert!(ok.success());
        assert_eq!(std::fs::read(&key).unwrap(), std::fs::read(data.join("test-b.key")).unwrap());
        crate::net::CertReloader::load(&cert, &key).unwrap();
        // Other lineages are left alone.
        std::fs::write(&cert, "unchanged").unwrap();
        let ok = std::process::Command::new("sh")
            .arg(&hook)
            .env("RENEWED_LINEAGE", le.join("live/other.example.com"))
            .status()
            .unwrap();
        assert!(ok.success());
        assert_eq!(std::fs::read_to_string(&cert).unwrap(), "unchanged");
    }

    #[test]
    fn rejects_odd_domains() {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("c");
        for bad in ["", "..", "a/b", "x'y"] {
            assert!(import_certbot(d.path(), bad, &c, &c, "nobody").is_err(), "{bad:?}");
        }
    }
}
