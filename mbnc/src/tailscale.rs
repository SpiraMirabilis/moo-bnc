//! Talking to the local `tailscale` CLI: this machine's tailnet name and IPs,
//! and its HTTPS certificate (`tailscale cert`).

use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::Command;

/// What `tailscale status --json` says about this machine.
#[derive(Debug, Clone)]
pub struct SelfInfo {
    /// e.g. `mx.tail1234.ts.net` (no trailing dot).
    pub dns_name: String,
    pub ips: Vec<std::net::IpAddr>,
}

fn tailscale() -> Command {
    // The macOS app bundles its CLI here rather than on PATH.
    let mac = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";
    if cfg!(target_os = "macos") && Path::new(mac).exists() && which("tailscale").is_none() {
        Command::new(mac)
    } else {
        Command::new("tailscale")
    }
}

/// Is a `tailscale` CLI available?
pub fn installed() -> bool {
    tailscale().arg("version").output().map(|o| o.status.success()).unwrap_or(false)
}

pub fn self_info() -> Result<SelfInfo> {
    let out = tailscale().args(["status", "--json"]).output().context("running `tailscale status`")?;
    if !out.status.success() {
        bail!("`tailscale status` failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).context("parsing `tailscale status --json`")?;
    let me = &v["Self"];
    let dns_name = me["DNSName"].as_str().unwrap_or_default().trim_end_matches('.').to_string();
    let ips = me["TailscaleIPs"]
        .as_array()
        .map(|a| a.iter().filter_map(|ip| ip.as_str()?.parse().ok()).collect())
        .unwrap_or_default();
    if dns_name.is_empty() {
        bail!("Tailscale is not logged in (no DNS name in `tailscale status`)");
    }
    Ok(SelfInfo { dns_name, ips })
}

/// This machine's IPv4 tailnet address, if any.
pub fn ipv4(info: &SelfInfo) -> Option<std::net::IpAddr> {
    info.ips.iter().copied().find(|ip| ip.is_ipv4())
}

/// Fetch (or renew) this machine's certificate into `cert` and `key`.
/// Tailscale only contacts Let's Encrypt when the cert is close to expiry,
/// so calling this often is cheap.
pub fn fetch_cert(cert: &Path, key: &Path) -> Result<String> {
    let info = self_info()?;
    for p in [cert, key] {
        if let Some(dir) = p.parent() {
            crate::registry::create_private_dir(dir)?;
        }
    }
    let out = tailscale()
        .arg("cert")
        .arg("--cert-file")
        .arg(cert)
        .arg("--key-file")
        .arg(key)
        .arg(&info.dns_name)
        .output()
        .context("running `tailscale cert`")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if err.contains("Access denied") || err.contains("permission") || err.contains("operator") {
            let user = current_user().unwrap_or_else(|| "$USER".into());
            bail!(
                "`tailscale cert` was refused: {err}\n\
                 Allow the user mbnc runs as to fetch certificates, once:\n    sudo tailscale set --operator={user}"
            );
        }
        if err.contains("HTTPS") || err.contains("not enabled") {
            bail!(
                "`tailscale cert` failed: {err}\n\
                 Enable HTTPS certificates for your tailnet at https://login.tailscale.com/admin/dns"
            );
        }
        bail!("`tailscale cert` failed: {err}");
    }
    Ok(info.dns_name)
}

fn current_user() -> Option<String> {
    let out = Command::new(if cfg!(windows) { "whoami" } else { "id" })
        .args(if cfg!(windows) { &[][..] } else { &["-un"][..] })
        .output()
        .ok()?;
    let u = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !u.is_empty()).then_some(u)
}

fn which(prog: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(prog)).find(|p| p.is_file())
}
