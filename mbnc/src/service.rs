//! `mbnc service ...`: run the bouncer in the background, started at boot,
//! with the platform's own service manager (systemd, launchd, Windows SCM,
//! OpenRC, rc.d).

use crate::config::{self, Config};
use anyhow::{bail, Context, Result};
use service_manager::{
    RestartPolicy, ServiceInstallCtx, ServiceLabel, ServiceLevel, ServiceManager, ServiceStartCtx, ServiceStatus,
    ServiceStatusCtx, ServiceStopCtx, ServiceUninstallCtx,
};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub const NAME: &str = "mbnc";

#[derive(Debug, clap::Subcommand)]
pub enum ServiceCmd {
    /// Install mbnc as a service that starts at boot, and start it now.
    Install {
        /// Install machine-wide (needs root/Administrator). Default: for your
        /// user only. Always machine-wide on Windows.
        #[arg(long)]
        system: bool,
        /// Replace an existing mbnc service.
        #[arg(long)]
        force: bool,
        /// With --system on Linux/macOS: the user the service runs as.
        /// Default: the owner of the config file.
        #[arg(long)]
        run_as: Option<String>,
    },
    /// Stop and remove the service.
    Uninstall {
        #[arg(long)]
        system: bool,
    },
    /// Start the service.
    Start {
        #[arg(long)]
        system: bool,
    },
    /// Stop the service.
    Stop {
        #[arg(long)]
        system: bool,
    },
    /// Show whether the service is installed and running.
    Status {
        #[arg(long)]
        system: bool,
    },
}

fn label() -> ServiceLabel {
    ServiceLabel { qualifier: None, organization: None, application: NAME.into() }
}

fn system_level(system: bool) -> bool {
    system || cfg!(windows)
}

fn manager(system: bool) -> Result<Box<dyn ServiceManager>> {
    let mut m = <dyn ServiceManager>::native().context("no supported service manager found on this system")?;
    let level = if system_level(system) { ServiceLevel::System } else { ServiceLevel::User };
    m.set_level(level).with_context(|| {
        format!("this system's service manager can't install {level:?}-level services; try --system")
    })?;
    Ok(m)
}

pub fn run(cmd: ServiceCmd, explicit_config: Option<&Path>) -> Result<()> {
    match cmd {
        ServiceCmd::Install { system, force, run_as } => install(explicit_config, system, force, run_as),
        ServiceCmd::Uninstall { system } => {
            let m = manager(system)?;
            let _ = m.stop(ServiceStopCtx { label: label() });
            m.uninstall(ServiceUninstallCtx { label: label() }).context("removing the service")?;
            println!("Removed the mbnc service. Your config and sessions are untouched.");
            Ok(())
        }
        ServiceCmd::Start { system } => {
            manager(system)?.start(ServiceStartCtx { label: label() }).context("starting the service")?;
            println!("Started.");
            Ok(())
        }
        ServiceCmd::Stop { system } => {
            manager(system)?.stop(ServiceStopCtx { label: label() }).context("stopping the service")?;
            println!("Stopped.");
            Ok(())
        }
        ServiceCmd::Status { system } => {
            let st = manager(system)?.status(ServiceStatusCtx { label: label() })?;
            println!("{}", describe(&st));
            if st != ServiceStatus::NotInstalled {
                println!("{}", log_hint(system));
            }
            Ok(())
        }
    }
}

fn describe(st: &ServiceStatus) -> String {
    match st {
        ServiceStatus::NotInstalled => {
            "mbnc is not installed as a service. Install it with `mbnc service install`.".into()
        }
        ServiceStatus::Running => "mbnc service: running".into(),
        ServiceStatus::Stopped(Some(why)) => format!("mbnc service: stopped ({why})"),
        ServiceStatus::Stopped(None) => "mbnc service: stopped".into(),
    }
}

/// Current status, or None if the service manager can't tell.
pub fn status(system: bool) -> Option<ServiceStatus> {
    manager(system).ok()?.status(ServiceStatusCtx { label: label() }).ok()
}

/// Where the service's logs go.
pub fn log_file(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("mbnc.log")
}

fn log_hint(system: bool) -> String {
    if cfg!(target_os = "linux") {
        if system_level(system) {
            "Logs: journalctl -u mbnc -f".into()
        } else {
            "Logs: journalctl --user -u mbnc -f".into()
        }
    } else {
        "Logs: mbnc.log in the data directory (see `mbnc doctor`).".into()
    }
}

fn install(explicit_config: Option<&Path>, system: bool, force: bool, run_as: Option<String>) -> Result<()> {
    let cfg_path = config::locate(explicit_config)?;
    let cfg_path = std::fs::canonicalize(&cfg_path).with_context(|| format!("finding {}", cfg_path.display()))?;
    let cfg = Config::load(&cfg_path)?;
    let system = system_level(system);

    if cfg!(windows) && !cfg_path.starts_with(config::system_config_dir()) {
        bail!(
            "On Windows the service runs as the system account and needs a machine-wide config.\n\
             In a terminal opened with \"Run as administrator\", run:\n    mbnc setup\nand choose \"This whole machine\"."
        );
    }

    let m = manager(system)?;
    let existing = m.status(ServiceStatusCtx { label: label() }).unwrap_or(ServiceStatus::NotInstalled);
    if existing != ServiceStatus::NotInstalled {
        if !force {
            bail!("{}\nTo replace it, run `mbnc service install --force`.", describe(&existing));
        }
        let _ = m.stop(ServiceStopCtx { label: label() });
        let _ = m.uninstall(ServiceUninstallCtx { label: label() });
    }

    let program = std::env::current_exe()?.canonicalize()?;
    let p = program.to_string_lossy();
    if p.contains("/target/debug/") || p.contains("\\target\\debug\\") {
        eprintln!("Note: installing a debug build from a source tree ({p}).");
    }

    let mut args: Vec<OsString> = vec!["run".into(), "-c".into(), cfg_path.clone().into()];
    // systemd keeps stderr in the journal; elsewhere, log to a file.
    if !cfg!(target_os = "linux") {
        args.push("--log-file".into());
        args.push(log_file(&cfg).into());
    }
    if cfg!(windows) {
        args.push("--service".into());
    }

    let username = if system && cfg!(unix) { run_as.or_else(|| owner_of(&cfg_path)) } else { None };
    if system && cfg!(unix) && username.as_deref().is_none_or(|u| u == "root") {
        eprintln!("Note: the service will run as root. Use --run-as <user> to run it as someone else.");
    }

    m.install(ServiceInstallCtx {
        label: label(),
        program,
        args,
        contents: None,
        username: username.filter(|u| u != "root"),
        working_directory: cfg_path.parent().map(Path::to_path_buf),
        environment: Some(vec![("RUST_LOG".into(), "info".into())]),
        autostart: true,
        restart_policy: RestartPolicy::OnFailure { delay_secs: Some(5), max_retries: None, reset_after_secs: None },
    })
    .context("installing the service")?;

    #[cfg(windows)]
    windows::after_install(&cfg)?;

    m.start(ServiceStartCtx { label: label() }).context("starting the service")?;
    println!("Installed and started the mbnc service ({}).", if system { "machine-wide" } else { "for your user" });
    println!("It starts automatically at boot and restarts if it crashes.");

    if cfg!(target_os = "linux") && !system {
        ensure_linger();
    }
    if cfg!(target_os = "macos") && !system {
        println!(
            "Note: a per-user service runs while you're logged in. To run at boot without logging in,\n\
             use `sudo mbnc service install --system` with a config from `sudo mbnc setup` (\"This whole machine\")."
        );
    }
    println!("{}", log_hint(system));
    println!("Check it with `mbnc doctor`.");
    Ok(())
}

/// Without lingering, systemd stops user services at logout and doesn't
/// start them at boot.
fn ensure_linger() {
    let Ok(user) = std::env::var("USER") else { return };
    let out =
        std::process::Command::new("loginctl").args(["show-user", &user, "--property=Linger", "--value"]).output();
    if matches!(&out, Ok(o) if String::from_utf8_lossy(&o.stdout).trim() == "yes") {
        return;
    }
    let ok = std::process::Command::new("loginctl")
        .args(["enable-linger", &user])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        println!("Enabled lingering, so mbnc keeps running after you log out and starts at boot.");
    } else {
        println!(
            "To keep mbnc running after you log out and start it at boot, run once:\n    sudo loginctl enable-linger {user}"
        );
    }
}

#[cfg(unix)]
fn owner_of(p: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata(p).ok()?.uid();
    let out = std::process::Command::new("id").args(["-nu", &uid.to_string()]).output().ok()?;
    let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !name.is_empty()).then_some(name)
}

#[cfg(not(unix))]
fn owner_of(_p: &Path) -> Option<String> {
    None
}

/// Running under the Windows service control manager.
#[cfg(windows)]
pub mod windows {
    use super::NAME;
    use crate::config::Config;
    use anyhow::{Context, Result};
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

    static CONFIG: OnceLock<PathBuf> = OnceLock::new();

    windows_service::define_windows_service!(ffi_service_main, service_main);

    /// Hand the process to the service control manager. Blocks until the
    /// service stops.
    pub fn run(config: PathBuf) -> Result<()> {
        let _ = CONFIG.set(config);
        windows_service::service_dispatcher::start(NAME, ffi_service_main)
            .context("connecting to the service control manager (is this running as a service?)")
    }

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = run_service() {
            tracing::error!("service failed: {e:#}");
        }
    }

    fn status(state: ServiceState, accept: ServiceControlAccept, code: u32) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        }
    }

    fn run_service() -> Result<()> {
        let stop = Arc::new(tokio::sync::Notify::new());
        let s = stop.clone();
        let handle = service_control_handler::register(NAME, move |ev| match ev {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                s.notify_one();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        handle.set_service_status(status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            0,
        ))?;
        let result = (|| -> Result<()> {
            let path = CONFIG.get().context("no config path")?;
            let cfg = Config::load(path)?;
            tokio::runtime::Runtime::new()?.block_on(crate::run_until(cfg, async move { stop.notified().await }))
        })();
        let code = if result.is_ok() { 0 } else { 1 };
        handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), code))?;
        result
    }

    /// Restart on failure, and keep the config (which leads to stored
    /// logins) readable only by SYSTEM and Administrators.
    pub(super) fn after_install(cfg: &Config) -> Result<()> {
        let _ = std::process::Command::new("sc.exe")
            .args(["failure", NAME, "reset=", "86400", "actions=", "restart/5000/restart/5000/restart/60000"])
            .status();
        let _ = std::process::Command::new("sc.exe")
            .args(["description", NAME, "mbnc: keeps your MUD/MOO characters connected"])
            .status();
        let dir = crate::config::system_config_dir();
        for d in [dir.as_path(), cfg.data_dir.as_path()] {
            if !d.exists() {
                continue;
            }
            // SIDs rather than names, which are localized: SYSTEM, Administrators.
            let ok = std::process::Command::new("icacls")
                .arg(d)
                .args(["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/T", "/Q"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                eprintln!("Warning: could not restrict access to {}", d.display());
            }
        }
        Ok(())
    }
}
