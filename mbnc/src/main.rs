use anyhow::Result;
use clap::{Parser, Subcommand};
use mbnc::{config, doctor, service, setup, tlscmd};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "mbnc",
    version,
    about = "A bouncer for MUDs, MOOs and other M*s",
    after_help = "First time? Run `mbnc setup`."
)]
struct Cli {
    /// Path to the config file. By default mbnc looks for $MBNC_CONFIG,
    /// ./mbnc.toml, then your user config directory, then the system one.
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the bouncer (default).
    Run {
        /// Append logs to this file instead of writing them to stderr.
        #[arg(long)]
        log_file: Option<PathBuf>,
        /// Run under the Windows service control manager.
        #[arg(long, hide = true)]
        service: bool,
    },
    /// Run mbnc in the background, started at boot (systemd, launchd,
    /// Windows services).
    #[command(subcommand)]
    Service(service::ServiceCmd),
    /// Certificate chores: show it, renew from Let's Encrypt, use certbot's.
    #[command(subcommand)]
    Tls(tlscmd::TlsCmd),
    /// Set mbnc up with a full-screen wizard (the easy way).
    Setup,
    /// Create a config file from flags, for scripts (`mbnc setup` asks instead).
    Init(setup::InitArgs),
    /// Check the config, certificate, data directory and listeners.
    Doctor,
    /// Show how to connect a client to this bouncer.
    Info,
    /// Change the bouncer password.
    Passwd {
        /// Read the new password from stdin instead of prompting.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Read a password and print an argon2 hash for `password_hash`.
    HashPassword,
    /// Parse and validate the config file, then exit.
    CheckConfig,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let explicit = cli.config.as_deref();
    // Plain `mbnc` with nothing set up yet, at a terminal: start the wizard.
    if cli.cmd.is_none() && config::locate(explicit).is_err() {
        use std::io::IsTerminal;
        if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
            return setup::wizard(explicit);
        }
    }
    match cli.cmd.unwrap_or(Cmd::Run { log_file: None, service: false }) {
        Cmd::Setup => setup::wizard(explicit),
        Cmd::Service(cmd) => service::run(cmd, explicit),
        Cmd::Tls(cmd) => tlscmd::run(cmd, explicit),
        Cmd::Init(args) => {
            let path = match explicit {
                Some(p) => p.to_path_buf(),
                None => setup::default_config_path(args.system)?,
            };
            setup::init(&path, args)
        }
        Cmd::Doctor => {
            let ok = tokio::runtime::Runtime::new()?.block_on(doctor::doctor(explicit))?;
            std::process::exit(if ok { 0 } else { 1 });
        }
        Cmd::Info => {
            let cfg = config::Config::load(&config::locate(explicit)?)?;
            doctor::print_connect_info(&cfg);
            Ok(())
        }
        Cmd::Passwd { password_stdin } => setup::passwd(&config::locate(explicit)?, password_stdin),
        Cmd::HashPassword => {
            let pw = setup::read_secret("Password: ")?;
            anyhow::ensure!(!pw.is_empty(), "empty password");
            println!("{}", setup::hash_password(&pw)?);
            Ok(())
        }
        Cmd::CheckConfig => {
            let path = config::locate(explicit)?;
            config::Config::load(&path)?;
            println!("{}: OK", path.display());
            Ok(())
        }
        Cmd::Run { log_file, service } => {
            let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
            match &log_file {
                Some(p) => {
                    if let Some(dir) = p.parent() {
                        std::fs::create_dir_all(dir)?;
                    }
                    let f = std::fs::OpenOptions::new().create(true).append(true).open(p)?;
                    tracing_subscriber::fmt()
                        .with_env_filter(filter)
                        .with_ansi(false)
                        .with_writer(std::sync::Mutex::new(f))
                        .init();
                }
                None => tracing_subscriber::fmt().with_env_filter(filter).init(),
            }
            let path = config::locate(explicit)?;
            tracing::info!(config = %path.display(), "starting");
            if service {
                #[cfg(windows)]
                return service::windows::run(path);
                #[cfg(not(windows))]
                anyhow::bail!("--service is only for Windows");
            }
            let cfg = config::Config::load(&path)?;
            tokio::runtime::Runtime::new()?.block_on(mbnc::run(cfg))
        }
    }
}
