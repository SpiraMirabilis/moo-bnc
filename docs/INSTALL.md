# Installing mbnc

Each section below gets you a running bouncer. Then see
[CLIENTS.md](CLIENTS.md) to connect your MUD client. Releases are published
at <https://github.com/SpiraMirabilis/moo-bnc/releases>.

## Linux and macOS: install script

```sh
curl -fsSL https://github.com/SpiraMirabilis/moo-bnc/releases/latest/download/install.sh | sh
mbnc setup                # a few questions; it can also start mbnc at boot
mbnc info                 # what to type into your MUD client
```

The script installs `mbnc` and `mbnc-cli` into `~/.local/bin` (or
`/usr/local/bin` as root) after checking the download's SHA-256. The Linux
binaries are static, so they run on any distribution.

* **Linux:** the background service is a systemd *user* service. It also
  enables "lingering" so the service keeps running when you log out and
  starts at boot; if that needs root, it prints the `sudo loginctl` command.
* **macOS:** the service is a LaunchAgent, which runs while you're logged in.
  To run at boot without logging in, run `sudo mbnc setup` and choose
  "This whole machine".

## Windows

In PowerShell:

```powershell
irm https://github.com/SpiraMirabilis/moo-bnc/releases/latest/download/install.ps1 | iex
```

Then, in a terminal opened with **Run as administrator**:

```powershell
mbnc setup        # choose "This whole machine"
mbnc info
```

The service runs as the system account and starts at boot. Its config and
sessions live in `C:\ProgramData\mbnc`, readable only by SYSTEM and
Administrators, because they hold your game logins. Logs go to
`C:\ProgramData\mbnc\data\mbnc.log`.

To just try it without a service: `mbnc setup` in an ordinary terminal,
then `mbnc`.

## Debian, Ubuntu, Fedora, ... (packages)

Download the `.deb` or `.rpm` for your CPU from the
[releases page](https://github.com/SpiraMirabilis/moo-bnc/releases/latest), then:

```sh
sudo apt install ./mbnc_*.deb        # or: sudo dnf install ./mbnc-*.rpm
sudo mbnc setup                      # choose "This whole machine"
mbnc info -c /etc/mbnc/mbnc.toml
```

The package runs mbnc as an `mbnc` system user with a hardened systemd unit.
The config is in `/etc/mbnc/mbnc.toml` and data is in `/var/lib/mbnc`. Logs
are in `journalctl -u mbnc`. Upgrading the package restarts the service.
`apt purge mbnc` also deletes the sessions and stored logins.

With `[tls] source = "tailscale"`, let the service user fetch certificates
once: `sudo tailscale set --operator=mbnc`.

## Docker

```sh
curl -fsSLO https://github.com/SpiraMirabilis/moo-bnc/releases/latest/download/docker-compose.yml
# edit MBNC_PASSWORD in docker-compose.yml, then:
docker compose up -d
docker compose exec mbnc mbnc info
```

On first start the container creates `/data/mbnc.toml` from the environment,
so you can remove `MBNC_PASSWORD` afterwards:

* `MBNC_PASSWORD`: the bouncer password.
* `MBNC_ACCESS=internet` (the default): TLS with a self-signed certificate.
  `mbnc info` shows its fingerprint.
* `MBNC_LETSENCRYPT_DOMAIN=bnc.example.com` with `MBNC_ACCEPT_TERMS=yes`
  (and optionally `MBNC_LETSENCRYPT_EMAIL`): a Let's Encrypt certificate,
  renewed automatically. Publish port 80 as well (`-p 80:80`) and point the
  domain at the host.
* `MBNC_ACCESS=local`: no TLS. Use this only when the ports are published on
  127.0.0.1 or reached over a VPN.
* `TZ`: the time zone for backlog timestamps.

Everything lives in the `/data` volume.

## From source

You need [Rust](https://rustup.rs).

```sh
git clone https://github.com/SpiraMirabilis/moo-bnc && cd moo-bnc
cargo install --locked --path mbnc
mbnc setup
```

## Upgrading

Re-run the install script, or install the new package or image, then
restart: `mbnc service stop && mbnc service start` (or
`sudo systemctl restart mbnc`, or `docker compose pull && docker compose up -d`).
Your config and sessions are kept. Sessions reconnect and log back in on
their own.

## Uninstalling

`mbnc service uninstall` removes the service but keeps your config and
sessions. To remove those too, delete the config directory (`mbnc doctor`
shows where it is) and its data directory.

## Checking the setup

`mbnc doctor` checks the config, the certificate, the data directory's
permissions, both listeners and the service, and suggests a fix for anything
wrong. See [TROUBLESHOOTING.md](TROUBLESHOOTING.md).
