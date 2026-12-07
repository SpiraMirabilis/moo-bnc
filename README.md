# mbnc: a bouncer for MUDs, MOOs and other M*s

Like an IRC BNC, but for M*s. mbnc keeps your characters connected. When you
reconnect, it replays everything the game sent while you were away, with
timestamps, and then carries on live.

mbnc was written for [Familiar](https://github.com/SpiraMirabilis/familiar),
a MUD/MUSH/MUCK/MOO client for Linux, Windows and macOS (desktop and
terminal). Familiar speaks mbnc's own protocol, so each world in it can just
be switched to "Connect through the bouncer". Any other MUD client works
too, through the telnet door.

* One persistent upstream connection per **(host, port, character)**. If you
  open an existing tuple, mbnc resumes it; if you open a new one, it connects
  and runs your login script.
* Output is buffered while no client is attached. It stays in RAM up to a
  limit, then spills to disk with rotation.
* **Any MUD client works.** Mudlet, TinTin++, MUSHclient or `telnet` connect
  to the *telnet door*, which has a small menu for picking or adding a
  character.
* Clients that want more can use a framed, multiplexed protocol over a single
  TCP+TLS connection, so one connection carries many characters.
  [Familiar](https://github.com/SpiraMirabilis/familiar) uses it. The spec is
  in [docs/PROTOCOL.md](docs/PROTOCOL.md), and the `mbnc-proto` crate holds the
  types.
* mbnc handles telnet negotiation itself: it refuses MCCP, answers TTYPE and
  NAWS, and replays option state (ECHO, GMCP, ...) to clients on attach.
* If the M* drops you while you're away, mbnc reconnects and logs back in.
  Sessions also survive a restart of the bouncer.

## Quick start

Linux and macOS:

```sh
curl -fsSL https://github.com/SpiraMirabilis/moo-bnc/releases/latest/download/install.sh | sh
mbnc setup                # a few questions; it can also start mbnc at boot
mbnc info                 # what to type into your MUD client
```

Windows, Debian/Fedora packages, Docker and building from source are covered
in [docs/INSTALL.md](docs/INSTALL.md).

`mbnc setup` is a full-screen wizard (arrow keys, Enter, Esc to go back).
It asks where you'll connect from:

1. **Only this computer.** It listens on 127.0.0.1, so no certificate is needed.
2. **Your other devices over [Tailscale](https://tailscale.com).** It listens
   on the machine's tailnet address and gets a real certificate from
   Tailscale, which it renews itself.
3. **Anywhere.** It asks which certificate to use:
   * a new one from **Let's Encrypt** for your domain, renewed automatically
     (`--letsencrypt bnc.example.com --accept-terms`);
   * one **certbot** already manages on this machine (`--certbot bnc.example.com`);
   * a **self-signed** one (`mbnc info` shows its fingerprint);
   * or your own files (`--cert`/`--key`).

For scripts, `mbnc init` takes the same answers as flags (shown above in
parentheses; see `mbnc init --help`), and `mbnc service install` sets up the
background service.

`mbnc doctor` checks the whole setup and says how to fix anything wrong.
`mbnc passwd` changes the password.

## Connecting with Familiar

[Familiar](https://github.com/SpiraMirabilis/familiar) connects with mbnc's
framed protocol, not the telnet door. Each world gets its own session, and
Familiar sends the character's login for you. Tell it about the bouncer once,
in `~/.config/familiar/config.toml`, using the host, port and TLS setting from
`mbnc info`:

```toml
[bouncer]
host = "bnc.example.ts.net"
port = 7777
tls = true                  # if you use tailnet, it is safe that this is false.
verify_certificate = true
password = "..."
```

Then turn on **Connect through the bouncer** in a world's settings (or set
`bouncer = true` under its `[[world]]`). The first time you connect, mbnc
connects to the game and runs the character's login; after that, connecting
resumes the session and replays what you missed. In Familiar:

* `/disconnect` detaches and leaves the character online.
* `/bnc` lists the bouncer's sessions.
* `/bnc reconnect` makes mbnc reconnect to the game.
* `/bnc close` logs off and makes mbnc forget the session.

See [Familiar's README](https://github.com/SpiraMirabilis/familiar#bouncer)
for more.

## Connecting with another MUD client

Point Mudlet, TinTin++, MUSHclient or plain `telnet` at the **telnet door**
(port 7778 by default):

1. Log in with the bouncer password.
2. Type `open` and answer the questions to add a game and character. mbnc
   connects, logs in for you, and keeps you connected.
3. Next time, type the session's number to pick up where you left off. Output
   you missed is replayed, with timestamps.

While playing, `/mbnc help` lists the bouncer commands (`/mbnc detach`,
`/mbnc switch 2`, ...). To skip the menu, have your client send
`connect <password> <character>` as soon as it connects. Client-specific
setup is in [docs/CLIENTS.md](docs/CLIENTS.md).

## Layout

```
mbnc-proto/   wire format: frames + JSON control messages (depend on this from your client)
mbnc/         the server (lib + `mbnc` binary) and `mbnc-cli`, a bare-bones test client
docs/         INSTALL, CLIENTS (MUD client setup), TROUBLESHOOTING, PROTOCOL (framed protocol)
install/      install.sh / install.ps1 (attached to each release)
docker/       release Dockerfile and entrypoint (the top-level Dockerfile builds from source)
packaging/    systemd unit and scripts for the .deb/.rpm packages
contrib/      a hand-written systemd user unit
```

## Configuration details

[mbnc.example.toml](mbnc.example.toml) documents every option. mbnc looks
for its config in these places, in order: `-c PATH`, `$MBNC_CONFIG`,
`./mbnc.toml`, your user config directory, then the system one
(`/etc/mbnc/mbnc.toml`).

### TLS

* **`[tls] source = "tailscale"`** (what `mbnc setup` sets up for Tailscale).
  Enable HTTPS certificates for the tailnet in the admin console. If mbnc
  doesn't run as root, also run `sudo tailscale set --operator=$USER` once.
  mbnc then fetches the `*.ts.net` certificate at start and renews it daily.
  Clients connect to `<machine>.<tailnet>.ts.net` and verify the certificate
  normally.
* **`[tls] source = "letsencrypt"`** with `domain = "..."` and
  `accept_terms = true`. mbnc gets the certificate itself (ACME HTTP-01) and
  renews it in the background when a third of its lifetime is left. The
  domain must resolve to this machine and port 80 must reach mbnc while a
  certificate is issued (`acme_listen`, default `0.0.0.0:80`); if a web
  server already owns port 80, set `acme_webroot` to its document root
  instead. `mbnc tls show` shows the certificate; `mbnc tls renew` renews now
  and prints any error. Try `staging = true` first if you're unsure.
* **An existing certbot certificate.** `sudo mbnc tls certbot <domain>`
  copies it from `/etc/letsencrypt` to `data_dir/tls/`, readable by the user
  mbnc runs as, and installs a certbot deploy hook that copies every renewal.
  Point `cert`/`key` at the copies (the command prints the lines).
* **`cert` / `key` files.** Any PEM certificate works. mbnc re-reads the files
  when they change, so renewing with certbot or a timer needs no restart.
* **`[tls] source = "self-signed"`.** mbnc generates a certificate on first
  start. Clients check its fingerprint, which `mbnc info` prints; for
  `mbnc-cli`, use `--pin`.
* **No TLS.** This is allowed automatically when every listener is on
  127.0.0.1. Otherwise it needs `allow_plaintext = true`, which is reasonable
  when the port is only reachable over WireGuard/Tailscale or an SSH tunnel.

### Binding to a Tailscale or VPN address

If `listen` is an address that doesn't exist yet, for example at boot before
`tailscaled` is up, mbnc logs that it's waiting and binds once the address
appears. No special service ordering is needed.

### Running in the background

`mbnc service install` sets up a systemd, launchd or Windows service,
depending on the platform. [contrib/mbnc.service](contrib/mbnc.service) is a
hand-written systemd user unit, if you'd rather install one yourself.

## Trying it with mbnc-cli

```sh
export MBNC_PASSWORD=...
mbnc-cli -s host:7777 --tls open moo.example.org 7777 Bob --login login.json   # framed protocol, for testing
mbnc-cli -s host:7777 --tls list
mbnc-cli -s host:7777 --tls attach 1
mbnc-cli -s host:7777 --tls close 1
```

where `login.json` is for example `[{"send": "connect Bob hunter2"}]`. Add
`--insecure` for a self-signed bouncer cert. `mbnc-cli` strips telnet and
works line by line; it's meant for testing, not for playing.

## Behaviour notes

* While no client is attached, a dropped M* connection triggers
  auto-reconnect with backoff. While you *are* attached, mbnc does not
  reconnect, because you may have typed `QUIT`. Use `reconnect`.
* `close` forgets a session completely, including its backlog and its stored
  password.
* `data_dir/sessions.json` (mode 0600, in a 0700 dir) stores login scripts,
  **including passwords**, in plain text. That's what makes unattended
  re-login after reconnects and restarts possible.
* Logs go to stderr; filter them with `RUST_LOG`.
* The telnet door and framed clients can be attached to the same session at
  the same time; both see the output.

## Tests

```sh
cargo test
```

`mbnc/tests/end_to_end.rs` runs the real server against a fake MUD. It
covers the login script, MCCP refusal, TTYPE/NAWS, the ECHO passthrough, the
backlog spilled to disk while detached, resuming without a second login,
GMCP forwarding, auto-reconnect while detached, restart persistence, login
delays, `close`, and the telnet door (login, guided `open`, timestamped
replay, `/mbnc` commands, `connect <password> <session>`).
`mbnc/tests/config_and_tls.rs` covers config validation and certificate hot
reload.
