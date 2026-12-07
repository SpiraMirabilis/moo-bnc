# Troubleshooting

Start with `mbnc doctor`. Every line it marks `[!!]` comes with a fix. The
common problems:

## "no config file found"

mbnc looks for `$MBNC_CONFIG`, then `./mbnc.toml`, then your user config
directory, then the system one. Create a config with `mbnc setup`, or point at
yours with `mbnc -c /path/to/mbnc.toml ...`. A packaged (`--system`) install
keeps its config in `/etc/mbnc/mbnc.toml`.

## "mbnc isn't running (… is free)"

Start it, either in the foreground with `mbnc` or as a service with
`mbnc service install` / `mbnc service start`. If the service keeps stopping,
read its logs:

* Linux user service: `journalctl --user -u mbnc -e`
* Linux system/package: `journalctl -u mbnc -e`
* macOS and Windows: `mbnc.log` in the data directory

## "the port is in use"

Another program, or a second copy of mbnc, already holds the port. Either
stop it, or change `listen` / `[telnet] listen` in the config.

## "isn't an address of this machine right now"

`listen` names an IP this machine doesn't have. If it's a Tailscale or VPN
address, bring that up: mbnc waits for the address at startup, so you don't
need to restart it. Otherwise fix the address, or use `0.0.0.0` to listen
everywhere.

## Tailscale certificates

* **"`tailscale cert` was refused"**: allow the user mbnc runs as to fetch
  certificates, once: `sudo tailscale set --operator=<that user>`.
* **"HTTPS … not enabled"**: turn on HTTPS certificates under *DNS* in the
  Tailscale admin console.
* Connect to the machine's `*.ts.net` name, not its IP, or the certificate
  won't match.

## Let's Encrypt certificates

`mbnc tls renew` requests a certificate in the foreground and prints the
reason it fails; `mbnc doctor` checks DNS and port 80. Until a certificate
arrives, mbnc serves a temporary self-signed one and retries (from 10
minutes, backing off to 12 hours).

* **"could not validate"**: Let's Encrypt fetches
  `http://<domain>/.well-known/acme-challenge/...` from the internet. Check
  that the domain's A/AAAA record is this machine's *public* address, that
  port 80 is open in the firewall and forwarded by your router, and that it
  reaches `acme_listen` (default `0.0.0.0:80`).
* **"permission denied" on port 80**: ports below 1024 need privileges.
  The packaged system service already has them. Otherwise either run
  `sudo setcap cap_net_bind_service=+ep $(command -v mbnc)` (again after each
  upgrade), or set `acme_listen = "0.0.0.0:8080"` and forward port 80 to
  8080.
* **"something else is listening"** on port 80: a web server runs there. Set
  `acme_webroot` to its document root, or use certbot with that web server
  and `sudo mbnc tls certbot <domain>`.
* **Rate limits**: Let's Encrypt allows only a few failed validations per
  hour. Test with `staging = true`, then remove it; mbnc replaces the staging
  certificate with a real one.
* **certbot**: `mbnc tls certbot` must run as root, since certbot's files
  are root-only. It installs `/etc/letsencrypt/renewal-hooks/deploy/mbnc-<domain>.sh`;
  after `certbot renew` the copy in `data_dir/tls/` updates and mbnc picks it
  up within a minute.

## My MUD client complains about the certificate

With `[tls] source = "self-signed"` that's expected the first time. Accept the
certificate if its fingerprint matches the one `mbnc info` prints. If your
client can't accept it at all, use Let's Encrypt or Tailscale for a real certificate, or run
the door without TLS on 127.0.0.1 or over a VPN (see CLIENTS.md).

## "Wrong password" in the telnet door

This is the *bouncer* password from `mbnc setup`, not your game password.
Change it with `mbnc passwd`, then restart mbnc. After three wrong tries the
door disconnects.

## The game doesn't log me back in

The bouncer replays the login you gave `open`. Check the session's messages
for `login script completed` or a timeout. If the game's prompts are unusual,
use `close` on the session and `open` it again with a different login style,
or log in yourself (style 3).

## Text is garbled or colors are wrong after switching sessions

Some games leave telnet options set in your client. Reconnect your client to
the door, or use one client connection per character.

## Timestamps are in the wrong time zone

They use the bouncer machine's time zone. Set `time_zone = "Europe/Berlin"`
(or your own zone) in the `[telnet]` section. In Docker, set `TZ`.
