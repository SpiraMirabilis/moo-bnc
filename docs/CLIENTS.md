# Using mbnc with your MUD client

mbnc's **telnet door** behaves like a small MUD. Any MUD client can connect to
it: Mudlet, TinTin++, MUSHclient, or plain `telnet`. `mbnc info` prints the
host, port and TLS setting to use.

[Familiar](https://github.com/SpiraMirabilis/familiar) doesn't need the door:
it uses mbnc's framed protocol directly. See
[Connecting with Familiar](../README.md#connecting-with-familiar) in the README.

## The basics

1. Connect your client to the door's host and port (7778 by default). If
   `mbnc info` says TLS/SSL is on, turn on your client's TLS/SSL/"secure"
   option.
2. At `Bouncer password:`, type the bouncer password you chose in `mbnc setup`.
3. You get a menu:

   | command          | what it does                                                     |
   |------------------|------------------------------------------------------------------|
   | `list`           | show your sessions (characters), with how much output is waiting |
   | `1` / `attach 1` | play session 1; also accepts a character name or `name@host`     |
   | `open`           | add a game and character (asks a few questions)                  |
   | `reconnect 1`    | drop and re-open session 1's connection to the game              |
   | `close 1`        | forget session 1, including its backlog and stored login         |
   | `quit`           | disconnect (your characters stay connected)                      |

When you attach, mbnc replays what the game sent while you were away. Each
line is prefixed with the time it arrived, and then live play
continues. If the game drops your character while you're away, mbnc
reconnects and logs back in.

### Adding a game with `open`

mbnc asks for the game's address, whether it uses TLS, your character name,
and how you log in:

1. **One command**, such as `connect Bob secret`, which is typical of MOOs and
   MUSHes.
2. **Name, then password prompts**, which is typical of MUDs. mbnc sends the
   name shortly after connecting, then the password when the game asks for
   it.
3. **Manually.** mbnc stores nothing and you log in yourself. In this case
   mbnc can't log back in after a disconnect.

The login details are stored on the bouncer, in plain text in a file only
its user can read, so that it can log back in without you.

### Commands while playing

Lines that start with `/mbnc` go to the bouncer instead of the game:

| command              | what it does                                       |
|----------------------|----------------------------------------------------|
| `/mbnc help`         | list these commands                                |
| `/mbnc detach`       | back to the menu; the character stays connected    |
| `/mbnc switch 2`     | play session 2 instead                             |
| `/mbnc list`         | show your sessions                                 |
| `/mbnc reconnect`    | drop and re-open this session's game connection    |
| `/mbnc quit`         | disconnect from the bouncer                        |

If `/mbnc` clashes with something in your game, set `command_prefix` in the
config's `[telnet]` section.

## Logging in automatically

Instead of the password, the door also accepts this line, which logs in and
attaches in one step:

```
connect <bouncer password> <session>
```

`<session>` is a number, a character name, or `name@host`. Without it you get
the menu. Most clients can send this line automatically:

* **TinTin++**:
  ```
  #action {Bouncer password:} {connect hunter2 Bob}
  #ssl mbnc bouncer.example.ts.net 7778
  ```
  Use `#session` instead of `#ssl` when the door has no TLS.
* **Mudlet**: create a profile with the door's address and port, and tick
  *Secure* if TLS is on. Leave the profile's character name and password
  empty. Add a trigger on `Bouncer password:` that sends
  `connect <password> <character>`.
* **Other clients**: any trigger, auto-login or "send on connect" feature
  that sends the `connect` line works.

## One door, several characters

Each door connection plays one session at a time. To play two characters at
once, open two connections (two Mudlet profiles, or two TinTin++ sessions),
each with its own `connect <password> <character>`.

## If your client can't do TLS

Run the door without TLS, but only where nobody else can listen in:

* on `127.0.0.1` (the client runs on the same machine), or
* on the Tailscale/VPN address with `[telnet] tls = false` and
  `allow_plaintext = true`, because WireGuard already encrypts that traffic.

## Writing your own client

If you're building a client, the framed protocol in [PROTOCOL.md](PROTOCOL.md)
carries several characters over one connection and delivers backlog with
exact timestamps. The `mbnc-proto` crate has the Rust types.
