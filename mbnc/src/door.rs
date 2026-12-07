//! The telnet front door: lets an ordinary MUD client (Mudlet, TinTin++,
//! MUSHclient, plain `telnet`, ...) use the bouncer.
//!
//! A door connection behaves like a tiny MUD: it asks for the bouncer
//! password, shows a menu of sessions, and once attached passes the game's
//! telnet stream through untouched. Backlog is replayed with timestamps, and
//! input lines starting with the command prefix (default `/mbnc`) are
//! handled by the bouncer instead of being sent to the game.
//!
//! Internally a door connection is just another client of the session
//! actors: it receives the same [`Frame`]s a framed client would, and turns
//! them back into bytes for the MUD client.

use crate::client::{next_client_id, verify_password};
use crate::config::{Config, TelnetConfig};
use crate::registry::{Opened, Registry};
use crate::session::{ClientTx, SessionHandle};
use crate::telnet::{self, opt, Event, DO, DONT, IAC, SB, SE, WILL, WONT};
use mbnc_proto::{ConnState, Frame, LoginStep, ServerMsg, SessionId, SessionInfo, World};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};
use tracing::{info, warn};

const LOGIN_TIMEOUT: Duration = Duration::from_secs(120);
const AUTH_FAIL_DELAY: Duration = Duration::from_secs(2);
const MAX_AUTH_TRIES: u8 = 3;
const CLIENT_QUEUE: usize = 4096;
/// Longest line accepted while not attached.
const MAX_LINE: usize = 8192;

pub async fn handle<S>(stream: S, peer: SocketAddr, reg: Arc<Registry>, cfg: Arc<Config>)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut rd, wr) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel(CLIENT_QUEUE);
    let tcfg = cfg.telnet.clone().unwrap_or_else(|| TelnetConfig::new(""));
    let tcfg_tz = tcfg.time_zone.clone();
    let mut door = Door {
        id: next_client_id(),
        wr,
        reg,
        cfg,
        tcfg,
        tx,
        kill: Arc::new(Notify::new()),
        parser: telnet::Parser::new(),
        line: Vec::new(),
        mode: Mode::Password { tries: 0 },
        attached: None,
        lines: Lines::default(),
        tz: time_zone(&tcfg_tz),
    };
    info!(client = door.id, %peer, "door: client connected");
    let kill = door.kill.clone();
    let deadline = tokio::time::Instant::now() + LOGIN_TIMEOUT;
    let mut buf = vec![0u8; 16 * 1024];

    let result: std::io::Result<()> = async {
        door.greet().await?;
        loop {
            let authed = !matches!(door.mode, Mode::Password { .. });
            tokio::select! {
                n = rd.read(&mut buf) => {
                    let n = n?;
                    if n == 0 || door.input(&buf[..n]).await? == Flow::Quit {
                        return Ok(());
                    }
                }
                Some(f) = rx.recv() => door.frame(f).await?,
                _ = kill.notified() => {
                    door.say("*** Disconnected: your client could not keep up with the game's output.").await?;
                    return Ok(());
                }
                _ = tokio::time::sleep_until(deadline), if !authed => {
                    door.say("\r\nTimed out.").await?;
                    return Ok(());
                }
            }
        }
    }
    .await;
    match result {
        Ok(()) => info!(client = door.id, %peer, "door: client disconnected"),
        Err(e) => info!(client = door.id, %peer, "door: client disconnected: {e}"),
    }
    if let Some(h) = door.attached.take() {
        h.detach(door.id).await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(5), door.wr.shutdown()).await;
}

#[derive(PartialEq, Eq)]
enum Flow {
    Continue,
    Quit,
}

enum Mode {
    Password { tries: u8 },
    Menu,
    Open(OpenWizard),
    ConfirmClose(SessionId),
    Attached,
}

struct Door<W> {
    id: u64,
    wr: W,
    reg: Arc<Registry>,
    cfg: Arc<Config>,
    tcfg: TelnetConfig,
    tx: mpsc::Sender<Frame>,
    kill: Arc<Notify>,
    /// Telnet parser for input from the MUD client.
    parser: telnet::Parser,
    /// Input not yet ended by a newline.
    line: Vec<u8>,
    mode: Mode,
    attached: Option<SessionHandle>,
    /// Line-start tracking for output, to timestamp backlog lines.
    lines: Lines,
    /// Time zone for timestamps.
    tz: jiff::tz::TimeZone,
}

impl<W: AsyncWrite + Unpin> Door<W> {
    // ----- output -----------------------------------------------------------

    async fn raw(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.wr.write_all(bytes).await?;
        self.wr.flush().await
    }

    /// Write one or more lines of our own text, starting on a fresh line.
    async fn say(&mut self, text: &str) -> std::io::Result<()> {
        let mut out = Vec::new();
        if !self.lines.at_start {
            out.extend_from_slice(b"\r\n");
        }
        for l in text.split('\n') {
            out.extend_from_slice(l.trim_end_matches('\r').as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        self.lines.at_start = true;
        self.raw(&out).await
    }

    /// A question; the answer is typed on the same line.
    async fn ask(&mut self, prompt: &str) -> std::io::Result<()> {
        let mut out = Vec::new();
        if !self.lines.at_start {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(prompt.as_bytes());
        out.push(b' ');
        out.extend_from_slice(&[IAC, telnet::GA]);
        self.lines.at_start = true; // our next output starts after the user's Enter
        self.raw(&out).await
    }

    /// Ask the client to stop (`hide = true`) or resume echoing typed text.
    async fn hide_input(&mut self, hide: bool) -> std::io::Result<()> {
        self.raw(&[IAC, if hide { WILL } else { WONT }, opt::ECHO]).await
    }

    async fn greet(&mut self) -> std::io::Result<()> {
        self.say(&format!("mbnc {}: the M* bouncer", env!("CARGO_PKG_VERSION"))).await?;
        self.hide_input(true).await?;
        self.ask("Bouncer password:").await
    }

    // ----- input ------------------------------------------------------------

    async fn input(&mut self, bytes: &[u8]) -> std::io::Result<Flow> {
        let mut events = Vec::new();
        self.parser.feed(bytes, &mut events);
        if matches!(self.mode, Mode::Attached) {
            return self.attached_input(events).await;
        }
        for ev in events {
            if let Event::Data(d) = ev {
                self.line.extend_from_slice(&d);
            }
        }
        while let Some(pos) = self.line.iter().position(|&b| b == b'\n') {
            let rest = self.line.split_off(pos + 1);
            let line = std::mem::replace(&mut self.line, rest);
            let text = String::from_utf8_lossy(&line).trim_end_matches(['\r', '\n', '\0']).to_string();
            if self.on_line(text).await? == Flow::Quit {
                return Ok(Flow::Quit);
            }
            if matches!(self.mode, Mode::Attached) {
                // Anything typed after the attach command goes to the game.
                let rest = std::mem::take(&mut self.line);
                if !rest.is_empty() {
                    return self.attached_input(vec![Event::Data(rest)]).await;
                }
                break;
            }
        }
        if self.line.len() > MAX_LINE {
            self.line.clear();
            self.say("*** Line too long.").await?;
        }
        Ok(Flow::Continue)
    }

    /// Input while attached: pass it to the session, except command lines.
    async fn attached_input(&mut self, events: Vec<Event>) -> std::io::Result<Flow> {
        let prefix = self.tcfg.command_prefix.clone().into_bytes();
        let mut forward = Vec::new();
        for ev in events {
            let Event::Data(d) = ev else {
                forward.push(ev);
                continue;
            };
            self.line.extend_from_slice(&d);
            // Complete lines: commands are ours, the rest goes to the game.
            while let Some(pos) = self.line.iter().position(|&b| b == b'\n') {
                let rest = self.line.split_off(pos + 1);
                let line = std::mem::replace(&mut self.line, rest);
                if is_command(&line, &prefix) {
                    if !forward.is_empty() && !self.send_to_session(std::mem::take(&mut forward)).await? {
                        return Ok(Flow::Continue);
                    }
                    let text = String::from_utf8_lossy(&line[prefix.len()..]).trim().to_string();
                    let flow = self.attached_command(&text).await?;
                    if flow == Flow::Quit || !matches!(self.mode, Mode::Attached) {
                        self.line.clear();
                        return Ok(flow);
                    }
                } else {
                    forward.push(Event::Data(line));
                }
            }
            // A partial line is held back only while it could still become a
            // command; otherwise it goes out now (character-mode clients).
            if !self.line.is_empty() && !could_be_command(&self.line, &prefix) {
                forward.push(Event::Data(std::mem::take(&mut self.line)));
            }
        }
        if !forward.is_empty() {
            self.send_to_session(forward).await?;
        }
        Ok(Flow::Continue)
    }

    /// Returns false (and drops back to the menu) if the session is gone.
    async fn send_to_session(&mut self, events: Vec<Event>) -> std::io::Result<bool> {
        let Some(h) = &self.attached else { return Ok(false) };
        if h.input(self.id, events).await {
            return Ok(true);
        }
        self.attached = None;
        self.back_to_menu("*** That session no longer exists.").await?;
        Ok(false)
    }

    async fn on_line(&mut self, text: String) -> std::io::Result<Flow> {
        match std::mem::replace(&mut self.mode, Mode::Menu) {
            Mode::Password { tries } => self.on_password(text, tries).await,
            Mode::Menu => self.menu_command(&text).await,
            Mode::Open(w) => self.open_step(w, text).await,
            Mode::ConfirmClose(id) => {
                if text.trim().eq_ignore_ascii_case("yes") {
                    self.close_session(id).await?;
                } else {
                    self.say("Not closed.").await?;
                }
                Ok(Flow::Continue)
            }
            Mode::Attached => unreachable!("attached input is handled separately"),
        }
    }

    // ----- login ------------------------------------------------------------

    async fn on_password(&mut self, text: String, tries: u8) -> std::io::Result<Flow> {
        // `connect <password> [<session>]` lets a client log in automatically.
        let (password, target) = match text.strip_prefix("connect ") {
            Some(rest) => {
                let rest = rest.trim();
                match rest.split_once(char::is_whitespace) {
                    Some((pw, t)) => (pw.to_string(), Some(t.trim().to_string())),
                    None => (rest.to_string(), None),
                }
            }
            None => (text, None),
        };
        if !verify_password(&self.cfg.password_hash, password).await {
            warn!(client = self.id, "door: authentication failed");
            tokio::time::sleep(AUTH_FAIL_DELAY).await;
            let tries = tries + 1;
            if tries >= MAX_AUTH_TRIES {
                self.hide_input(false).await?;
                self.say("\r\nWrong password. Goodbye.").await?;
                return Ok(Flow::Quit);
            }
            self.mode = Mode::Password { tries };
            self.say("\r\nWrong password.").await?;
            self.ask("Bouncer password:").await?;
            return Ok(Flow::Continue);
        }
        self.hide_input(false).await?;
        self.say("").await?;
        info!(client = self.id, "door: authenticated");
        match target {
            Some(t) => {
                if !self.attach_to(&t).await? {
                    self.show_menu().await?;
                }
            }
            None => self.show_menu().await?,
        }
        Ok(Flow::Continue)
    }

    // ----- menu -------------------------------------------------------------

    async fn show_menu(&mut self) -> std::io::Result<()> {
        let sessions = self.sessions().await;
        if sessions.is_empty() {
            self.say("You have no sessions yet. Type `open` to connect to a game.").await?;
        } else {
            self.list(&sessions).await?;
            self.say("Type the number of a session to play it, or `help` for more.").await?;
        }
        Ok(())
    }

    async fn list(&mut self, sessions: &[SessionInfo]) -> std::io::Result<()> {
        if sessions.is_empty() {
            return self.say("No sessions.").await;
        }
        let mut out = String::from("Sessions:");
        for s in sessions {
            out.push_str(&format!("\n  {}", describe(s)));
        }
        self.say(&out).await
    }

    async fn help(&mut self) -> std::io::Result<()> {
        let p = &self.tcfg.command_prefix;
        let text = format!(
            "Commands:\n\
             \x20 list              show your sessions\n\
             \x20 <n> or attach <n> play session <n> (a number, character, or character@host)\n\
             \x20 open              connect a new character to a game\n\
             \x20 reconnect <n>     drop and re-open a session's connection to the game\n\
             \x20 close <n>         forget a session, its backlog and its stored login\n\
             \x20 quit              disconnect from the bouncer\n\
             While playing, type `{p} help` for in-game commands.\n\
             Tip: have your client send `connect <password> <n>` on connect to skip this menu."
        );
        self.say(&text).await
    }

    async fn menu_command(&mut self, text: &str) -> std::io::Result<Flow> {
        let text = text.trim();
        let (cmd, arg) = match text.split_once(char::is_whitespace) {
            Some((c, a)) => (c.to_ascii_lowercase(), a.trim().to_string()),
            None => (text.to_ascii_lowercase(), String::new()),
        };
        match cmd.as_str() {
            "" => {}
            "help" | "?" => self.help().await?,
            "list" | "l" | "ls" => {
                let s = self.sessions().await;
                self.list(&s).await?;
            }
            "quit" | "exit" | "logout" | "bye" => {
                self.say("Goodbye. Your sessions stay connected.").await?;
                return Ok(Flow::Quit);
            }
            "open" | "new" | "add" => {
                let w = OpenWizard::default();
                self.ask(w.prompt()).await?;
                self.mode = Mode::Open(w);
            }
            "attach" | "a" | "play" | "switch" if !arg.is_empty() => {
                self.attach_to(&arg).await?;
            }
            "reconnect" if !arg.is_empty() => {
                if let Some((id, _)) = self.resolve(&arg).await? {
                    match self.reg.get(id) {
                        Some(h) if h.reconnect().await => self.say(&format!("Reconnecting #{id}.")).await?,
                        _ => self.say("That session no longer exists.").await?,
                    }
                }
            }
            "close" | "rm" | "delete" if !arg.is_empty() => {
                if let Some((id, info)) = self.resolve(&arg).await? {
                    self.say(&format!(
                        "Close {}? This forgets its backlog and stored login. Type `yes` to confirm.",
                        describe(&info)
                    ))
                    .await?;
                    self.mode = Mode::ConfirmClose(id);
                }
            }
            _ if text.trim_start_matches('#').parse::<SessionId>().is_ok() => {
                self.attach_to(text).await?;
            }
            "attach" | "a" | "play" | "switch" | "reconnect" | "close" | "rm" | "delete" => {
                self.say(&format!("Which session? e.g. `{cmd} 1`")).await?;
            }
            _ => self.say("Unknown command. Type `help`.").await?,
        }
        Ok(Flow::Continue)
    }

    async fn close_session(&mut self, id: SessionId) -> std::io::Result<()> {
        match self.reg.remove(id) {
            Ok(Some(h)) => {
                h.close("closed from the telnet door".into()).await;
                self.say(&format!("Closed #{id}.")).await
            }
            Ok(None) => self.say("That session no longer exists.").await,
            Err(e) => self.say(&format!("Could not close #{id}: {e:#}")).await,
        }
    }

    // ----- sessions ---------------------------------------------------------

    async fn sessions(&self) -> Vec<SessionInfo> {
        let mut v = Vec::new();
        for h in self.reg.all() {
            if let Some(i) = h.info().await {
                v.push(i);
            }
        }
        v.sort_by_key(|s| s.session);
        v
    }

    /// Find a session by id, character, or character@host. Tells the user
    /// and returns None if there's no unique match.
    async fn resolve(&mut self, arg: &str) -> std::io::Result<Option<(SessionId, SessionInfo)>> {
        let sessions = self.sessions().await;
        match find_session(&sessions, arg) {
            Ok(s) => Ok(Some((s.session, s.clone()))),
            Err(msg) => {
                self.say(&msg).await?;
                Ok(None)
            }
        }
    }

    async fn attach_to(&mut self, arg: &str) -> std::io::Result<bool> {
        let Some((id, _)) = self.resolve(arg).await? else { return Ok(false) };
        let Some(h) = self.reg.get(id) else {
            self.say("That session no longer exists.").await?;
            return Ok(false);
        };
        self.attach(h).await
    }

    async fn attach(&mut self, h: SessionHandle) -> std::io::Result<bool> {
        if let Some(old) = self.attached.take() {
            old.detach(self.id).await;
            self.reset_client_telnet().await?;
        }
        let client = ClientTx { id: self.id, tx: self.tx.clone(), kill: self.kill.clone() };
        if !h.attach(client, None, false).await {
            self.say("That session no longer exists.").await?;
            self.mode = Mode::Menu;
            return Ok(false);
        }
        self.attached = Some(h);
        self.mode = Mode::Attached;
        self.lines = Lines::default();
        Ok(true)
    }

    async fn detach(&mut self, message: &str) -> std::io::Result<()> {
        if let Some(h) = self.attached.take() {
            h.detach(self.id).await;
        }
        self.back_to_menu(message).await
    }

    async fn back_to_menu(&mut self, message: &str) -> std::io::Result<()> {
        self.mode = Mode::Menu;
        self.line.clear();
        self.reset_client_telnet().await?;
        self.say(message).await?;
        self.say("Type `list` to see your sessions, or `help`.").await
    }

    /// Undo option state the game may have left on in the client.
    async fn reset_client_telnet(&mut self) -> std::io::Result<()> {
        self.raw(&[IAC, WONT, opt::ECHO]).await
    }

    async fn attached_command(&mut self, text: &str) -> std::io::Result<Flow> {
        let (cmd, arg) = match text.split_once(char::is_whitespace) {
            Some((c, a)) => (c.to_ascii_lowercase(), a.trim().to_string()),
            None => (text.to_ascii_lowercase(), String::new()),
        };
        let p = self.tcfg.command_prefix.clone();
        match cmd.as_str() {
            "detach" | "menu" => self.detach("*** Detached. The session stays connected.").await?,
            "quit" | "exit" => {
                self.say("*** Goodbye. Your sessions stay connected.").await?;
                return Ok(Flow::Quit);
            }
            "list" | "ls" => {
                let s = self.sessions().await;
                self.list(&s).await?;
            }
            "switch" | "attach" if !arg.is_empty() => {
                self.attach_to(&arg).await?;
            }
            "reconnect" => {
                if let Some(h) = &self.attached {
                    h.reconnect().await;
                }
            }
            _ => {
                self.say(&format!(
                    "*** mbnc commands while playing:\n\
                     ***   {p} detach        back to the session menu (the game stays connected)\n\
                     ***   {p} switch <n>    play another session\n\
                     ***   {p} list          show your sessions\n\
                     ***   {p} reconnect     drop and re-open this session's connection\n\
                     ***   {p} quit          disconnect from the bouncer"
                ))
                .await?
            }
        }
        Ok(Flow::Continue)
    }

    // ----- frames from the session ------------------------------------------

    async fn frame(&mut self, f: Frame) -> std::io::Result<()> {
        let current = self.attached.as_ref().map(|h| h.id);
        match f {
            Frame::Data { session, bytes } if Some(session) == current => {
                let mut out = Vec::with_capacity(bytes.len());
                self.lines.feed(&bytes, None, &mut out);
                self.raw(&out).await
            }
            Frame::Backlog { session, ts_ms, bytes } if Some(session) == current => {
                let stamp =
                    self.tcfg.backlog_timestamps.then(|| format!("[{}] ", fmt_time(ts_ms, &self.tz)).into_bytes());
                let mut out = Vec::with_capacity(bytes.len() + 64);
                self.lines.feed(&bytes, stamp.as_deref(), &mut out);
                self.raw(&out).await
            }
            Frame::Data { .. } | Frame::Backlog { .. } => Ok(()),
            Frame::Control(_) => {
                let Ok(msg) = f.parse_server() else { return Ok(()) };
                self.control(msg, current).await
            }
        }
    }

    async fn control(&mut self, msg: ServerMsg, current: Option<SessionId>) -> std::io::Result<()> {
        match msg {
            ServerMsg::Attached { info, created, .. } if Some(info.session) == current => {
                let what = if created { "Connecting" } else { "Attached to" };
                self.say(&format!("*** {what} {}", describe(&info))).await
            }
            ServerMsg::BacklogEnd { session, bytes, truncated } if Some(session) == current => {
                let p = &self.tcfg.command_prefix;
                let msg = match (bytes, truncated) {
                    (0, _) => format!("*** Type `{p} help` for bouncer commands."),
                    (_, false) => format!("*** End of backlog Type `{p} help` for bouncer commands."),
                    (_, true) => format!(
                        "*** End of backlog (older output was dropped). \
                         Type `{p} help` for bouncer commands."
                    ),
                };
                self.say(&msg).await
            }
            ServerMsg::Notice { session, ts_ms, message } if Some(session) == current => {
                self.say(&format!("*** [{}] {message}", fmt_time(ts_ms, &self.tz))).await
            }
            ServerMsg::Status { session, state, message } if Some(session) == current => {
                let state = match state {
                    ConnState::Connected => "connected",
                    ConnState::Connecting => "connecting",
                    ConnState::Disconnected => "disconnected",
                };
                match message {
                    Some(m) => self.say(&format!("*** {state}: {m}")).await,
                    None => self.say(&format!("*** {state}")).await,
                }
            }
            ServerMsg::Error { message, .. } => self.say(&format!("*** {message}")).await,
            ServerMsg::Closed { session, reason } if Some(session) == current => {
                self.attached = None;
                self.back_to_menu(&format!("*** Session closed: {reason}")).await
            }
            ServerMsg::Detached { session, reason } if Some(session) == current => {
                self.attached = None;
                self.back_to_menu(&format!("*** Detached: {reason}")).await
            }
            _ => Ok(()),
        }
    }

    // ----- `open` wizard ----------------------------------------------------

    async fn open_step(&mut self, mut w: OpenWizard, text: String) -> std::io::Result<Flow> {
        let t = text.trim();
        if t.eq_ignore_ascii_case("cancel") {
            self.hide_input(false).await?;
            self.say("Cancelled.").await?;
            return Ok(Flow::Continue);
        }
        let err = match w.step {
            OpenStep::Host => {
                let (host, port) = split_host_port(t);
                if host.is_empty() {
                    Some("Please type the game's address, or `cancel`.")
                } else {
                    w.host = host;
                    w.step = match port {
                        Some(p) => {
                            w.port = p;
                            OpenStep::Tls
                        }
                        None => OpenStep::Port,
                    };
                    None
                }
            }
            OpenStep::Port => match t.parse::<u16>() {
                Ok(p) if p > 0 => {
                    w.port = p;
                    w.step = OpenStep::Tls;
                    None
                }
                _ => Some("That's not a port number (1-65535)."),
            },
            OpenStep::Tls => match yes_no(t, false) {
                Some(v) => {
                    w.tls = v;
                    w.step = if v { OpenStep::Verify } else { OpenStep::Character };
                    None
                }
                None => Some("Please answer y or n."),
            },
            OpenStep::Verify => match yes_no(t, true) {
                Some(v) => {
                    w.verify = v;
                    w.step = OpenStep::Character;
                    None
                }
                None => Some("Please answer y or n."),
            },
            OpenStep::Character => {
                if t.is_empty() {
                    Some("Please type a character name.")
                } else {
                    w.character = t.to_string();
                    w.step = OpenStep::Style;
                    None
                }
            }
            OpenStep::Style => match t {
                "1" => {
                    w.step = OpenStep::OneLine;
                    None
                }
                "2" => {
                    w.step = OpenStep::Password;
                    None
                }
                "3" => return self.finish_open(w, Vec::new()).await,
                _ => Some("Please type 1, 2 or 3."),
            },
            OpenStep::OneLine => {
                if t.is_empty() {
                    Some("Please type the login command, or `cancel`.")
                } else {
                    let steps = vec![LoginStep { expect: None, send: t.to_string(), delay_ms: Some(1000) }];
                    return self.finish_open(w, steps).await;
                }
            }
            OpenStep::Password => {
                // Most MUDs print a banner, then ask for the name, then for the
                // password. Name prompts vary too much to match, so send the
                // name after a short pause, then wait for "password".
                let steps = vec![
                    LoginStep { expect: None, send: w.character.clone(), delay_ms: Some(1500) },
                    LoginStep { expect: Some("assword".into()), send: text, delay_ms: None },
                ];
                return self.finish_open(w, steps).await;
            }
        };
        if let Some(e) = err {
            self.say(e).await?;
        }
        self.hide_input(w.step.secret()).await?;
        self.ask(w.prompt()).await?;
        self.mode = Mode::Open(w);
        Ok(Flow::Continue)
    }

    async fn finish_open(&mut self, w: OpenWizard, login: Vec<LoginStep>) -> std::io::Result<Flow> {
        self.hide_input(false).await?;
        let world = World { host: w.host, port: w.port, tls: w.tls, verify_cert: w.verify };
        match self.reg.open(world, w.character, Some(login), None) {
            Ok(Opened::Created(h)) => {
                self.say("Saved. The bouncer will keep this character connected and log back in for you.").await?;
                self.attach(h).await?;
            }
            Ok(Opened::Existing(h, spec)) => {
                self.say("You already had that session; updated its login.").await?;
                h.update(spec).await;
                h.connect().await;
                self.attach(h).await?;
            }
            Err(e) => self.say(&format!("Could not open the session: {e:#}")).await?,
        }
        Ok(Flow::Continue)
    }
}

// ----- `open` wizard state -------------------------------------------------

#[derive(Default)]
struct OpenWizard {
    step: OpenStep,
    host: String,
    port: u16,
    tls: bool,
    verify: bool,
    character: String,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum OpenStep {
    #[default]
    Host,
    Port,
    Tls,
    Verify,
    Character,
    Style,
    OneLine,
    Password,
}

impl OpenStep {
    /// Steps whose answer is a secret: ask the client not to echo it.
    fn secret(self) -> bool {
        matches!(self, OpenStep::OneLine | OpenStep::Password)
    }
}

impl OpenWizard {
    fn prompt(&self) -> &'static str {
        match self.step {
            OpenStep::Host => "Game address (e.g. moo.example.org:7777), or `cancel`:",
            OpenStep::Port => "Port:",
            OpenStep::Tls => "Connect to the game with TLS/SSL? (y/N):",
            OpenStep::Verify => "Check the game's certificate? Answer n if it uses a self-signed one. (Y/n):",
            OpenStep::Character => "Character name:",
            OpenStep::Style => {
                "How do you log in to this game?\r\n\
                 \x20 1) with one command, like `connect Bob secret` (most MOOs and MUSHes)\r\n\
                 \x20 2) the game asks for my name, then my password (most MUDs)\r\n\
                 \x20 3) I'll log in myself each time\r\n\
                 Choice (1-3):"
            }
            OpenStep::OneLine => "Type the login command. It's stored on the bouncer so it can log back in for you:",
            OpenStep::Password => "Password (stored on the bouncer so it can log back in for you):",
        }
    }
}

// ----- helpers -------------------------------------------------------------

/// The configured time zone, else the system's.
fn time_zone(name: &Option<String>) -> jiff::tz::TimeZone {
    name.as_deref()
        .and_then(|n| jiff::tz::TimeZone::get(n).inspect_err(|e| warn!("[telnet] time_zone {n:?}: {e}")).ok())
        .unwrap_or_else(jiff::tz::TimeZone::system)
}

fn is_command(line: &[u8], prefix: &[u8]) -> bool {
    line.starts_with(prefix) && line.get(prefix.len()).is_none_or(|b| b.is_ascii_whitespace())
}

fn could_be_command(partial: &[u8], prefix: &[u8]) -> bool {
    if partial.len() <= prefix.len() {
        prefix.starts_with(partial)
    } else {
        partial.starts_with(prefix) && partial[prefix.len()].is_ascii_whitespace()
    }
}

fn yes_no(t: &str, default: bool) -> Option<bool> {
    match t.to_ascii_lowercase().as_str() {
        "" => Some(default),
        "y" | "yes" => Some(true),
        "n" | "no" => Some(false),
        _ => None,
    }
}

/// "host:port", "host port", "[v6]:port" or plain "host".
fn split_host_port(t: &str) -> (String, Option<u16>) {
    let t = t.trim();
    if let Some((h, p)) = t.split_once(char::is_whitespace) {
        return (h.to_string(), p.trim().parse().ok().filter(|&p| p > 0));
    }
    if let Some(rest) = t.strip_prefix('[') {
        if let Some((h, p)) = rest.split_once("]:") {
            return (h.to_string(), p.parse().ok().filter(|&p| p > 0));
        }
    }
    match t.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => match p.parse() {
            Ok(p) if p > 0 => (h.to_string(), Some(p)),
            _ => (t.to_string(), None),
        },
        _ => (t.to_string(), None),
    }
}

fn describe(s: &SessionInfo) -> String {
    let state = match s.state {
        ConnState::Connected => "connected",
        ConnState::Connecting => "connecting",
        ConnState::Disconnected => "disconnected",
    };
    let mut d = format!("#{} {}@{}:{} ({state}", s.session, s.character, s.host, s.port);
    if s.backlog_bytes > 0 {
        d.push_str(&format!(", {} new", human_bytes(s.backlog_bytes)));
    }
    d.push(')');
    d
}

fn human_bytes(n: u64) -> String {
    match n {
        n if n >= 1 << 20 => format!("{:.1} MB", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => format!("{} KB", n >> 10),
        n => format!("{n} bytes"),
    }
}

/// Find a session by `#id`/`id`, `character@host`, or `character`.
pub fn find_session<'a>(sessions: &'a [SessionInfo], arg: &str) -> Result<&'a SessionInfo, String> {
    let arg = arg.trim();
    if let Ok(id) = arg.trim_start_matches('#').parse::<SessionId>() {
        return sessions.iter().find(|s| s.session == id).ok_or_else(|| format!("There's no session #{id}."));
    }
    let matches: Vec<&SessionInfo> = match arg.split_once('@') {
        Some((c, h)) => {
            sessions.iter().filter(|s| s.character.eq_ignore_ascii_case(c) && s.host.eq_ignore_ascii_case(h)).collect()
        }
        None => sessions.iter().filter(|s| s.character.eq_ignore_ascii_case(arg)).collect(),
    };
    match matches.as_slice() {
        [one] => Ok(one),
        [] => Err(format!("No session matches `{arg}`. Type `list` to see them.")),
        many => Err(format!(
            "`{arg}` matches more than one session: {}. Use the number instead.",
            many.iter().map(|s| format!("#{}", s.session)).collect::<Vec<_>>().join(", ")
        )),
    }
}

/// "HH:MM", or "MM-DD HH:MM" for anything over 20 hours old, in `tz`.
fn fmt_time(ts_ms: i64, tz: &jiff::tz::TimeZone) -> String {
    let Ok(ts) = jiff::Timestamp::from_millisecond(ts_ms) else { return "??:??".into() };
    let age = crate::session::now_ms() - ts_ms;
    let fmt = if age > 20 * 3600 * 1000 { "%m-%d %H:%M" } else { "%H:%M" };
    ts.to_zoned_datetime(tz.clone()).strftime(fmt).to_string()
}

/// Tracks line starts in the outgoing telnet stream (skipping telnet
/// commands), so replayed backlog lines can be prefixed with a timestamp.
struct Lines {
    state: LState,
    /// True when the next text byte begins a new line.
    at_start: bool,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum LState {
    #[default]
    Normal,
    Iac,
    Verb,
    Sb,
    SbIac,
}

impl Lines {
    fn feed(&mut self, input: &[u8], stamp: Option<&[u8]>, out: &mut Vec<u8>) {
        for &b in input {
            self.state = match self.state {
                LState::Normal if b == IAC => LState::Iac,
                LState::Normal => {
                    if self.at_start && b != b'\r' && b != b'\n' {
                        if let Some(s) = stamp {
                            out.extend_from_slice(s);
                        }
                        self.at_start = false;
                    }
                    if b == b'\n' {
                        self.at_start = true;
                    }
                    LState::Normal
                }
                LState::Iac => match b {
                    WILL | WONT | DO | DONT => LState::Verb,
                    SB => LState::Sb,
                    _ => LState::Normal,
                },
                LState::Verb => LState::Normal,
                LState::Sb if b == IAC => LState::SbIac,
                LState::Sb => LState::Sb,
                LState::SbIac if b == SE => LState::Normal,
                LState::SbIac => LState::Sb,
            };
            out.push(b);
        }
    }
}

impl Default for Lines {
    fn default() -> Self {
        Lines { state: LState::Normal, at_start: true }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_lines_not_telnet() {
        let mut l = Lines::default();
        let mut out = Vec::new();
        let input = [b"hi\r\n".as_slice(), &[IAC, SB, opt::GMCP, b'x', b'\n', IAC, SE], b"\r\nthere"].concat();
        l.feed(&input, Some(b"[t] "), &mut out);
        let expect = [b"[t] hi\r\n".as_slice(), &[IAC, SB, opt::GMCP, b'x', b'\n', IAC, SE], b"\r\n[t] there"].concat();
        assert_eq!(out, expect);
        assert!(!l.at_start);
    }

    #[test]
    fn command_detection() {
        let p = b"/mbnc";
        assert!(is_command(b"/mbnc detach\r\n", p));
        assert!(is_command(b"/mbnc\r\n", p));
        assert!(!is_command(b"/mbncx\r\n", p));
        assert!(could_be_command(b"/mb", p));
        assert!(could_be_command(b"/mbnc det", p));
        assert!(!could_be_command(b"look", p));
        assert!(!could_be_command(b"/mbncx", p));
    }

    #[test]
    fn host_port_forms() {
        assert_eq!(split_host_port("moo.example.org:7777"), ("moo.example.org".into(), Some(7777)));
        assert_eq!(split_host_port("moo.example.org 7777"), ("moo.example.org".into(), Some(7777)));
        assert_eq!(split_host_port("moo.example.org"), ("moo.example.org".into(), None));
        assert_eq!(split_host_port("[::1]:23"), ("::1".into(), Some(23)));
        assert_eq!(split_host_port("::1"), ("::1".into(), None));
    }
}
