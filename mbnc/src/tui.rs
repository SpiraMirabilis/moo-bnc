//! `mbnc setup`: a full-screen setup wizard. It asks the same questions as
//! `mbnc init`'s flags, then hands the answers to `setup::init`, so both
//! paths write the same config.

use crate::config::{self, CONFIG_FILE};
use crate::setup::{Access, InitArgs, DEFAULT_DOOR_PORT, DEFAULT_PORT};
use anyhow::Result;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Paragraph};
use ratatui::Frame;
use std::path::{Path, PathBuf};

/// What the wizard decided.
pub struct Outcome {
    pub path: PathBuf,
    pub args: InitArgs,
    pub install_service: bool,
    pub system: bool,
}

/// Run the wizard. None if the user quit.
pub fn run(explicit: Option<&Path>) -> Result<Option<Outcome>> {
    let mut app = App::new(Env::detect(explicit))?;
    let mut terminal = ratatui::init();
    let result = (|| -> Result<Option<Outcome>> {
        loop {
            terminal.draw(|f| app.draw(f))?;
            if let Event::Key(k) = event::read()? {
                if k.kind != KeyEventKind::Press {
                    continue;
                }
                match app.key(k) {
                    Step::Continue => {}
                    Step::Quit => return Ok(None),
                    Step::Done => return Ok(Some(app.outcome())),
                }
            }
        }
    })();
    ratatui::restore();
    result
}

/// The machine the wizard runs on (separate, so tests can fake it).
pub struct Env {
    pub explicit: Option<PathBuf>,
    /// Running as root/Administrator: offer a machine-wide setup.
    pub can_system: bool,
    /// Ok((dns name, address to listen on)) or why Tailscale can't be used.
    pub tailscale: std::result::Result<(String, String), String>,
    pub user_config: Option<PathBuf>,
    pub user_data: Option<PathBuf>,
    pub system_config: PathBuf,
    pub system_data: PathBuf,
}

impl Env {
    fn detect(explicit: Option<&Path>) -> Env {
        let tailscale = if !crate::tailscale::installed() {
            Err("Tailscale isn't installed on this machine.".into())
        } else {
            match crate::tailscale::self_info() {
                Ok(i) => match crate::tailscale::ipv4(&i).or_else(|| i.ips.first().copied()) {
                    Some(ip) if ip.is_ipv6() => Ok((i.dns_name, format!("[{ip}]"))),
                    Some(ip) => Ok((i.dns_name, ip.to_string())),
                    None => Err("Tailscale has no address for this machine yet.".into()),
                },
                Err(e) => Err(format!("Tailscale isn't running here: {}", first_line(&format!("{e:#}")))),
            }
        };
        Env {
            explicit: explicit.map(Path::to_path_buf),
            can_system: cfg!(windows) || is_root(),
            tailscale,
            user_config: config::user_config_dir().map(|d| d.join(CONFIG_FILE)),
            user_data: config::user_data_dir(),
            system_config: config::system_config_dir().join(CONFIG_FILE),
            system_data: config::system_data_dir(),
        }
    }
}

fn is_root() -> bool {
    #[cfg(unix)]
    {
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    false
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or("")
}

// ----- state -------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Screen {
    Scope,
    Existing,
    Access,
    Cert,
    CertDetails,
    Network,
    Password,
    Review,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cert {
    LetsEncrypt,
    Certbot,
    SelfSigned,
    Files,
}

const ACCESS: [Access; 3] = [Access::Local, Access::Tailscale, Access::Internet];
const CERTS: [Cert; 4] = [Cert::LetsEncrypt, Cert::Certbot, Cert::SelfSigned, Cert::Files];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum F {
    Domain,
    Email,
    Terms,
    ObtainNow,
    CertbotDomain,
    CertPath,
    KeyPath,
    MudAddr,
    ProtoAddr,
    DataDir,
    Password,
    Confirm,
    Service,
}

enum Value {
    Text(Input),
    Secret(Input),
    Check(bool),
}

struct Field {
    id: F,
    label: &'static str,
    help: String,
    value: Value,
}

#[derive(Debug, PartialEq, Eq)]
enum Step {
    Continue,
    Quit,
    Done,
}

struct MenuItem {
    title: String,
    desc: String,
    unavailable: Option<String>,
}

struct App {
    env: Env,
    system: bool,
    screen: Screen,
    history: Vec<Screen>,
    menu: usize,
    focus: usize,
    access: Access,
    cert: Cert,
    defaults_for: Option<(Access, bool)>,
    fields: Vec<Field>,
    error: Option<String>,
}

impl App {
    fn new(env: Env) -> Result<App> {
        let text = |id, label, help: &str| Field { id, label, help: help.into(), value: Value::Text(Input::default()) };
        let secret =
            |id, label, help: &str| Field { id, label, help: help.into(), value: Value::Secret(Input::default()) };
        let check = |id, label, help: &str, on| Field { id, label, help: help.into(), value: Value::Check(on) };
        let fields = vec![
            text(F::Domain, "Domain name", "It must point at this machine, e.g. bnc.example.com"),
            text(F::Email, "Email (optional)", "Let's Encrypt sends expiry warnings here"),
            check(F::Terms, "I agree to the Let's Encrypt Subscriber Agreement", crate::acme::TERMS_URL, false),
            check(F::ObtainNow, "Get the certificate during setup, to check that it works", "", true),
            text(
                F::CertbotDomain,
                "certbot certificate name",
                "Usually the domain; `sudo certbot certificates` lists them",
            ),
            text(F::CertPath, "Certificate file", "PEM, with the full chain"),
            text(F::KeyPath, "Private key file", "PEM"),
            text(F::MudAddr, "Address for MUD clients", "Mudlet, TinTin++, MUSHclient, telnet: the telnet door"),
            text(F::ProtoAddr, "Address for mbnc-protocol clients", "Your own client, or mbnc-cli"),
            text(F::DataDir, "Data directory", "Sessions and backlog are kept here"),
            secret(F::Password, "Password", "You'll type it in your MUD client; it's stored only as a hash"),
            secret(F::Confirm, "Type it again", ""),
            check(
                F::Service,
                "Start mbnc now, and whenever this machine starts",
                "Installs a background service",
                true,
            ),
        ];
        let access = if env.tailscale.is_ok() { Access::Tailscale } else { Access::Local };
        let mut app = App {
            system: env.can_system && cfg!(not(windows)),
            env,
            screen: Screen::Access,
            history: Vec::new(),
            menu: 0,
            focus: 0,
            access,
            cert: Cert::LetsEncrypt,
            defaults_for: None,
            fields,
            error: None,
        };
        let first = if app.env.can_system {
            Screen::Scope
        } else {
            let path = app.path().ok_or_else(|| {
                anyhow::anyhow!("can't work out your config directory (is $HOME set?); run `mbnc setup -c PATH`")
            })?;
            if path.exists() {
                Screen::Existing
            } else {
                Screen::Access
            }
        };
        app.enter(first);
        Ok(app)
    }

    fn path(&self) -> Option<PathBuf> {
        self.env.explicit.clone().or_else(|| {
            if self.system {
                Some(self.env.system_config.clone())
            } else {
                self.env.user_config.clone()
            }
        })
    }

    fn field(&self, id: F) -> &Field {
        self.fields.iter().find(|f| f.id == id).expect("field")
    }

    fn field_mut(&mut self, id: F) -> &mut Field {
        self.fields.iter_mut().find(|f| f.id == id).expect("field")
    }

    fn text(&self, id: F) -> String {
        match &self.field(id).value {
            Value::Text(i) | Value::Secret(i) => i.s.trim().to_string(),
            Value::Check(_) => String::new(),
        }
    }

    fn secret(&self, id: F) -> String {
        match &self.field(id).value {
            Value::Secret(i) => i.s.clone(),
            _ => self.text(id),
        }
    }

    fn checked(&self, id: F) -> bool {
        matches!(self.field(id).value, Value::Check(true))
    }

    fn set_text(&mut self, id: F, s: String) {
        if let Value::Text(i) = &mut self.field_mut(id).value {
            *i = Input::new(s);
        }
    }

    fn is_menu(&self) -> bool {
        matches!(self.screen, Screen::Scope | Screen::Existing | Screen::Access | Screen::Cert)
    }

    fn menu_items(&self) -> Vec<MenuItem> {
        let item = |t: &str, d: &str| MenuItem { title: t.into(), desc: d.into(), unavailable: None };
        match self.screen {
            Screen::Scope => vec![
                item("Just me", "The config goes in your own config directory."),
                item(
                    "This whole machine",
                    if cfg!(windows) {
                        "The config goes in ProgramData and mbnc runs as a Windows service."
                    } else {
                        "The config goes in /etc/mbnc and mbnc runs as a system service, as the `mbnc` user if there is one."
                    },
                ),
            ],
            Screen::Existing => vec![
                item("Start over", "Write a new config. Saved sessions and backlog in the data directory are kept."),
                item("Quit and keep it", "`mbnc passwd` changes the password; `mbnc doctor` checks the setup."),
            ],
            Screen::Access => {
                let mut ts = item(
                    "My other devices, over Tailscale",
                    "Listens on this machine's tailnet address, with a real certificate from Tailscale \
                     that mbnc renews itself. Recommended for a home server.",
                );
                if let Ok((name, _)) = &self.env.tailscale {
                    ts.desc.push_str(&format!(" This machine is {name}."));
                }
                ts.unavailable = self.env.tailscale.as_ref().err().cloned();
                vec![
                    item("Only this computer", "Listens on 127.0.0.1. No certificate needed."),
                    ts,
                    item(
                        "Anywhere on the internet",
                        "Listens on all addresses, with TLS. The ports must be open in the firewall \
                         (and forwarded by your router, at home).",
                    ),
                ]
            }
            Screen::Cert => vec![
                item(
                    "A new certificate from Let's Encrypt",
                    "Free, trusted by every client, renewed automatically. Needs a domain name pointing \
                     here and port 80 reachable while a certificate is issued.",
                ),
                item(
                    "The certificate certbot already manages here",
                    "Copies it from /etc/letsencrypt and installs a hook that copies each renewal. Needs root.",
                ),
                item(
                    "Self-signed",
                    "Works anywhere without a domain. Clients confirm its fingerprint once (`mbnc info` shows it).",
                ),
                item(
                    "Certificate files I already have",
                    "Any PEM certificate and key; mbnc reloads them when they change.",
                ),
            ],
            _ => Vec::new(),
        }
    }

    fn form_fields(&self) -> Vec<F> {
        match self.screen {
            Screen::CertDetails => match self.cert {
                Cert::LetsEncrypt => vec![F::Domain, F::Email, F::Terms, F::ObtainNow],
                Cert::Certbot => vec![F::CertbotDomain],
                Cert::Files => vec![F::CertPath, F::KeyPath],
                Cert::SelfSigned => vec![],
            },
            Screen::Network => vec![F::MudAddr, F::ProtoAddr, F::DataDir],
            Screen::Password => vec![F::Password, F::Confirm],
            Screen::Review if cfg!(windows) && !self.system => vec![],
            Screen::Review => vec![F::Service],
            _ => vec![],
        }
    }

    /// The steps for the breadcrumb, given the choices so far.
    fn plan(&self) -> Vec<(Screen, &'static str)> {
        let mut p = Vec::new();
        if self.env.can_system {
            p.push((Screen::Scope, "For"));
        }
        p.push((Screen::Access, "Access"));
        if self.access == Access::Internet {
            p.push((Screen::Cert, "Certificate"));
            if self.cert != Cert::SelfSigned {
                p.push((Screen::CertDetails, "Details"));
            }
        }
        p.extend([(Screen::Network, "Addresses"), (Screen::Password, "Password"), (Screen::Review, "Review")]);
        p
    }

    // ----- navigation ------------------------------------------------------

    fn enter(&mut self, s: Screen) {
        self.screen = s;
        self.focus = 0;
        self.menu = match s {
            Screen::Scope => self.system as usize,
            Screen::Access => ACCESS.iter().position(|a| *a == self.access).unwrap_or(0),
            Screen::Cert => CERTS.iter().position(|c| *c == self.cert).unwrap_or(0),
            _ => 0,
        };
    }

    fn go(&mut self, s: Screen) -> Step {
        self.history.push(self.screen);
        self.enter(s);
        Step::Continue
    }

    fn back(&mut self) -> Step {
        match self.history.pop() {
            Some(s) => {
                self.enter(s);
                Step::Continue
            }
            None => Step::Quit,
        }
    }

    fn fill_defaults(&mut self) {
        let key = (self.access, self.system);
        if self.defaults_for == Some(key) {
            return;
        }
        let host = match self.access {
            Access::Local => "127.0.0.1".to_string(),
            Access::Tailscale => self.env.tailscale.as_ref().map(|t| t.1.clone()).unwrap_or_default(),
            Access::Internet => "0.0.0.0".to_string(),
        };
        self.set_text(F::MudAddr, format!("{host}:{DEFAULT_DOOR_PORT}"));
        self.set_text(F::ProtoAddr, format!("{host}:{DEFAULT_PORT}"));
        let data = if self.system { Some(self.env.system_data.clone()) } else { self.env.user_data.clone() };
        self.set_text(F::DataDir, data.map(|d| d.to_string_lossy().into_owned()).unwrap_or_default());
        self.defaults_for = Some(key);
    }

    fn key(&mut self, k: KeyEvent) -> Step {
        if k.modifiers.contains(KeyModifiers::CONTROL) && matches!(k.code, KeyCode::Char('c') | KeyCode::Char('q')) {
            return Step::Quit;
        }
        self.error = None;
        if self.is_menu() {
            self.menu_key(k)
        } else {
            self.form_key(k)
        }
    }

    fn menu_key(&mut self, k: KeyEvent) -> Step {
        let n = self.menu_items().len();
        match k.code {
            KeyCode::Up | KeyCode::Char('k') | KeyCode::BackTab => self.menu = (self.menu + n - 1) % n,
            KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => self.menu = (self.menu + 1) % n,
            KeyCode::Char(c @ '1'..='9') if (c as usize - '1' as usize) < n => {
                self.menu = c as usize - '1' as usize;
                return self.choose();
            }
            KeyCode::Enter | KeyCode::Right => return self.choose(),
            KeyCode::Esc | KeyCode::Left => return self.back(),
            _ => {}
        }
        Step::Continue
    }

    fn choose(&mut self) -> Step {
        match self.screen {
            Screen::Scope => {
                self.system = self.menu == 1;
                match self.path() {
                    None => {
                        self.error = Some("Can't work out your config directory (is $HOME set?).".into());
                        Step::Continue
                    }
                    Some(p) if p.exists() => self.go(Screen::Existing),
                    Some(_) => self.go(Screen::Access),
                }
            }
            Screen::Existing if self.menu == 0 => self.go(Screen::Access),
            Screen::Existing => Step::Quit,
            Screen::Access => {
                if let (Access::Tailscale, Err(e)) = (ACCESS[self.menu], &self.env.tailscale) {
                    self.error = Some(e.clone());
                    return Step::Continue;
                }
                self.access = ACCESS[self.menu];
                self.fill_defaults();
                self.go(if self.access == Access::Internet { Screen::Cert } else { Screen::Network })
            }
            Screen::Cert => {
                self.cert = CERTS[self.menu];
                self.go(if self.cert == Cert::SelfSigned { Screen::Network } else { Screen::CertDetails })
            }
            _ => Step::Continue,
        }
    }

    fn form_key(&mut self, k: KeyEvent) -> Step {
        let ids = self.form_fields();
        let n = ids.len();
        if n == 0 {
            return match k.code {
                KeyCode::Enter => self.submit(),
                KeyCode::Esc => self.back(),
                _ => Step::Continue,
            };
        }
        let id = ids[self.focus.min(n - 1)];
        match k.code {
            KeyCode::Tab | KeyCode::Down => self.focus = (self.focus + 1) % n,
            KeyCode::BackTab | KeyCode::Up => self.focus = (self.focus + n - 1) % n,
            KeyCode::Esc => return self.back(),
            KeyCode::Enter if self.focus + 1 < n => self.focus += 1,
            KeyCode::Enter => return self.submit(),
            _ => match &mut self.field_mut(id).value {
                Value::Check(on) => {
                    if matches!(k.code, KeyCode::Char(' ') | KeyCode::Char('x')) {
                        *on = !*on;
                    }
                }
                Value::Text(i) | Value::Secret(i) => {
                    i.key(&k);
                }
            },
        }
        Step::Continue
    }

    /// Check the current form; on success move on.
    fn submit(&mut self) -> Step {
        if let Err((id, msg)) = self.validate() {
            self.error = Some(msg);
            if let Some(i) = self.form_fields().iter().position(|f| *f == id) {
                self.focus = i;
            }
            return Step::Continue;
        }
        match self.screen {
            Screen::CertDetails => self.go(Screen::Network),
            Screen::Network => self.go(Screen::Password),
            Screen::Password => self.go(Screen::Review),
            Screen::Review => Step::Done,
            _ => Step::Continue,
        }
    }

    fn validate(&self) -> std::result::Result<(), (F, String)> {
        let domain = |id| crate::setup::clean_domain(&self.text(id)).map_err(|e| (id, e.to_string()));
        match self.screen {
            Screen::CertDetails => match self.cert {
                Cert::LetsEncrypt => {
                    domain(F::Domain)?;
                    let email = self.text(F::Email);
                    if !email.is_empty() && !email.contains('@') {
                        return Err((F::Email, format!("{email:?} doesn't look like an email address")));
                    }
                    if !self.checked(F::Terms) {
                        return Err((
                            F::Terms,
                            "Let's Encrypt needs you to agree to its terms (Space ticks the box)".into(),
                        ));
                    }
                }
                Cert::Certbot => {
                    domain(F::CertbotDomain)?;
                }
                Cert::Files => {
                    for id in [F::CertPath, F::KeyPath] {
                        let p = self.text(id);
                        if p.is_empty() || !Path::new(&p).is_file() {
                            return Err((id, format!("{} {p:?} isn't a file", self.field(id).label)));
                        }
                    }
                }
                Cert::SelfSigned => {}
            },
            Screen::Network => {
                for id in [F::MudAddr, F::ProtoAddr] {
                    let a = self.text(id);
                    let ok =
                        a.rsplit_once(':').is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0));
                    if !ok {
                        return Err((id, format!("{a:?} should be address:port, like 0.0.0.0:7778")));
                    }
                }
                if self.text(F::MudAddr) == self.text(F::ProtoAddr) {
                    return Err((F::ProtoAddr, "The two addresses must differ".into()));
                }
                if self.text(F::DataDir).is_empty() {
                    return Err((F::DataDir, "Choose a data directory".into()));
                }
            }
            Screen::Password => {
                if self.secret(F::Password).is_empty() {
                    return Err((F::Password, "The password must not be empty".into()));
                }
                if self.secret(F::Password) != self.secret(F::Confirm) {
                    return Err((F::Confirm, "The passwords don't match".into()));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn outcome(&self) -> Outcome {
        let internet = self.access == Access::Internet;
        let is = |c| internet && self.cert == c;
        let opt = |id| Some(self.text(id)).filter(|s| !s.is_empty());
        let install_service = !(cfg!(windows) && !self.system) && self.checked(F::Service);
        Outcome {
            path: self.path().expect("checked at start"),
            system: self.system,
            install_service,
            args: InitArgs {
                access: Some(self.access),
                system: self.system,
                yes: true,
                listen: opt(F::ProtoAddr),
                telnet_listen: opt(F::MudAddr),
                data_dir: opt(F::DataDir).map(PathBuf::from),
                cert: if is(Cert::Files) { opt(F::CertPath).map(PathBuf::from) } else { None },
                key: if is(Cert::Files) { opt(F::KeyPath).map(PathBuf::from) } else { None },
                letsencrypt: if is(Cert::LetsEncrypt) { opt(F::Domain) } else { None },
                email: if is(Cert::LetsEncrypt) { opt(F::Email) } else { None },
                accept_terms: is(Cert::LetsEncrypt) && self.checked(F::Terms),
                certbot: if is(Cert::Certbot) { opt(F::CertbotDomain) } else { None },
                force: true,
                password: Some(self.secret(F::Password)),
                request_now: Some(is(Cert::LetsEncrypt) && self.checked(F::ObtainNow)),
                hide_next_steps: true,
                ..Default::default()
            },
        }
    }

    // ----- drawing -----------------------------------------------------------

    fn draw(&self, f: &mut Frame) {
        let area = f.area();
        let w = area.width.min(86);
        let outer = Rect { x: area.x + (area.width - w) / 2, y: area.y, width: w, height: area.height };
        let hints = if self.is_menu() {
            " ↑↓ choose · Enter next · Esc back · Ctrl-C quit "
        } else {
            " Tab/↑↓ move · Space tick · Enter next · Esc back · Ctrl-C quit "
        };
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(Color::Cyan))
            .title(Span::styled(" mbnc setup ", Style::new().add_modifier(Modifier::BOLD)))
            .title_bottom(Line::from(Span::styled(hints, Style::new().fg(Color::Gray))).centered());
        let inner = block.inner(outer).inner(ratatui::layout::Margin { horizontal: 2, vertical: 1 });
        f.render_widget(block, outer);

        let [crumbs, _, body, err] =
            Layout::vertical([Constraint::Length(1), Constraint::Length(1), Constraint::Min(1), Constraint::Length(2)])
                .areas(inner);
        f.render_widget(Paragraph::new(self.breadcrumb()), crumbs);

        let (lines, cursor, focus_row) = self.body(body.width as usize);
        // Scroll just enough to show the focused item (with its help text).
        let offset = (focus_row + 1).saturating_sub(body.height as usize) as u16;
        f.render_widget(Paragraph::new(lines).scroll((offset, 0)), body);
        if let Some((row, col)) = cursor {
            let row = row.checked_sub(offset as usize).filter(|r| *r < body.height as usize);
            if let (Some(r), true) = (row, col < body.width as usize) {
                f.set_cursor_position(Position { x: body.x + col as u16, y: body.y + r as u16 });
            }
        }
        if let Some(e) = &self.error {
            let lines: Vec<Line> = wrap(e, err.width as usize)
                .into_iter()
                .map(|l| Line::from(Span::styled(l, Style::new().fg(Color::LightRed))))
                .collect();
            f.render_widget(Paragraph::new(lines), err);
        }
    }

    fn breadcrumb(&self) -> Line<'static> {
        let plan = self.plan();
        let cur = plan.iter().position(|(s, _)| *s == self.screen);
        let mut spans = Vec::new();
        for (i, (_, name)) in plan.iter().enumerate() {
            if i > 0 {
                spans.push(Span::styled(" › ", Style::new().fg(Color::DarkGray)));
            }
            let style = match cur {
                Some(c) if i == c => Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                Some(c) if i < c => Style::new().fg(Color::Green),
                _ => Style::new().fg(Color::DarkGray),
            };
            spans.push(Span::styled(*name, style));
        }
        Line::from(spans)
    }

    fn heading(&self) -> (String, String) {
        let path = self.path().map(|p| p.display().to_string()).unwrap_or_default();
        let (h, intro) = match self.screen {
            Screen::Scope => (
                "Who is this bouncer for?",
                "You're running setup as an administrator, so mbnc can be set up for the whole machine.".to_string(),
            ),
            Screen::Existing => (
                "There's already a config",
                format!("{path} exists. Starting over replaces it; you'll choose everything again."),
            ),
            Screen::Access => (
                "Where will you connect from?",
                "mbnc keeps your MUD connections open while you're away. Pick where your MUD client \
                 will run; this decides where mbnc listens and whether it needs a certificate."
                    .into(),
            ),
            Screen::Cert => (
                "Which certificate should clients see?",
                "Connections from the internet are encrypted with TLS, which needs a certificate.".into(),
            ),
            Screen::CertDetails => match self.cert {
                Cert::LetsEncrypt => (
                    "Let's Encrypt",
                    "mbnc gets a free certificate for your domain and renews it by itself. Let's Encrypt \
                     checks the domain over plain HTTP, so port 80 must reach this machine when a \
                     certificate is issued (every couple of months)."
                        .into(),
                ),
                Cert::Certbot => (
                    "certbot's certificate",
                    "mbnc copies certbot's certificate and installs a certbot hook that copies each \
                     renewal. This needs root; if setup can't do it, it prints the command to run."
                        .into(),
                ),
                _ => ("Certificate files", "mbnc re-reads them when they change, so renewals need no restart.".into()),
            },
            Screen::Network => {
                ("Addresses", "The defaults suit most setups. Point your MUD client at the first address.".into())
            }
            Screen::Password => (
                "Choose a bouncer password",
                "Anyone who knows it can use your MUD sessions, so pick a good one.".into(),
            ),
            Screen::Review => ("Ready to write the config", "Press Enter to write it, or Esc to go back.".into()),
        };
        (h.to_string(), intro)
    }

    /// Body lines, the cursor (row, col) if a text field has focus, and
    /// the last row of the focused item.
    fn body(&self, width: usize) -> (Vec<Line<'static>>, Option<(usize, usize)>, usize) {
        let width = width.max(20);
        let mut lines: Vec<Line<'static>> = Vec::new();
        let (h, intro) = self.heading();
        lines.push(Line::from(Span::styled(h, Style::new().add_modifier(Modifier::BOLD))));
        lines.push(Line::default());
        lines.extend(wrap(&intro, width).into_iter().map(Line::from));
        lines.push(Line::default());
        let dim = Style::new().fg(Color::Gray);
        let mut cursor = None;
        let mut focus_row = 0;

        if self.is_menu() {
            for (i, it) in self.menu_items().into_iter().enumerate() {
                let sel = i == self.menu;
                let title_style = match (sel, it.unavailable.is_some()) {
                    (true, false) => Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                    (true, true) => Style::new().fg(Color::Gray).add_modifier(Modifier::BOLD),
                    (false, false) => Style::new(),
                    (false, true) => Style::new().fg(Color::DarkGray),
                };
                lines.push(Line::from(vec![
                    Span::styled(if sel { " › " } else { "   " }, Style::new().fg(Color::Cyan)),
                    Span::styled(format!("{}. {}", i + 1, it.title), title_style),
                ]));
                for l in wrap(&it.desc, width.saturating_sub(6)) {
                    lines.push(Line::from(Span::styled(format!("      {l}"), dim)));
                }
                if let Some(why) = it.unavailable {
                    for l in wrap(&why, width.saturating_sub(6)) {
                        lines.push(Line::from(Span::styled(format!("      {l}"), Style::new().fg(Color::Yellow))));
                    }
                }
                if sel {
                    focus_row = lines.len() - 1;
                }
                lines.push(Line::default());
            }
            return (lines, None, focus_row);
        }

        if self.screen == Screen::Review {
            for (k, v) in self.summary() {
                let first = format!("{k:<16}");
                let mut wrapped = wrap(&v, width.saturating_sub(17)).into_iter();
                lines.push(Line::from(vec![Span::styled(first, dim), Span::raw(wrapped.next().unwrap_or_default())]));
                for l in wrapped {
                    lines.push(Line::from(format!("{:16} {l}", "")));
                }
            }
            lines.push(Line::default());
        }

        let ids = self.form_fields();
        for (i, id) in ids.iter().enumerate() {
            let f = self.field(*id);
            let focused = i == self.focus;
            let label_style = if focused {
                Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::new().add_modifier(Modifier::BOLD)
            };
            match &f.value {
                Value::Check(on) => {
                    lines.push(Line::from(vec![
                        Span::styled(if focused { " › " } else { "   " }, Style::new().fg(Color::Cyan)),
                        Span::styled(if *on { "[x] " } else { "[ ] " }, label_style),
                        Span::styled(f.label, label_style),
                    ]));
                    for l in wrap(&f.help, width.saturating_sub(7)) {
                        lines.push(Line::from(Span::styled(format!("       {l}"), dim)));
                    }
                }
                Value::Text(inp) | Value::Secret(inp) => {
                    let secret = matches!(f.value, Value::Secret(_));
                    lines.push(Line::from(vec![
                        Span::styled(if focused { " › " } else { "   " }, Style::new().fg(Color::Cyan)),
                        Span::styled(f.label, label_style),
                    ]));
                    let box_w = width.saturating_sub(4).max(8);
                    let (shown, col) = inp.view(box_w - 1, secret);
                    let style = if focused {
                        Style::new().bg(Color::DarkGray).fg(Color::White)
                    } else {
                        Style::new().add_modifier(Modifier::UNDERLINED)
                    };
                    if focused {
                        cursor = Some((lines.len(), 4 + col));
                    }
                    lines.push(Line::from(vec![Span::raw("    "), Span::styled(format!("{shown:<box_w$}"), style)]));
                    if !f.help.is_empty() {
                        for l in wrap(&f.help, width.saturating_sub(4)) {
                            lines.push(Line::from(Span::styled(format!("    {l}"), dim)));
                        }
                    }
                }
            }
            if focused {
                focus_row = lines.len() - 1;
            }
            lines.push(Line::default());
        }
        (lines, cursor, focus_row)
    }

    fn summary(&self) -> Vec<(&'static str, String)> {
        let reach = match self.access {
            Access::Local => "only this computer".to_string(),
            Access::Tailscale => "your devices on Tailscale".to_string(),
            Access::Internet => "anywhere".to_string(),
        };
        let cert = match (self.access, self.cert) {
            (Access::Local, _) => "none needed".to_string(),
            (Access::Tailscale, _) => format!(
                "from Tailscale, for {}",
                self.env.tailscale.as_ref().map(|t| t.0.as_str()).unwrap_or("this machine")
            ),
            (_, Cert::LetsEncrypt) => format!("Let's Encrypt, for {}", self.text(F::Domain)),
            (_, Cert::Certbot) => format!("certbot's, for {}", self.text(F::CertbotDomain)),
            (_, Cert::SelfSigned) => "self-signed".to_string(),
            (_, Cert::Files) => format!("{} and {}", self.text(F::CertPath), self.text(F::KeyPath)),
        };
        vec![
            ("Config file", self.path().map(|p| p.display().to_string()).unwrap_or_default()),
            ("Data directory", self.text(F::DataDir)),
            ("Reachable from", reach),
            ("Certificate", cert),
            ("MUD clients", self.text(F::MudAddr)),
            ("mbnc protocol", self.text(F::ProtoAddr)),
        ]
    }
}

// ----- text input --------------------------------------------------------------

#[derive(Default, Clone)]
struct Input {
    s: String,
    /// Cursor position, in chars.
    cur: usize,
}

impl Input {
    fn new(s: String) -> Input {
        let cur = s.chars().count();
        Input { s, cur }
    }

    fn len(&self) -> usize {
        self.s.chars().count()
    }

    fn byte(&self, i: usize) -> usize {
        self.s.char_indices().nth(i).map(|(b, _)| b).unwrap_or(self.s.len())
    }

    fn key(&mut self, k: &KeyEvent) -> bool {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        match k.code {
            KeyCode::Char('u') if ctrl => {
                self.s.clear();
                self.cur = 0;
            }
            KeyCode::Char('a') if ctrl => self.cur = 0,
            KeyCode::Char('e') if ctrl => self.cur = self.len(),
            KeyCode::Char(c) if !ctrl && !k.modifiers.contains(KeyModifiers::ALT) => {
                let b = self.byte(self.cur);
                self.s.insert(b, c);
                self.cur += 1;
            }
            KeyCode::Backspace if self.cur > 0 => {
                self.cur -= 1;
                let b = self.byte(self.cur);
                self.s.remove(b);
            }
            KeyCode::Delete if self.cur < self.len() => {
                let b = self.byte(self.cur);
                self.s.remove(b);
            }
            KeyCode::Left => self.cur = self.cur.saturating_sub(1),
            KeyCode::Right => self.cur = (self.cur + 1).min(self.len()),
            KeyCode::Home => self.cur = 0,
            KeyCode::End => self.cur = self.len(),
            _ => return false,
        }
        true
    }

    /// The visible part for a box `w` columns wide, and the cursor column.
    fn view(&self, w: usize, secret: bool) -> (String, usize) {
        let chars: Vec<char> = if secret { vec!['•'; self.len()] } else { self.s.chars().collect() };
        let start = (self.cur + 1).saturating_sub(w);
        let shown: String = chars.iter().skip(start).take(w).collect();
        (shown, self.cur - start)
    }
}

/// Greedy word wrap.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(10);
    let mut out = Vec::new();
    for para in text.split('\n') {
        let mut line = String::new();
        for word in para.split(' ').filter(|w| !w.is_empty()) {
            if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
                out.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        out.push(line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn env(dir: &Path, tailscale: bool, root: bool) -> Env {
        Env {
            explicit: None,
            can_system: root,
            tailscale: if tailscale {
                Ok(("box.tail1234.ts.net".into(), "100.64.0.7".into()))
            } else {
                Err("Tailscale isn't installed on this machine.".into())
            },
            user_config: Some(dir.join("user/mbnc.toml")),
            user_data: Some(dir.join("user/data")),
            system_config: dir.join("etc/mbnc.toml"),
            system_data: dir.join("var/mbnc"),
        }
    }

    fn press(app: &mut App, code: KeyCode) -> Step {
        app.key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    fn typ(app: &mut App, s: &str) {
        for c in s.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    fn screen_text(app: &App, w: u16, h: u16) -> String {
        let mut t = ratatui::Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| app.draw(f)).unwrap();
        let buf = t.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..h {
            for x in 0..w {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn local_setup() {
        let d = tempfile::tempdir().unwrap();
        let mut app = App::new(env(d.path(), false, false)).unwrap();
        assert_eq!(app.screen, Screen::Access);
        assert!(screen_text(&app, 90, 30).contains("Only this computer"));
        // Tailscale isn't available: choosing it explains why and stays put.
        press(&mut app, KeyCode::Char('2'));
        assert_eq!(app.screen, Screen::Access);
        assert!(screen_text(&app, 90, 30).contains("isn't installed"));
        press(&mut app, KeyCode::Char('1'));
        assert_eq!(app.screen, Screen::Network);
        assert_eq!(app.text(F::MudAddr), "127.0.0.1:7778");
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.screen, Screen::Password);
        typ(&mut app, "s3cret");
        press(&mut app, KeyCode::Enter);
        typ(&mut app, "s3creX");
        press(&mut app, KeyCode::Enter);
        assert!(app.error.as_deref().unwrap().contains("don't match"));
        press(&mut app, KeyCode::Backspace);
        typ(&mut app, "t");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.screen, Screen::Review);
        let shown = screen_text(&app, 90, 30);
        assert!(shown.contains("only this computer") && !shown.contains("s3cret"), "{shown}");
        assert_eq!(press(&mut app, KeyCode::Enter), Step::Done);
        let o = app.outcome();
        assert_eq!(o.path, d.path().join("user/mbnc.toml"));
        assert_eq!(o.args.password.as_deref(), Some("s3cret"));
        assert_eq!(o.args.telnet_listen.as_deref(), Some("127.0.0.1:7778"));
        assert_eq!(o.install_service, !cfg!(windows));
        assert!(o.args.letsencrypt.is_none() && !o.system);
        // The answers go through `mbnc init` and make a working config.
        let path = o.path.clone();
        crate::setup::init(&path, o.args).unwrap();
        let cfg = crate::config::Config::load(&path).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:7777");
        assert_eq!(cfg.data_dir, d.path().join("user/data"));
        assert!(cfg.tls.is_none() && !cfg.allow_plaintext);
        assert!(argon2::PasswordHash::new(&cfg.password_hash).is_ok());
    }

    #[test]
    fn letsencrypt_setup_and_back() {
        let d = tempfile::tempdir().unwrap();
        let mut app = App::new(env(d.path(), true, true)).unwrap();
        assert_eq!(app.screen, Screen::Scope);
        press(&mut app, KeyCode::Char('2'));
        assert!(app.system);
        // Tailscale is the default when it runs.
        assert_eq!(app.menu, 1);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.screen, Screen::Cert);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.screen, Screen::CertDetails);
        typ(&mut app, "bnc.example.com");
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        // Terms not ticked: refused, focus moves there.
        assert!(app.error.as_deref().unwrap().contains("terms"));
        assert_eq!(app.form_fields()[app.focus], F::Terms);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.screen, Screen::Network);
        assert_eq!(app.text(F::MudAddr), "0.0.0.0:7778");
        assert_eq!(app.text(F::DataDir), d.path().join("var/mbnc").to_string_lossy());
        // Back to the certificate menu, then forward again: answers are kept.
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.screen, Screen::Cert);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.text(F::Domain), "bnc.example.com");
        for _ in 0..4 {
            press(&mut app, KeyCode::Enter);
        }
        for _ in 0..3 {
            press(&mut app, KeyCode::Enter);
        }
        typ(&mut app, "pw");
        press(&mut app, KeyCode::Tab);
        typ(&mut app, "pw");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.screen, Screen::Review);
        assert!(screen_text(&app, 90, 40).contains("Let's Encrypt, for bnc.example.com"));
        assert_eq!(press(&mut app, KeyCode::Enter), Step::Done);
        let o = app.outcome();
        assert!(o.system);
        assert_eq!(o.path, d.path().join("etc/mbnc.toml"));
        assert_eq!(o.args.letsencrypt.as_deref(), Some("bnc.example.com"));
        assert!(o.args.accept_terms && o.args.request_now == Some(true));
    }

    #[test]
    fn existing_config_and_quit() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("user")).unwrap();
        std::fs::write(d.path().join("user/mbnc.toml"), "x").unwrap();
        let mut app = App::new(env(d.path(), false, false)).unwrap();
        assert_eq!(app.screen, Screen::Existing);
        assert_eq!(press(&mut app, KeyCode::Char('2')), Step::Quit);
        let mut app = App::new(env(d.path(), false, false)).unwrap();
        assert_eq!(app.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)), Step::Quit);
    }

    #[test]
    fn small_terminals_dont_panic() {
        let d = tempfile::tempdir().unwrap();
        let mut app = App::new(env(d.path(), true, false)).unwrap();
        for (w, h) in [(20, 5), (40, 12), (200, 60)] {
            screen_text(&app, w, h);
        }
        press(&mut app, KeyCode::Char('3'));
        press(&mut app, KeyCode::Char('4'));
        for (w, h) in [(20, 5), (40, 12)] {
            screen_text(&app, w, h);
        }
    }

    #[test]
    fn input_editing() {
        let mut i = Input::new("héllo".into());
        i.key(&KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
        i.key(&KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
        i.key(&KeyEvent::new(KeyCode::Char('L'), KeyModifiers::NONE));
        assert_eq!(i.s, "hélLo");
        assert_eq!(i.view(3, false), ("lLo".into(), 2));
        assert_eq!(i.view(10, true).0, "•••••");
    }

    #[test]
    fn wrapping() {
        assert_eq!(wrap("aaa bbb ccc", 10), vec!["aaa bbb", "ccc"]);
        assert_eq!(wrap("a\n\nb", 10), vec!["a", "", "b"]);
    }
}
