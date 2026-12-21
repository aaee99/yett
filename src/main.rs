#![windows_subsystem = "windows"]
mod editor;
mod ssh;
mod terminal;
mod vault;
use gpui::{prelude::FluentBuilder, *};
use ssh::{Client, Command, Login, Secret, Update};
use std::{net::SocketAddr, path::PathBuf};
use terminal::{BG, Grid, HEIGHT, Terminal};
use vault::{Profile, Reply, Request, Vault};
use zeroize::Zeroize;

mod theme {
    pub const SURFACE: u32 = 0x191e26;
    pub const TEXT: u32 = 0xeff4fb;
    pub const MUTED: u32 = 0xaab6c6;
    pub const BORDER: u32 = 0x303a46;
    pub const INPUT: u32 = 0x394554;
    pub const HOVER: u32 = 0x354252;
    pub const SELECTED: u32 = 0x203b39;
    pub const PRIMARY: u32 = 0x70e2be;
    pub const PRIMARY_HOVER: u32 = 0x99edcd;
    pub const PRIMARY_DOWN: u32 = 0x54c69b;
    pub const SELECTION: u32 = 0x28594d;
    pub const ERROR: u32 = 0xffaaa3;
    pub const CONTROL: f32 = 28.;
    pub const TOOLBAR: f32 = 36.;
    pub const INSET: f32 = 10.;
}
use theme::*;

// Segoe MDL2 Assets ships with Windows. Keep text labels for every action.
fn icon(glyph: &'static str) -> Div {
    div()
        .flex_none()
        .font_family("Segoe MDL2 Assets")
        .font_weight(FontWeight::NORMAL)
        .text_size(px(15.))
        .child(glyph)
}

fn prompt() -> Div {
    div()
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .size(px(30.))
        .rounded_md()
        .bg(rgb(PRIMARY))
        .text_color(rgb(BG))
        .font_family("Consolas")
        .font_weight(FontWeight::BOLD)
        .text_size(px(17.))
        .child(">_")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Control {
    Servers,
    Keys,
    Forget(usize),
    Edit(i64),
    Switch(usize),
    Reconnect,
    CopyKey,
    Bottom,
    Unlock,
    Lock,
    Save,
    Load(i64),
    Remove(i64),
    Delete(i64),
    Input(usize),
    Method,
    File,
    Cancel,
    Connect,
    Trust,
    New,
    Disconnect,
}
use Control::*;

fn cycle(order: &[Control], current: Control, backwards: bool) -> Control {
    let i = order.iter().position(|c| *c == current).unwrap_or(0);
    order[(i + if backwards { order.len() - 1 } else { 1 }) % order.len()]
}

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Locked,
    Confirm(i64),
    Home,
    Form,
    Connecting,
    Trust,
    Live,
    Changed,
    Keys,
    Forget(usize),
}
struct Tab {
    id: usize,
    client: Option<Client>,
    term: Terminal,
    page: Page,
    addr: String,
    user: String,
    profile: Option<i64>,
    saved: bool,
    key: bool,
    path: Option<PathBuf>,
    name: String,
    status: String,
    fp: String,
    auth_failed: bool,
    changed: Option<(String, String)>,
    warning: String,
}
impl Tab {
    fn send(&mut self, cmd: Command) {
        let input = matches!(cmd, Command::Input(_));
        if let Some(client) = &self.client {
            match client.send(cmd) {
                Err(ssh::SendError::Full) => {
                    self.warning = "Input paused. Queue full. Last input rejected.".into()
                }
                Err(ssh::SendError::Closed) => self.warning = "Connection closing…".into(),
                Ok(()) if input => self.warning.clear(),
                Ok(()) => {}
            }
        }
    }
    fn update(&mut self, u: Update) {
        match u {
            Update::Writable => self.warning = "Input resumed. Retry rejected input.".into(),
            Update::Stage(msg) => self.status = msg.into(),
            Update::Verify(fp) => {
                self.fp = fp;
                self.page = Page::Trust
            }
            Update::Ready => {
                self.page = Page::Live;
                self.status.clear()
            }
            Update::Data(bytes) => {
                #[cfg(all(windows, test))]
                ssh::tests::bench::received(&bytes);
                for reply in self.term.feed(&bytes) {
                    self.send(Command::Input(Secret::new(reply)))
                }
                if let Some(c) = &self.client {
                    c.recycle(bytes)
                }
            }
            Update::Changed(old, new) => {
                self.client = None;
                self.page = Page::Changed;
                self.changed = Some((old, new));
            }
            end => {
                self.auth_failed = matches!(end, Update::AuthFailed);
                self.status = match end {
                    Update::Closed(s) => s,
                    Update::AuthFailed => "Sign-in failed. Check username and credentials.".into(),
                    _ => unreachable!(),
                };
                self.warning.clear();
                self.client = None;
                self.page = Page::Live;
            }
        }
    }
}
struct Yett {
    focus: FocusHandle,
    page: Page,
    fields: [Secret; 6],
    control: Control,
    invalid: Option<Control>,
    editor: editor::Editor,
    use_key: bool,
    path: Option<PathBuf>,
    error: String,
    vault: Vault,
    busy: bool,
    progress: &'static str,
    create: bool,
    profiles: Vec<Profile>,
    keys: Vec<(String, String)>,
    reactor: Option<ssh::Reactor>,
    tabs: Vec<Tab>,
    active: Option<usize>,
    next: usize,
    generation: u64,
    edit: Option<i64>,
    selected: Option<i64>,
    toolbar: bool,
    list: ScrollHandle,
    key_list: ScrollHandle,
    tab_scroll: ScrollHandle,
    reveal: Option<usize>,
    caps: bool,
    blocked: [bool; 6],
    scroll: [ScrollHandle; 6],
    cell_width: f32,
    form_scroll: ScrollHandle,
    last_focus: Option<Control>,
}
fn address(host: &str, port: u16) -> Option<String> {
    let host = host.trim();
    if let Ok(ip) = host.parse() {
        return Some(SocketAddr::new(ip, port).to_string());
    }
    let dns = host.strip_suffix('.').unwrap_or(host);
    if dns.len() > 253
        || dns.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(format!("{}:{port}", dns.to_ascii_lowercase()))
}
impl Yett {
    fn reset_fields(&mut self) {
        self.blocked.fill(false);
        self.fields[..5].iter_mut().for_each(|f| f.zeroize());
        self.fields[1].push_str("22");
        self.editor = Default::default();
        self.path = None;
        self.use_key = false;
        self.edit = None;
        self.invalid = None;
        self.error.clear();
        self.reveal = None;
    }
    fn home(&mut self) {
        self.active = None;
        self.reset_fields();
        self.page = Page::Home;
        self.control = self
            .selected
            .filter(|id| self.filtered().any(|p| p.id == *id))
            .map(Load)
            .unwrap_or(New);
    }
    fn filtered(&self) -> impl Iterator<Item = &Profile> {
        let filter = self.fields[5].to_lowercase();
        self.profiles
            .iter()
            .filter(move |p| filter.is_empty() || p.label.to_lowercase().contains(&filter))
    }
    fn form(&mut self, addr: &str, user: &str, name: &str, key: bool, id: Option<i64>) {
        self.reset_fields();
        self.active = None;
        self.page = Page::Form;
        if let Some((host, port)) = addr.rsplit_once(':') {
            self.fields[0] = Secret::new(host.trim_matches(['[', ']']).into());
            self.fields[1] = Secret::new(port.into());
        }
        self.fields[2] = Secret::new(user.into());
        self.fields[4] = Secret::new(name.into());
        self.edit = id;
        self.use_key = key;
        self.control = Input(3);
    }
    fn tab(&self) -> Option<&Tab> {
        self.tabs.iter().find(|t| Some(t.id) == self.active)
    }
    fn current(&mut self) -> Option<&mut Tab> {
        self.tabs.iter_mut().find(|t| Some(t.id) == self.active)
    }
    fn switch(&mut self, id: usize) {
        if let Some(i) = self.tabs.iter().position(|t| t.id == id) {
            self.reset_fields();
            self.active = Some(id);
            self.toolbar = false;
            self.page = self.tabs[i].page;
            self.control = Cancel;
            self.tab_scroll.scroll_to_item(i);
            if self.tabs[i].auth_failed {
                self.retry()
            }
        }
    }
    fn retry(&mut self) {
        let Some(i) = self.tabs.iter().position(|t| Some(t.id) == self.active) else {
            return;
        };
        let t = self.tabs.remove(i);
        self.form(&t.addr, &t.user, &t.name, t.key, t.profile);
        self.path = t.path;
        if t.auth_failed {
            self.error = t.status
        }
    }
    fn request(&mut self, req: Request, cx: &mut Context<Self>) {
        self.busy = true;
        self.invalid = None;
        self.error.clear();
        self.progress = match &req {
            Request::Open(_, true) => "Creating vault…",
            Request::Open(..) => "Unlocking…",
            Request::Lock => "Locking…",
            Request::Trust(..) => "Saving fingerprint…",
            Request::Prepare(_, _, true, ..) => "Saving profile…",
            Request::Prepare(..) | Request::Load(_) => "Preparing credentials…",
            Request::Delete(_) => "Removing profile…",
            Request::Forget(..) => "Removing fingerprint…",
            _ => "Reading vault…",
        };
        let generation = self.generation;
        let stopped = if matches!(req, Request::Lock) {
            self.reactor.take().map(ssh::Reactor::shutdown)
        } else {
            None
        };
        let response = self.vault.submit(req);
        cx.spawn(async move |this, cx| {
            let result = response.await;
            if let Some(stopped) = stopped {
                let _ = stopped.recv().await;
            }
            let _ = this.update(cx, |a, cx| {
                if generation != a.generation {
                    return;
                }
                a.busy = false;
                match result {
                    Ok(Reply::Locked { create }) => {
                        a.create = create;
                        a.page = Page::Locked;
                        a.control = Input(3);
                    }
                    Ok(Reply::Home(list)) => {
                        a.profiles = list;
                        a.home()
                    }
                    Ok(Reply::Keys(keys)) => {
                        a.keys = keys;
                        a.page = Page::Keys;
                        a.control = Cancel;
                    }
                    Ok(Reply::Connect(login)) => a.start_ssh(login, cx),
                    Ok(Reply::Accepted) => {
                        if let Some(t) = a.current()
                            && t.page == Page::Trust
                        {
                            t.page = Page::Connecting;
                            t.status = "Signing in…".into();
                            t.send(Command::Accept);
                            a.page = Page::Connecting;
                            a.control = Cancel;
                        }
                    }
                    Err(msg) => {
                        if a.page == Page::Trust {
                            a.tabs.retain(|t| Some(t.id) != a.active);
                            a.home()
                        }
                        if a.page == Page::Locked {
                            a.fields[2].zeroize();
                            a.fields[3].zeroize();
                            a.control = Input(3);
                        }
                        if a.page == Page::Form && a.use_key && a.path.is_some() {
                            a.control = File
                        }
                        a.error = msg.into();
                    }
                }
                cx.notify()
            });
        })
        .detach();
    }
    fn reject(&mut self, c: Control, msg: &str) {
        self.control = c;
        self.invalid = Some(c);
        self.error = msg.into();
        if let Input(i) = c {
            self.editor.select_all(self.fields[i].chars().count())
        }
    }
    fn connect(&mut self, save: bool, cx: &mut Context<Self>) {
        let Ok(port @ 1..=65535) = self.fields[1].parse::<u16>() else {
            return self.reject(Input(1), "Use 1–65535.");
        };
        let Some(addr) = address(&self.fields[0], port) else {
            return self.reject(Input(0), "Enter an IP address or DNS name.");
        };
        let user = self.fields[2].trim().to_owned();
        if user.is_empty() {
            return self.reject(Input(2), "Enter your SSH username.");
        }
        let reuse = self.use_key && self.path.is_none() && self.saved_key();
        if self.use_key && self.path.is_none() && !reuse {
            return self.reject(File, "Choose a private key file.");
        }
        let login = Login {
            addr,
            user,
            secret: std::mem::take(&mut self.fields[3]),
            key: None,
            known: None,
        };
        self.editor = Default::default();
        let file = if self.use_key {
            self.path.clone()
        } else {
            None
        };
        self.request(
            Request::Prepare(
                login,
                file,
                save,
                self.edit,
                self.fields[4].trim().to_string(),
                reuse,
            ),
            cx,
        )
    }
    fn saved_key(&self) -> bool {
        self.profiles
            .iter()
            .any(|p| Some(p.id) == self.edit && p.key)
    }
    fn start_ssh(&mut self, login: Login, cx: &mut Context<Self>) {
        let addr = login.addr.clone();
        let user = login.user.clone();
        let key = login.key.is_some();
        if self.reactor.is_none() {
            self.reactor = ssh::Reactor::new().ok();
        }
        let Some((client, rx)) = self.reactor.as_ref().and_then(|r| r.start(login).ok()) else {
            self.error = "Could not start SSH.".into();
            return;
        };
        self.next += 1;
        let id = self.next;
        let name = if self.page == Page::Form {
            self.fields[4].to_string()
        } else {
            self.profiles
                .iter()
                .find(|p| Some(p.id) == self.edit)
                .map(|p| p.name.clone())
                .unwrap_or_default()
        };
        self.tabs.push(Tab {
            id,
            client: Some(client),
            term: Terminal::new(),
            page: Page::Connecting,
            addr,
            user,
            key,
            profile: self.edit,
            saved: self.page == Page::Home,
            path: self.path.take(),
            name,
            status: "Connecting…".into(),
            fp: String::new(),
            auth_failed: false,
            changed: None,
            warning: String::new(),
        });
        self.switch(id);
        cx.spawn(async move |this, cx| {
            while let Ok(first) = rx.recv().await {
                let ok = this.update(cx, |a, cx| {
                    let Some(t) = a.tabs.iter_mut().find(|t| t.id == id) else {
                        return false;
                    };
                    let before = t.page;
                    let start = std::time::Instant::now();
                    for update in std::iter::once(first)
                        .chain(std::iter::from_fn(|| rx.try_recv().ok()))
                        .take(8)
                    {
                        t.update(update);
                        if start.elapsed() >= std::time::Duration::from_millis(2) {
                            break;
                        }
                    }
                    let changed = t.page != before || t.client.is_none();
                    if a.active == Some(id) {
                        a.page = t.page;
                        if changed && matches!(t.page, Page::Trust | Page::Changed) {
                            a.control = Cancel;
                        }
                        if t.auth_failed {
                            a.retry()
                        }
                        cx.notify();
                    } else if changed {
                        cx.notify()
                    }
                    true
                });
                if !matches!(ok, Ok(true)) {
                    break;
                }
                futures_lite::future::yield_now().await;
            }
        })
        .detach();
    }

    fn clear_error(&mut self, target: Control) {
        if self.invalid.is_none() || self.invalid == Some(target) {
            self.invalid = None;
            self.error.clear();
        }
    }

    fn method(&mut self, key: bool) {
        if self.use_key != key {
            self.fields[3].zeroize();
            self.blocked[3] = false;
            self.clear_error(Input(3));
            self.use_key = key;
            self.clear_error(File);
        }
        self.control = Method;
    }

    fn activate(&mut self, c: Control, cx: &mut Context<Self>) {
        if self.busy && c != Lock {
            return;
        }
        if matches!(
            (self.page, c),
            (Page::Locked, Input(_) | Unlock) | (Page::Form, Input(_) | Save | Connect)
        ) && let Some(i) = self.blocked.iter().position(|v| *v)
        {
            return self.reject(
                Input(i),
                "Edit this field before continuing. The previous paste was rejected.",
            );
        }
        match (self.page, c) {
            (Page::Locked, Input(_) | Unlock) => {
                if self.fields[3].is_empty() {
                    return self.reject(Input(3), "Enter a master password.");
                }
                if self.create && self.fields[2] != self.fields[3] {
                    return self.reject(Input(2), "Passwords do not match.");
                }
                self.fields[2].zeroize();
                let password = std::mem::take(&mut self.fields[3]);
                self.editor = Default::default();
                self.request(Request::Open(password, self.create), cx);
            }
            (_, Lock) => {
                self.generation += 1;
                self.tabs.clear();
                self.home();
                self.keys.clear();
                self.profiles.clear();
                self.selected = None;
                self.fields[5].zeroize();
                self.page = Page::Locked;
                self.control = Input(3);
                self.request(Request::Lock, cx);
            }
            (_, Switch(id)) => self.switch(id),
            (_, Servers) | (Page::Form | Page::Confirm(_) | Page::Keys, Cancel) => self.home(),
            (Page::Home, Keys) => self.request(Request::Keys, cx),
            (Page::Keys, Forget(i)) => {
                self.page = Page::Forget(i);
                self.control = Cancel
            }
            (Page::Forget(i), Forget(_)) => {
                let (addr, fp) = self.keys[i].clone();
                self.request(Request::Forget(addr, fp), cx)
            }
            (Page::Forget(i), Cancel) => {
                self.page = Page::Keys;
                self.control = Forget(i)
            }
            (Page::Home, Load(id)) => {
                self.selected = Some(id);
                self.edit = Some(id);
                self.request(Request::Load(id), cx)
            }
            (Page::Home, Input(5)) => {
                let id = self.filtered().next().map(|p| p.id);
                if let Some(id) = id {
                    self.activate(Load(id), cx)
                }
            }
            (Page::Home, Edit(id)) => {
                if let Some(p) = self.profiles.iter().find(|p| p.id == id) {
                    let (addr, user, name, key) =
                        (p.addr.clone(), p.user.clone(), p.name.clone(), p.key);
                    self.selected = Some(id);
                    self.form(&addr, &user, &name, key, Some(id));
                }
            }
            (Page::Home, Remove(id)) => {
                self.selected = Some(id);
                self.page = Page::Confirm(id);
                self.control = Cancel
            }
            (Page::Confirm(id), Delete(_)) => self.request(Request::Delete(id), cx),
            (Page::Home, New) => {
                self.reset_fields();
                self.page = Page::Form;
                self.control = Input(0);
            }
            (Page::Live, Disconnect) | (Page::Connecting | Page::Trust | Page::Changed, Cancel) => {
                self.tabs.retain(|t| Some(t.id) != self.active);
                self.home()
            }
            (Page::Live, Reconnect) => {
                if let Some(profile) = self
                    .tab()
                    .filter(|t| t.saved)
                    .and_then(|t| t.profile)
                    .filter(|id| self.profiles.iter().any(|p| p.id == *id))
                {
                    self.tabs.retain(|t| Some(t.id) != self.active);
                    self.home();
                    self.activate(Load(profile), cx)
                } else {
                    self.retry()
                }
            }
            (Page::Live, Bottom) => {
                if let Some(t) = self.current() {
                    t.term.bottom()
                }
            }
            (Page::Form, Save | Connect | Input(_)) => self.connect(c == Save, cx),
            (Page::Form, Method) => self.method(!self.use_key),
            (Page::Trust, CopyKey) => {
                if let Some(t) = self.tab() {
                    cx.write_to_clipboard(ClipboardItem::new_string(format!("SHA256:{}", t.fp)))
                }
            }
            (Page::Trust, Trust) => {
                if let Some(t) = self.tab() {
                    self.request(Request::Trust(t.addr.clone(), t.fp.clone()), cx)
                }
            }

            (Page::Form, File) => {
                let generation = self.generation;
                cx.spawn(async move |this, cx| {
                    if let Some(file) = rfd::AsyncFileDialog::new()
                        .set_title("Select a private SSH key")
                        .pick_file()
                        .await
                    {
                        let _ = this.update(cx, |a, cx| {
                            if a.generation != generation || a.page != Page::Form || !a.use_key {
                                return;
                            }
                            a.clear_error(File);
                            a.control = Input(3);
                            a.editor.select_all(a.fields[3].chars().count());
                            a.path = Some(file.path().to_owned());
                            cx.notify()
                        });
                    }
                })
                .detach();
            }
            _ => {}
        }
    }
    fn key(&mut self, e: &KeyDownEvent, cx: &mut Context<Self>) {
        let k = &e.keystroke;
        let name = k.key.as_str();
        let ctrl = k.modifiers.control;
        let shift = k.modifiers.shift;
        if self.page != Page::Locked && ctrl && shift && name == "l" {
            self.activate(Lock, cx);
            cx.notify();
            return;
        }
        if self.busy {
            return;
        }
        if ctrl && name == "tab" && !self.tabs.is_empty() {
            let n = self.tabs.len();
            let i = self
                .tabs
                .iter()
                .position(|t| Some(t.id) == self.active)
                .map_or(0, |i| if shift { (i + n - 1) % n } else { (i + 1) % n });
            self.switch(self.tabs[i].id)
        } else if self.page == Page::Live && name == "f6" {
            self.toolbar = !self.toolbar;
            self.control = Servers;
        } else if self.page == Page::Live && !self.toolbar {
            if let Some(t) = self.current()
                && (t.client.is_some() || ctrl && shift && name.eq_ignore_ascii_case("c"))
            {
                let needs_refresh = t.term.in_history()
                    || t.term.warning.is_some()
                    || !t.warning.is_empty()
                    || t.term.selected();
                if let Some(input) = t.term.input(k, cx) {
                    t.send(Command::Input(Secret::new(input)));
                    if !needs_refresh && t.warning.is_empty() {
                        return;
                    }
                }
            }
        } else if self.page == Page::Home && ctrl && name == "n" {
            self.activate(New, cx);
        } else if self.page == Page::Home && ctrl && name == "f" {
            self.control = Input(5);
            self.editor.select_all(self.fields[5].chars().count());
        } else if self.page == Page::Home
            && matches!(name, "f2" | "delete")
            && let Load(id) = self.control
        {
            self.activate(if name == "f2" { Edit(id) } else { Remove(id) }, cx);
        } else if self.page == Page::Home && matches!(name, "up" | "down") {
            let ids = self.filtered().map(|p| p.id).collect::<Vec<_>>();
            if !ids.is_empty() {
                let pos = ids
                    .iter()
                    .position(|id| matches!(self.control,Load(x)|Edit(x)|Remove(x) if x==*id));
                let i = if name == "up" {
                    pos.map_or(ids.len() - 1, |i| i.saturating_sub(1))
                } else {
                    pos.map_or(0, |i| (i + 1).min(ids.len() - 1))
                };
                self.control = Load(ids[i]);
                self.selected = Some(ids[i]);
                self.list.scroll_to_item(i);
            }
        } else if name == "tab" {
            let order = match self.page {
                Page::Locked if self.create => vec![Input(3), Input(2), Unlock],
                Page::Locked => vec![Input(3), Unlock],
                Page::Confirm(id) => vec![Cancel, Delete(id), Lock],
                Page::Home if self.profiles.is_empty() => vec![New, Keys, Lock],
                Page::Home => [New, Keys, Input(5), Lock]
                    .into_iter()
                    .chain(
                        self.filtered()
                            .flat_map(|p| [Load(p.id), Edit(p.id), Remove(p.id)]),
                    )
                    .collect(),
                Page::Form => [
                    Input(4),
                    Input(0),
                    Input(1),
                    Input(2),
                    Method,
                    File,
                    Input(3),
                    Cancel,
                    Connect,
                    Save,
                    Lock,
                ]
                .into_iter()
                .filter(|c| *c != File || self.use_key)
                .collect(),
                Page::Trust => vec![Cancel, CopyKey, Trust, Lock],
                Page::Connecting | Page::Changed => vec![Cancel, Lock],
                Page::Keys => std::iter::once(Cancel)
                    .chain((0..self.keys.len()).map(Forget))
                    .chain([Lock])
                    .collect(),
                Page::Forget(i) => vec![Cancel, Forget(i), Lock],
                Page::Live => {
                    let mut controls = vec![Servers];
                    if let Some(t) = self.tab() {
                        if t.client.is_none() {
                            controls.push(Reconnect)
                        }
                        if t.term.in_history() {
                            controls.push(Bottom)
                        }
                    }
                    controls.extend([Disconnect, Lock]);
                    controls
                }
            };
            self.control = cycle(&order, self.control, shift);
            if let Input(i) = self.control {
                self.editor.select_all(self.fields[i].chars().count())
            }
            if let Forget(i) = self.control {
                self.key_list.scroll_to_item(i)
            }
            if let Load(id) | Edit(id) | Remove(id) = self.control {
                self.selected = Some(id);
                if let Some(i) = self.filtered().position(|p| p.id == id) {
                    self.list.scroll_to_item(i)
                }
            }
        } else if name == "escape" {
            if self.page == Page::Live {
                self.toolbar = false
            } else {
                self.activate(Cancel, cx)
            }
        } else if self.control == Method && matches!(name, "left" | "right") {
            self.method(name == "right")
        } else if name == "enter" || (name == "space" && !matches!(self.control, Input(_))) {
            if !e.is_held {
                self.activate(self.control, cx)
            }
        } else if let Input(i) = self.control {
            if ctrl && name == "a" {
                self.editor.select_all(self.fields[i].chars().count())
            } else if ctrl && name == "c" && self.page != Page::Locked && i != 3 {
                let r = self.editor.range(self.fields[i].chars().count());
                if !r.is_empty() {
                    cx.write_to_clipboard(ClipboardItem::new_string(
                        self.fields[i].chars().skip(r.start).take(r.len()).collect(),
                    ))
                }
            } else {
                let input = if ctrl && name == "v" {
                    cx.read_from_clipboard().and_then(|v| v.text())
                } else if ctrl {
                    None
                } else if name == "space" {
                    Some(" ".into())
                } else {
                    k.key_char.clone()
                }
                .map(Secret::new);
                match self.editor.edit(
                    &mut self.fields[i],
                    name,
                    shift,
                    input.as_ref().map(|s| s.as_str()),
                ) {
                    Ok(true) => {
                        self.blocked[i] = false;
                        if self.page == Page::Locked
                            && self.create
                            && self.invalid == Some(Input(2))
                        {
                            if self.fields[2] == self.fields[3] {
                                self.clear_error(Input(2))
                            }
                        } else {
                            self.clear_error(Input(i))
                        }
                        if i == 5 {
                            self.list.scroll_to_item(0)
                        }
                    }
                    Err(msg) => {
                        self.blocked[i] = i != 5;
                        self.error = msg.into();
                        self.invalid = Some(Input(i))
                    }
                    _ => {}
                }
            }
        }

        cx.notify()
    }

    fn button(&self, control: Control, label: &'static str, cx: &Context<Self>) -> Stateful<Div> {
        let primary = matches!(control, Connect | Load(_) | Trust | Unlock);
        let focused = self.control == control;
        let quiet = matches!(
            control,
            Edit(_) | Remove(_) | Cancel | Lock | Servers | Disconnect
        );
        let danger = matches!(control, Remove(_) | Delete(_) | Disconnect | Forget(_));
        let current = control == Servers && self.page == Page::Home;
        let accent = current;
        let glyph = match control {
            New => Some("\u{e710}"),
            Lock => Some("\u{e72e}"),
            Keys => Some("\u{e8d7}"),
            Servers => Some("\u{e770}"),
            _ => None,
        };
        div()
            .id(label)
            .cursor_pointer()
            .gap_2()
            .role(accesskit::Role::Button)
            .aria_label(label)
            .when(focused, |d| d.aria_active_descendant())
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .h(px(CONTROL))
            .px_3()
            .rounded_md()
            .border_1()
            .border_color(match (focused, primary) {
                (true, true) => rgb(TEXT),
                (true, false) | (false, true) => rgb(PRIMARY),
                _ if quiet || accent => rgba(0),
                _ => rgb(INPUT),
            })
            .when(!quiet || current, |d| {
                d.bg(rgb(if primary {
                    PRIMARY
                } else if accent {
                    SELECTED
                } else {
                    SURFACE
                }))
            })
            .text_color(rgb(if primary {
                BG
            } else if accent {
                PRIMARY
            } else if quiet {
                MUTED
            } else if danger {
                ERROR
            } else {
                TEXT
            }))
            .font_weight(FontWeight::SEMIBOLD)
            .hover(move |d| {
                let d = d.bg(rgb(if primary { PRIMARY_HOVER } else { HOVER }));
                if danger { d.text_color(rgb(ERROR)) } else { d }
            })
            .active(move |d| d.bg(rgb(if primary { PRIMARY_DOWN } else { BG })))
            .children(glyph.map(icon))
            .child(label)
            .on_click(cx.listener(move |a, _, _, cx| {
                a.activate(control, cx);
                cx.notify()
            }))
    }

    fn feedback(&self, target: Option<Control>, d: Div) -> Div {
        d.when(self.invalid == target && !self.error.is_empty(), |d| {
            d.child(
                div()
                    .text_xs()
                    .id("feedback")
                    .role(accesskit::Role::Alert)
                    .text_color(rgb(ERROR))
                    .child(self.error.clone()),
            )
        })
    }

    fn field(&self, i: usize, label: &'static str, cx: &Context<Self>) -> Div {
        let active = self.control == Input(i);
        let secret = i == 3 || self.page == Page::Locked;
        let invalid = self.invalid == Some(Input(i));
        let value = if secret && self.reveal != Some(i) {
            "•".repeat(self.fields[i].chars().count())
        } else {
            self.fields[i].to_string()
        };
        let len = value.chars().count();
        let range = if active { self.editor.range(len) } else { 0..0 };
        let pos = if active {
            self.editor.caret.min(len)
        } else {
            0
        };
        let scroll = self.scroll[i].clone();
        if active {
            let x = pos as f32 * self.cell_width;
            let width = f32::from(scroll.bounds().size.width);
            let left = -f32::from(scroll.offset().x);
            let offset = left.min(x).max(x - width + 3.).max(0.);
            scroll.set_offset(point(px(-offset), px(0.)));
        }
        let content = div()
            .flex()
            .flex_none()
            .items_center()
            .whitespace_nowrap()
            .child(value.chars().take(range.start).collect::<String>())
            .when(active && pos == range.start, |d| {
                d.child(div().flex_none().w(px(1.)).h(px(16.)).bg(rgb(PRIMARY)))
            })
            .child(
                div().bg(rgb(SELECTION)).child(
                    value
                        .chars()
                        .skip(range.start)
                        .take(range.len())
                        .collect::<String>(),
                ),
            )
            .when(active && pos != range.start, |d| {
                d.child(div().flex_none().w(px(1.)).h(px(16.)).bg(rgb(PRIMARY)))
            })
            .child(value.chars().skip(range.end).collect::<String>())
            .when(len == 0, |d| {
                let hint = match (self.page, i) {
                    (Page::Home, 5) => "Search servers",
                    (Page::Form, 0) => "server.example.com",
                    (Page::Form, 4) => "Production",
                    (Page::Form, 2) => "username",
                    (Page::Form, 3) if self.edit.is_some() && !self.use_key => "Re-enter password",
                    _ => "",
                };
                d.child(div().text_color(rgb(0x8997aa)).child(hint))
            });
        let input = div()
            .id(("input", i))
            .role(if secret {
                accesskit::Role::PasswordInput
            } else {
                accesskit::Role::TextInput
            })
            .aria_label(label)
            .when(active, |d| d.aria_active_descendant())
            .when(!secret, |d| d.aria_value(value.clone()))
            .cursor_text()
            .flex()
            .items_center()
            .px_3()
            .h(px(CONTROL))
            .rounded_md()
            .border_1()
            .border_color(rgb(if invalid {
                ERROR
            } else if active {
                PRIMARY
            } else {
                INPUT
            }))
            .bg(rgb(BG))
            .when(i == 5, |d| {
                d.gap_2().child(icon("\u{e721}").text_color(rgb(MUTED)))
            })
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .id(("field-scroll", i))
                    .overflow_x_scroll()
                    .track_scroll(&scroll)
                    .font_family("Consolas")
                    .text_size(px(14.))
                    .child(content),
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |a, e: &MouseDownEvent, _, cx| {
                    if a.busy {
                        return;
                    }
                    let start = scroll.bounds().origin.x + scroll.offset().x;
                    let x = (f32::from(e.position.x - start) / a.cell_width).round() as usize;
                    a.editor
                        .set(x.min(len), a.control == Input(i) && e.modifiers.shift);
                    a.control = Input(i);
                    cx.notify()
                }),
            );
        if i == 5 {
            return div().child(input);
        }
        let heading = div()
            .flex()
            .items_center()
            .justify_between()
            .child(label)
            .when(secret, |d| {
                d.when(self.caps, |d| {
                    d.child(div().text_color(rgb(ERROR)).child("Caps Lock"))
                })
                .child(
                    div()
                        .id(("show", i))
                        .cursor_pointer()
                        .text_color(rgb(PRIMARY))
                        .text_xs()
                        .child("Hold to show")
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |a, _, _, cx| {
                                a.reveal = Some(i);
                                cx.notify()
                            }),
                        )
                        .on_mouse_up(
                            MouseButton::Left,
                            cx.listener(|a, _, _, cx| {
                                a.reveal = None;
                                cx.notify()
                            }),
                        )
                        .on_mouse_up_out(
                            MouseButton::Left,
                            cx.listener(|a, _, _, cx| {
                                a.reveal = None;
                                cx.notify()
                            }),
                        ),
                )
            });
        self.feedback(
            Some(Input(i)),
            div().flex().flex_col().gap_1().child(heading).child(input),
        )
    }

    fn authentication(&self, cx: &Context<Self>) -> Div {
        let segment = |key: bool, label: &'static str| {
            let selected = key == self.use_key;
            div()
                .id(label)
                .cursor_pointer()
                .gap_2()
                .role(accesskit::Role::RadioButton)
                .aria_label(label)
                .aria_selected(selected)
                .flex()
                .flex_1()
                .items_center()
                .justify_center()
                .rounded_sm()
                .text_color(rgb(if selected { PRIMARY } else { MUTED }))
                .when(selected, |d| {
                    d.bg(rgb(SELECTED)).font_weight(FontWeight::SEMIBOLD)
                })
                .when(!selected, |d| {
                    d.hover(|d| d.bg(rgb(HOVER)).text_color(rgb(TEXT)))
                })
                .active(|d| d.bg(rgb(INPUT)))
                .child(icon(if key { "\u{e8d7}" } else { "\u{e72e}" }))
                .child(label)
                .on_click(cx.listener(move |a, _, _, cx| {
                    if !a.busy {
                        a.method(key);
                    }
                    cx.notify()
                }))
        };
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child("Authentication")
            .child(
                div()
                    .flex()
                    .p_0p5()
                    .rounded_md()
                    .border_1()
                    .bg(rgb(BG))
                    .border_color(rgb(if self.control == Method {
                        PRIMARY
                    } else {
                        INPUT
                    }))
                    .h(px(CONTROL))
                    .child(segment(false, "Password"))
                    .child(segment(true, "SSH key")),
            )
    }

    fn servers(&self, compact: bool, cx: &Context<Self>) -> Div {
        let focused = matches!(self.control, Load(_) | Edit(_) | Remove(_));
        let selected = self
            .selected
            .filter(|id| self.filtered().any(|p| p.id == *id));
        let toolbar = div()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .px_3()
            .py_2()
            .child(self.button(New, "Add server", cx))
            .child(self.button(Keys, "Host keys", cx))
            .child(div().flex_1())
            .child(
                div()
                    .w(px(240.))
                    .min_w_0()
                    .child(self.field(5, "Search servers", cx)),
            );
        let columns = |name: String, host: String, user: String, method: &'static str| {
            div()
                .flex()
                .w_full()
                .items_center()
                .px_3()
                .gap_3()
                .child(div().flex_1().min_w_0().truncate().child(name))
                .child(div().flex_1().min_w_0().truncate().child(host))
                .child(div().w(relative(0.20)).truncate().child(user))
                .when(!compact, |d| d.child(div().w(px(112.)).child(method)))
        };
        let rows = self.filtered().enumerate().map(|(i, p)| {
            let id = p.id;
            let active = selected == Some(id);
            let name = if p.name.is_empty() {
                p.addr.clone()
            } else {
                p.name.clone()
            };
            div()
                .id(("server", i))
                .role(accesskit::Role::Row)
                .aria_label(p.label.clone())
                .aria_selected(active)
                .flex()
                .items_center()
                .h(px(30.))
                .bg(rgb(if active && focused {
                    SELECTION
                } else if active {
                    SELECTED
                } else if i % 2 == 1 {
                    SURFACE
                } else {
                    BG
                }))
                .when(!active, |d| d.hover(|d| d.bg(rgb(HOVER))))
                .child(columns(
                    name,
                    p.addr.clone(),
                    p.user.clone(),
                    if p.key { "SSH key" } else { "Password" },
                ))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |a, e: &MouseDownEvent, _, cx| {
                        if a.busy {
                            return;
                        }
                        a.selected = Some(id);
                        a.control = Load(id);
                        if e.click_count == 2 {
                            a.activate(Load(id), cx)
                        }
                        cx.notify()
                    }),
                )
        });
        let count = self.filtered().count();
        let footer = div()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .px_3()
            .py_2()
            .border_t_1()
            .border_color(rgb(BORDER))
            .bg(rgb(SURFACE))
            .child(div().flex_1().text_color(rgb(MUTED)).child(format!(
                "{count} {}",
                if count == 1 { "server" } else { "servers" }
            )))
            .when_some(selected, |d, id| {
                d.child(self.button(Edit(id), "Edit", cx))
                    .child(self.button(Remove(id), "Remove", cx))
                    .child(self.button(Load(id), "Connect", cx))
            });
        let body = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(toolbar)
            .when(self.busy, |d| {
                d.child(div().px_3().text_color(rgb(PRIMARY)).child(self.progress))
            });
        self.feedback(None, body)
            .child(
                columns(
                    "Name".into(),
                    "Host".into(),
                    "User".into(),
                    "Authentication",
                )
                .h(px(28.))
                .bg(rgb(SURFACE))
                .border_y_1()
                .border_color(rgb(BORDER))
                .text_color(rgb(MUTED))
                .text_xs(),
            )
            .when(count == 0, |d| {
                d.child(
                    div()
                        .p_3()
                        .text_color(rgb(MUTED))
                        .child(if self.profiles.is_empty() {
                            "No saved servers. Choose Add server to get started."
                        } else {
                            "No matching servers."
                        }),
                )
            })
            .child(
                div()
                    .id("profiles")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .track_scroll(&self.list)
                    .children(rows),
            )
            .child(footer)
    }

    fn panel(&self, cx: &Context<Self>) -> Div {
        let panel = div()
            .flex()
            .flex_none()
            .flex_col()
            .w(px(448.))
            .max_w_full()
            .gap_3()
            .p_6()
            .rounded_lg()
            .border_1()
            .border_color(rgb(BORDER))
            .bg(rgb(SURFACE))
            .when(self.busy, |d| {
                d.child(div().text_color(rgb(PRIMARY)).child(self.progress))
            });
        let title = |label: &'static str| {
            div()
                .text_xl()
                .font_weight(FontWeight::SEMIBOLD)
                .child(label)
        };
        let actions = || {
            div()
                .flex()
                .items_center()
                .justify_end()
                .gap_2()
                .mt_1()
                .pt_4()
                .border_t_1()
                .border_color(rgb(BORDER))
                .child(self.button(Cancel, "Cancel", cx))
        };
        match self.page {
            Page::Locked => {
                let heading = if self.create {
                    "Create your Yett vault"
                } else {
                    "Unlock Yett"
                };
                panel
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(prompt())
                            .child(title(heading)),
                    )
                    .when(!self.create, |d| {
                        d.child(
                            div()
                                .text_color(rgb(MUTED))
                                .child("Enter your master password to open your local vault."),
                        )
                    })
                    .when(self.create, |d| {
                        d.child(
                            div()
                                .text_color(rgb(MUTED))
                                .child("Choose a strong master password. It cannot be recovered."),
                        )
                    })
                    .child(self.field(3, "Master password", cx))
                    .when(self.create, |d| {
                        d.child(self.field(2, "Confirm master password", cx))
                    })
                    .map(|d| self.feedback(None, d))
                    .child(self.button(
                        Unlock,
                        if self.create {
                            "Create vault"
                        } else {
                            "Unlock"
                        },
                        cx,
                    ))
            }
            Page::Home => unreachable!(),
            Page::Confirm(id) => {
                let label = self
                    .profiles
                    .iter()
                    .find(|p| p.id == id)
                    .map(|p| wrapped(&p.label));
                panel.child(title("Remove server?")).child(div().children(label))
                    .child("This deletes the saved credentials. The trusted host fingerprint will be kept.")
                    .map(|d| self.feedback(None,d))
                    .child(actions().child(self.button(Delete(id),"Remove",cx)))
            }
            Page::Form => {
                let heading = if self.edit.is_some() {
                    "Edit server"
                } else {
                    "Add server"
                };
                let host = div()
                    .flex()
                    .gap_3()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(self.field(0, "Host or IP address", cx)),
                    )
                    .child(div().w(px(96.)).child(self.field(1, "Port", cx)));
                let mut panel = panel
                    .w(px(488.))
                    .gap_2()
                    .p_5()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(icon("\u{e770}").text_size(px(20.)).text_color(rgb(PRIMARY)))
                            .child(title(heading)),
                    )
                    .child(self.field(4, "Name (optional)", cx))
                    .child(host)
                    .child(self.field(2, "Username", cx))
                    .child(self.authentication(cx));
                if self.use_key {
                    let path = self
                        .path
                        .as_ref()
                        .map(|p| wrapped(&p.to_string_lossy()))
                        .unwrap_or_else(|| {
                            if self.saved_key() {
                                "Saved key".into()
                            } else {
                                "No file selected".into()
                            }
                        });
                    let file = div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(self.button(File, "Choose key…", cx))
                        .child(div().min_w_0().text_color(rgb(MUTED)).text_xs().child(path));
                    panel = panel.child(self.feedback(Some(File), file));
                }
                let secret = if self.use_key {
                    "Passphrase (optional)"
                } else {
                    "Password"
                };
                let hint = if self.use_key {
                    "Save profile stores a copy of the key and passphrase. Connect uses them once."
                } else {
                    "Save profile stores the password in your vault. Connect uses it once."
                };
                self.feedback(None, panel.child(self.field(3, secret, cx)))
                    .child(div().text_xs().text_color(rgb(MUTED)).child(hint))
                    .child(
                        actions()
                            .child(self.button(Connect, "Connect", cx))
                            .child(self.button(Save, "Save profile", cx)),
                    )
            }
            Page::Keys => {
                let rows = self.keys.iter().enumerate().map(|(i, (addr, fp))| {
                    div()
                        .id(("key", i))
                        .py_2()
                        .child(wrapped(addr))
                        .child(fingerprint(fp))
                        .child(self.button(Forget(i), "Forget…", cx))
                });
                panel
                    .child(title("Trusted host keys"))
                    .child("Only forget a key after verifying a planned rotation.")
                    .when(self.keys.is_empty(), |d| d.child("No trusted hosts."))
                    .child(
                        div()
                            .id("keys")
                            .max_h(px(230.))
                            .overflow_y_scroll()
                            .track_scroll(&self.key_list)
                            .children(rows),
                    )
                    .child(actions())
            }
            Page::Forget(i) => {
                let (addr, fp) = &self.keys[i];
                panel
                    .child(title("Forget host key?"))
                    .child(wrapped(addr))
                    .child(fingerprint(fp))
                    .child("The next connection will require verification.")
                    .map(|d| self.feedback(None, d))
                    .child(actions().child(self.button(Forget(i), "Forget", cx)))
            }
            Page::Connecting | Page::Trust | Page::Changed => {
                let Some(t) = self.tab() else { return panel };
                if let Some((old, new)) = &t.changed {
                    return panel
                        .child(title("Host key changed"))
                        .child(wrapped(&t.addr))
                        .child(
                            div().text_color(rgb(ERROR)).child(
                                "Sign-in blocked. Verify the change with the administrator.",
                            ),
                        )
                        .child("Saved")
                        .child(fingerprint(old))
                        .child("Received")
                        .child(fingerprint(new))
                        .child(self.button(Cancel, "Close", cx));
                }
                if self.page == Page::Connecting {
                    return panel
                        .child(title("SSH"))
                        .child(t.status.clone())
                        .child(wrapped(&t.addr))
                        .child(actions());
                }
                panel.child(title("Verify host key")).child(wrapped(&t.addr))
                    .child("Check the fingerprint with the server administrator. Trust saves it in this vault.")
                    .child(fingerprint(&t.fp))
                    .child(self.button(CopyKey,"Copy fingerprint",cx))
                    .child(actions().child(self.button(Trust,"Trust and connect",cx)))
            }
            Page::Live => unreachable!(),
        }
    }
}

fn fingerprint(value: &str) -> Div {
    div()
        .font_family("Consolas")
        .text_size(px(13.))
        .child(format!("SHA256:{value}"))
}

impl Render for Yett {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.page != Page::Live {
            self.caps = caps_lock();
            if !window.is_window_active() {
                self.reveal = None;
            }
            let ts = window.text_system();
            self.cell_width = ts
                .advance(ts.resolve_font(&font("Consolas")), px(14.), 'M')
                .map_or(8., |s| f32::from(s.width));
        }
        let root = div()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|a, e, _, cx| a.key(e, cx)))
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .font_family("Segoe UI")
            .text_sm()
            .overflow_hidden();
        let root = root.when(self.page != Page::Locked, |r| {
            r.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .h(px(TOOLBAR))
                    .flex_none()
                    .bg(rgb(SURFACE))
                    .border_b_1()
                    .border_color(rgb(BORDER))
                    .px_3()
                    .child(self.button(Servers, "Servers", cx))
                    .child(
                        div()
                            .id("tabs")
                            .track_scroll(&self.tab_scroll)
                            .flex()
                            .flex_1()
                            .min_w_0()
                            .overflow_x_scroll()
                            .gap_1()
                            .children(self.tabs.iter().map(|t| {
                                let id = t.id;
                                let label = format!(
                                    "{}{}@{}",
                                    if t.client.is_none() {
                                        "× "
                                    } else if t.page != Page::Live {
                                        "… "
                                    } else {
                                        ""
                                    },
                                    t.user,
                                    t.addr
                                );
                                let active = self.active == Some(id);
                                div()
                                    .id(("tab", id))
                                    .cursor_pointer()
                                    .hover(|d| d.bg(rgb(HOVER)))
                                    .role(accesskit::Role::Tab)
                                    .aria_label(label.clone())
                                    .aria_selected(active)
                                    .flex_none()
                                    .max_w(px(190.))
                                    .truncate()
                                    .px_2()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgb(if active { SELECTION } else { BG }))
                                    .text_color(rgb(if active { PRIMARY } else { MUTED }))
                                    .child(label)
                                    .on_click(cx.listener(move |a, _, _, cx| {
                                        a.activate(Switch(id), cx);
                                        cx.notify()
                                    }))
                            })),
                    )
                    .child(self.button(Lock, "Lock", cx)),
            )
        });
        if self.page != Page::Form {
            self.last_focus = None;
        } else if self.last_focus != Some(self.control) {
            self.last_focus = Some(self.control);
            if matches!(self.control, Input(4) | Input(0) | Input(1) | Input(2)) {
                self.form_scroll.set_offset(point(px(0.), px(0.)));
            } else if matches!(self.control, Input(3) | Save | Connect | Cancel | File) {
                self.form_scroll.scroll_to_bottom()
            }
        }
        if self.page == Page::Home {
            return root.child(self.servers(window.viewport_size().width < px(640.), cx));
        }
        if self.page != Page::Live {
            return root.child(
                div()
                    .id((
                        "connection-scroll",
                        match self.page {
                            Page::Form => 1usize,
                            Page::Home => 2,
                            Page::Keys => 3,
                            _ => 0,
                        },
                    ))
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scroll()
                    .when(self.page == Page::Form, |d| {
                        d.track_scroll(&self.form_scroll)
                    })
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .items_center()
                            .min_h_full()
                            .p_3()
                            .justify_center()
                            .child(self.panel(cx)),
                    ),
            );
        }
        let ts = window.text_system();
        let width = f32::from(
            ts.advance(ts.resolve_font(&font("Consolas")), px(16.), 'M')
                .unwrap_or(size(px(9.), px(HEIGHT)))
                .width,
        );
        let size = window.viewport_size();
        let grid = Grid(
            ((f32::from(size.width) - 2. * INSET) / width).max(2.) as usize,
            ((f32::from(size.height) - 2. * TOOLBAR - 2. * INSET) / HEIGHT).max(1.) as usize,
        );
        let Some(t) = self.current() else { return root };
        if t.term.size != grid {
            t.term.resize(grid);
            t.send(Command::Resize(grid.0 as u32, grid.1 as u32));
        }
        let ended = t.client.is_none();
        let history = t.term.in_history();
        let status = if ended {
            t.status.clone()
        } else if !t.warning.is_empty() {
            t.warning.clone()
        } else if let Some(msg) = t.term.warning {
            msg.into()
        } else {
            format!("{} × {}    F6 · Actions", grid.0, grid.1)
        };
        let terminal = t.term.view(width);
        #[cfg(all(windows, test))]
        let terminal = terminal.child(
            canvas(|_, _, _| (), |_, _, _, _| ssh::tests::bench::painted())
                .absolute()
                .size_full(),
        );
        let position = move |p: Point<Pixels>| {
            (
                (f32::from(p.x) - INSET) / width,
                (f32::from(p.y) - TOOLBAR - INSET) / HEIGHT,
            )
        };
        root.child(
            div()
                .flex_1()
                .min_h_0()
                .overflow_hidden()
                .p(px(INSET))
                .cursor_text()
                .child(terminal)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |a, e: &MouseDownEvent, _, cx| {
                        a.toolbar = false;
                        let (x, y) = position(e.position);
                        if let Some(t) = a.current() {
                            t.term.select(x, y, true)
                        }
                        cx.notify()
                    }),
                )
                .on_mouse_move(cx.listener(move |a, e: &MouseMoveEvent, _, cx| {
                    if e.pressed_button == Some(MouseButton::Left) {
                        let (x, y) = position(e.position);
                        if let Some(t) = a.current() {
                            t.term.select(x, y, false)
                        }
                        cx.notify()
                    }
                }))
                .on_scroll(cx.listener(|a, e: &ScrollEvent, _, cx| {
                    if let Some(t) = a.current() {
                        t.term
                            .wheel(f32::from(e.delta.pixel_delta(px(HEIGHT)).y) / HEIGHT)
                    }
                    cx.notify()
                })),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .px_2()
                .min_h(px(TOOLBAR))
                .flex_none()
                .bg(rgb(SURFACE))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_xs()
                        .text_color(rgb(if ended { ERROR } else { MUTED }))
                        .child(status),
                )
                .when(history, |d| d.child(self.button(Bottom, "Latest", cx)))
                .when(ended, |d| d.child(self.button(Reconnect, "Reconnect", cx)))
                .child(self.button(Disconnect, "Close", cx)),
        )
    }
}
fn wrapped(text: &str) -> String {
    text.chars()
        .enumerate()
        .flat_map(|(i, c)| {
            ((i > 0 && i % 36 == 0).then_some('\u{200b}'))
                .into_iter()
                .chain([c])
        })
        .collect()
}
#[cfg(windows)]
fn caps_lock() -> bool {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetKeyState(key: i32) -> i16;
    }
    // SAFETY: VK_CAPITAL is a documented virtual key, no pointers are involved.
    unsafe { GetKeyState(0x14) & 1 != 0 }
}
#[cfg(not(windows))]
fn caps_lock() -> bool {
    false
}

fn main() {
    launch(|app, cx| app.request(Request::Inspect, cx))
}
fn launch(init: impl FnOnce(&mut Yett, &mut Context<Yett>) + 'static) {
    gpui_platform::application().run(move |cx| {
        cx.on_window_closed(|cx, _| cx.quit()).detach();
        let bounds = Bounds::centered(None, size(px(940.), px(640.)), cx);
        let opening = cx.open_window(
            WindowOptions {
                titlebar: Some(TitlebarOptions {
                    title: Some("Yett".into()),
                    ..Default::default()
                }),
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(480.), px(560.))),
                ..Default::default()
            },
            move |window, cx| {
                cx.new(|cx| {
                    let focus = cx.focus_handle();
                    window.focus(&focus, cx);
                    let mut app = Yett {
                        focus,
                        page: Page::Locked,
                        fields: ["", "22", "", "", "", ""].map(|s| Secret::new(s.to_owned())),
                        control: Input(3),
                        invalid: None,
                        editor: Default::default(),
                        use_key: false,
                        path: None,
                        error: String::new(),
                        vault: Vault::start(),
                        busy: false,
                        progress: "",
                        create: false,
                        profiles: vec![],
                        keys: vec![],
                        reactor: None,
                        tabs: vec![],
                        active: None,
                        next: 0,
                        generation: 0,
                        edit: None,
                        selected: None,
                        toolbar: false,
                        list: ScrollHandle::new(),
                        key_list: ScrollHandle::new(),
                        tab_scroll: ScrollHandle::new(),
                        reveal: None,
                        caps: false,
                        blocked: [false; 6],
                        scroll: Default::default(),
                        cell_width: 8.,
                        form_scroll: ScrollHandle::new(),
                        last_focus: None,
                    };
                    init(&mut app, cx);
                    app
                })
            },
        );
        cx.spawn(async move |cx| {
            opening.await.expect("Could not open Yett");
            cx.update(|cx| cx.activate(true));
        })
        .detach();
    })
}

#[::core::prelude::v1::test]
fn trust_address_is_canonical() {
    assert_eq!(
        address("HOST.example.", 22).as_deref(),
        Some("host.example:22")
    );
    assert_eq!(
        address("2001:0db8::1", 2222).as_deref(),
        Some("[2001:db8::1]:2222")
    );
    assert_ne!(address("localhost", 22), address("127.0.0.1", 22));
    assert_ne!(address("localhost", 22), address("localhost", 2200));
    for invalid in ["", "-host", "bad..name", "host:22", "user@host"] {
        assert!(address(invalid, 22).is_none())
    }
}
