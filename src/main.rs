#![windows_subsystem = "windows"]
mod ssh;
mod terminal;
use gpui::{prelude::FluentBuilder, *};
use ssh::{Client, Command, Login, Secret, Update};
use std::{collections::HashMap, net::SocketAddr, path::PathBuf};
use terminal::{BG, Grid, HEIGHT, Terminal};
use zeroize::Zeroize;

const GREEN: u32 = 0x75dfb5;
const DIM: u32 = 0x9ca9b9;
#[derive(Clone, Copy, PartialEq)]
enum Page {
    Home,
    Form,
    Connecting,
    Trust,
    Live,
}
struct Yett {
    focus: FocusHandle,
    page: Page,
    fields: [Secret; 4],
    field: usize,
    select_all: bool,
    use_key: bool,
    path: Option<PathBuf>,
    error: String,
    addr: Option<SocketAddr>,
    known: HashMap<SocketAddr, String>,
    fingerprint: String,
    client: Option<Client>,
    generation: u64,
    term: Terminal,
}
impl Yett {
    fn form(&mut self) {
        self.client = None;
        self.generation += 1;
        self.term = Terminal::new();
        self.page = Page::Form;
        self.error.clear();
        self.field = 0;
        self.select_all = true;
    }
    fn connect(&mut self, cx: &mut Context<Self>) {
        let Ok(ip) = self.fields[0].trim().parse() else {
            self.error = "Enter a valid IP address.".into();
            return;
        };
        let Ok(port) = self.fields[1].parse::<u16>() else {
            self.error = "Enter a valid port.".into();
            return;
        };
        let addr = SocketAddr::new(ip, port);
        let user = self.fields[2].trim().to_owned();
        if port == 0 || user.is_empty() {
            self.error = "Check the port and username.".into();
            return;
        }
        if self.use_key && self.path.is_none() {
            self.error = "Select a private key.".into();
            return;
        }
        let login = Login {
            addr,
            user,
            secret: std::mem::take(&mut self.fields[3]),
            key: if self.use_key {
                self.path.clone()
            } else {
                None
            },
            known: self.known.get(&addr).cloned(),
        };
        let Ok((client, rx)) = Client::start(login) else {
            self.error = "Could not start SSH.".into();
            return;
        };
        self.addr = Some(addr);
        self.client = Some(client);
        self.error.clear();
        self.page = Page::Connecting;
        let id = self.generation;
        cx.spawn(async move |this, cx| {
            let mut processed = 0;
            while let Ok(update) = rx.recv().await {
                if let Update::Data(bytes) = &update {
                    processed += bytes.len();
                }
                let ok = this.update(cx, |app, cx| {
                    if id != app.generation {
                        return false;
                    }
                    match update {
                        Update::Verify(fp) => {
                            app.fingerprint = fp;
                            app.page = Page::Trust
                        }
                        Update::Ready => app.page = Page::Live,
                        Update::Data(bytes) => {
                            for s in app.term.feed(&bytes) {
                                app.send(Command::Input(Secret::new(s)))
                            }
                        }
                        Update::Closed(msg) => {
                            app.form();
                            app.error = msg.into();
                        }
                    }
                    cx.notify();
                    true
                });
                if !matches!(ok, Ok(true)) {
                    break;
                }
                if processed >= 65536 {
                    processed = 0;
                    futures_lite::future::yield_now().await;
                }
            }
        })
        .detach();
    }
    fn send(&mut self, cmd: Command) {
        if let Some(client) = &self.client
            && !client.send(cmd)
        {
            self.form();
            self.error = "SSH queue error. Connection closed.".into();
        }
    }
    fn key(&mut self, e: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        let k = &e.keystroke;
        let name = k.key.as_str();
        match self.page {
            Page::Home if name == "enter" => self.form(),
            Page::Live => {
                if let Some(input) = self.term.input(k, cx) {
                    self.send(Command::Input(Secret::new(input)))
                }
            }
            Page::Form => {
                self.error.clear();
                let field = &mut self.fields[self.field];
                match name {
                    "escape" => {
                        self.fields[3].zeroize();
                        self.page = Page::Home
                    }
                    "tab" => {
                        self.field = (self.field + if k.modifiers.shift { 3 } else { 1 }) % 4;
                        self.select_all = true
                    }
                    "enter" => self.connect(cx),
                    "a" if k.modifiers.control => self.select_all = true,
                    "backspace" | "delete" => {
                        if self.select_all {
                            field.zeroize()
                        } else {
                            field.pop();
                        }
                        self.select_all = false
                    }
                    _ => {
                        let input = if k.modifiers.control && name == "v" {
                            cx.read_from_clipboard().and_then(|v| v.text())
                        } else if name == "space" {
                            Some(" ".into())
                        } else {
                            k.key_char.clone()
                        };
                        if let Some(s) = input {
                            let s = Secret::new(s);
                            if self.select_all {
                                field.zeroize()
                            }
                            self.select_all = false;
                            let remaining = 4096usize.saturating_sub(field.chars().count());
                            field.extend(s.chars().filter(|c| !c.is_control()).take(remaining));
                        }
                    }
                }
            }
            _ if name == "escape" => self.form(),
            _ => return,
        }
        cx.notify();
    }
    fn button(
        &self,
        label: &'static str,
        primary: bool,
        cx: &Context<Self>,
        f: impl Fn(&mut Self, &mut Context<Self>) + 'static,
    ) -> Stateful<Div> {
        div()
            .id(label)
            .flex()
            .items_center()
            .justify_center()
            .h(px(38.))
            .px_4()
            .rounded_md()
            .bg(rgb(if primary { GREEN } else { 0x272e38 }))
            .text_color(rgb(if primary { BG } else { 0xe4ebf3 }))
            .font_weight(FontWeight::SEMIBOLD)
            .cursor_pointer()
            .hover(move |d| d.bg(rgb(if primary { 0x9eebcd } else { 0x343e4a })))
            .child(label)
            .on_click(cx.listener(move |app, _, _, cx| {
                f(app, cx);
                cx.notify()
            }))
    }
    fn field(&self, i: usize, label: &'static str, cx: &Context<Self>) -> Div {
        let active = self.field == i;
        let value = if i == 3 {
            "•".repeat(self.fields[i].chars().count())
        } else {
            self.fields[i].to_string()
        };
        let value = value
            .chars()
            .rev()
            .take(if i == 1 { 5 } else { 32 })
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<String>();
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(div().text_color(rgb(DIM)).child(label))
            .child(
                div()
                    .id(("input", i))
                    .cursor_text()
                    .flex()
                    .items_center()
                    .px_3()
                    .h(px(38.))
                    .rounded_md()
                    .border_1()
                    .border_color(rgb(if active { GREEN } else { 0x39404a }))
                    .bg(rgb(BG))
                    .overflow_hidden()
                    .child(
                        div()
                            .whitespace_nowrap()
                            .when(active && self.select_all, |d| d.bg(rgb(0x28594d)))
                            .child(value),
                    )
                    .when(active, |d| {
                        d.child(div().w(px(1.)).h(px(17.)).bg(rgb(GREEN)))
                    })
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.field = i;
                        app.select_all = true;
                        cx.notify()
                    })),
            )
    }
    fn panel(&self, cx: &Context<Self>) -> Div {
        let panel = div()
            .flex()
            .flex_col()
            .w(px(444.))
            .gap_4()
            .p_6()
            .rounded_xl()
            .border_1()
            .border_color(rgb(0x2d353f))
            .bg(rgb(0x191f27));
        let title = |s: &'static str| div().text_xl().font_weight(FontWeight::SEMIBOLD).child(s);
        let cancel = self.button("Cancel", false, cx, |app, _| {
            if app.page == Page::Form {
                app.fields[3].zeroize();
                app.page = Page::Home
            } else {
                app.form()
            }
        });
        match self.page {
            Page::Home => div()
                .flex()
                .flex_col()
                .items_center()
                .gap_6()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .text_3xl()
                        .font_weight(FontWeight::BOLD)
                        .child(
                            div()
                                .font_family("Consolas")
                                .text_color(rgb(GREEN))
                                .child(">_"),
                        )
                        .child("Yett"),
                )
                .child(self.button("+   New connection", true, cx, |app, _| app.form())),
            Page::Form => panel
                .child(title("New connection"))
                .child(
                    div()
                        .flex()
                        .gap_3()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(self.field(0, "IP address", cx)),
                        )
                        .child(div().w(px(92.)).child(self.field(1, "Port", cx))),
                )
                .child(self.field(2, "Username", cx))
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(self.button("Password", !self.use_key, cx, |a, _| {
                            if a.use_key {
                                a.fields[3].zeroize()
                            }
                            a.use_key = false;
                            a.field = 3
                        }))
                        .child(self.button("SSH key", self.use_key, cx, |a, _| {
                            if !a.use_key {
                                a.fields[3].zeroize()
                            }
                            a.use_key = true;
                            a.field = 3
                        })),
                )
                .when(self.use_key, |p| {
                    p.child(
                        div()
                            .flex()
                            .gap_2()
                            .items_center()
                            .child(self.button("Choose file", false, cx, |_, cx| {
                                cx.spawn(async move |this, cx| {
                                    if let Some(file) = rfd::AsyncFileDialog::new()
                                        .set_title("Select a private SSH key")
                                        .pick_file()
                                        .await
                                    {
                                        let _ = this.update(cx, |a, cx| {
                                            a.path = Some(file.path().to_owned());
                                            cx.notify()
                                        });
                                    }
                                })
                                .detach();
                            }))
                            .child(
                                div().overflow_hidden().whitespace_nowrap().child(
                                    self.path
                                        .as_ref()
                                        .and_then(|p| p.file_name())
                                        .map(|n| n.to_string_lossy().into_owned())
                                        .unwrap_or("Private key".into()),
                                ),
                            ),
                    )
                })
                .child(self.field(
                    3,
                    if self.use_key {
                        "Key passphrase (optional)"
                    } else {
                        "Password"
                    },
                    cx,
                ))
                .when(!self.error.is_empty(), |p| {
                    p.child(div().text_color(rgb(0xff9d95)).child(self.error.clone()))
                })
                .child(
                    div()
                        .flex()
                        .justify_end()
                        .gap_2()
                        .child(cancel)
                        .child(self.button("Connect", true, cx, Self::connect)),
                ),
            Page::Connecting => panel
                .child(title("Connecting…"))
                .child(self.addr.unwrap().to_string())
                .child(cancel),
            Page::Trust => panel
                .child(title("Verify host key"))
                .child(format!(
                    "Confirm the SHA-256 fingerprint for {} with your server administrator.",
                    self.addr.unwrap()
                ))
                .child(
                    div()
                        .font_family("Consolas")
                        .text_color(rgb(GREEN))
                        .child(self.fingerprint.clone()),
                )
                .child(
                    div()
                        .flex()
                        .justify_end()
                        .gap_2()
                        .child(cancel)
                        .child(self.button("Trust and connect", true, cx, |a, _| {
                            a.known.insert(a.addr.unwrap(), a.fingerprint.clone());
                            a.page = Page::Connecting;
                            a.send(Command::Accept);
                        })),
                ),
            Page::Live => unreachable!(),
        }
    }
}

impl Render for Yett {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let root = div()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::key))
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(BG))
            .text_color(rgb(0xeff4fb))
            .font_family("Segoe UI")
            .text_sm()
            .overflow_hidden();
        if self.page != Page::Live {
            return root.items_center().justify_center().child(self.panel(cx));
        }
        let ts = window.text_system();
        let width = f32::from(
            ts.advance(ts.resolve_font(&font("Consolas")), px(16.), 'M')
                .unwrap_or(size(px(9.), px(HEIGHT)))
                .width,
        );
        let size = window.viewport_size();
        let grid = Grid(
            ((f32::from(size.width) - 24.) / width).max(2.) as usize,
            ((f32::from(size.height) - 68.) / HEIGHT).max(1.) as usize,
        );
        if self.term.size != grid {
            self.term.resize(grid);
            self.send(Command::Resize(grid.0 as u32, grid.1 as u32));
        }
        root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .px_3()
                .h(px(48.))
                .bg(rgb(0x191f27))
                .child(div().text_color(rgb(GREEN)).child(format!(
                    "{}@{}",
                    self.fields[2].as_str(),
                    self.addr.unwrap()
                )))
                .child(self.button("Disconnect", false, cx, |app, _| app.form())),
        )
        .child(
            div()
                .p(px(10.))
                .child(self.term.view(width))
                .on_scroll_wheel(cx.listener(|a, e: &ScrollWheelEvent, _, cx| {
                    a.term.scroll(
                        (f32::from(e.delta.pixel_delta(px(HEIGHT)).y) / HEIGHT).round() as i32,
                    );
                    cx.notify()
                })),
        )
    }
}
fn main() {
    Application::new().run(|cx| {
        cx.on_window_closed(|cx| cx.quit()).detach();
        let bounds = Bounds::centered(None, size(px(940.), px(640.)), cx);
        cx.open_window(
            WindowOptions {
                titlebar: Some(TitlebarOptions {
                    title: Some("Yett".into()),
                    ..Default::default()
                }),
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(480.), px(560.))),
                ..Default::default()
            },
            |window, cx| {
                cx.new(|cx| {
                    let focus = cx.focus_handle();
                    window.focus(&focus);
                    Yett {
                        focus,
                        page: Page::Home,
                        fields: ["", "22", "", ""].map(|s| Secret::new(s.to_owned())),
                        field: 0,
                        select_all: false,
                        use_key: false,
                        path: None,
                        error: String::new(),
                        addr: None,
                        known: HashMap::new(),
                        fingerprint: String::new(),
                        client: None,
                        generation: 0,
                        term: Terminal::new(),
                    }
                })
            },
        )
        .unwrap();
        cx.activate(true);
    })
}
