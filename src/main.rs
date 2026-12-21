#![windows_subsystem = "windows"]
mod ssh;
mod terminal;
use gpui::{prelude::FluentBuilder, *};
use ssh::{Client, Command, Login, Secret, Update};
use std::{collections::HashMap, net::SocketAddr, path::PathBuf};
use terminal::{BG, Grid, HEIGHT, Terminal};
use zeroize::Zeroize;

mod theme {
    pub const SURFACE: u32 = 0x191f27;
    pub const TEXT: u32 = 0xeff4fb;
    pub const MUTED: u32 = 0xaab6c6;
    pub const BORDER: u32 = 0x303a46;
    pub const INPUT: u32 = 0x445161;
    pub const HOVER: u32 = 0x354252;
    pub const SELECTED: u32 = 0x293544;
    pub const PRIMARY: u32 = 0x75dfb5;
    pub const PRIMARY_HOVER: u32 = 0x99edcd;
    pub const PRIMARY_DOWN: u32 = 0x54c69b;
    pub const SELECTION: u32 = 0x28594d;
    pub const ERROR: u32 = 0xffaaa3;
    pub const CONTROL: f32 = 34.;
    pub const TOOLBAR: f32 = 44.;
    pub const INSET: f32 = 10.;
}
use theme::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Control {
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
    control: Control,
    invalid: Option<Control>,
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
        self.invalid = None;
        self.control = Input(0);
        self.select_all = true;
    }
    fn reject(&mut self, control: Control, message: &str) {
        self.control = control;
        self.invalid = Some(control);
        self.select_all = true;
        self.error = message.into();
    }

    fn connect(&mut self, cx: &mut Context<Self>) {
        let Ok(ip) = self.fields[0].trim().parse() else {
            return self.reject(Input(0), "Enter an IPv4 or IPv6 address.");
        };
        let Ok(port @ 1..=65535) = self.fields[1].parse::<u16>() else {
            return self.reject(Input(1), "Use 1–65535.");
        };
        let addr = SocketAddr::new(ip, port);
        let user = self.fields[2].trim().to_owned();
        if user.is_empty() {
            return self.reject(Input(2), "Enter your SSH username.");
        }
        if self.use_key && self.path.is_none() {
            return self.reject(File, "Choose a private key file.");
        }
        self.invalid = None;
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
        self.control = Cancel;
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
    fn clear_error(&mut self, target: Control) {
        if self.invalid.is_none() || self.invalid == Some(target) {
            self.invalid = None;
            self.error.clear();
        }
    }

    fn method(&mut self, key: bool) {
        if self.use_key != key {
            self.fields[3].zeroize();
            self.use_key = key;
            self.clear_error(File);
        }
        self.control = Method;
    }

    fn activate(&mut self, control: Control, cx: &mut Context<Self>) {
        match (self.page, control) {
            (Page::Form, Cancel) => {
                self.fields[3].zeroize();
                self.page = Page::Home;
                self.control = New;
            }
            (Page::Home, New)
            | (Page::Live, Disconnect)
            | (Page::Connecting | Page::Trust, Cancel) => self.form(),
            (Page::Form, Connect | Input(_)) => self.connect(cx),
            (Page::Form, Method) => self.method(!self.use_key),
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
                            a.select_all = true;
                            a.path = Some(file.path().to_owned());
                            cx.notify()
                        });
                    }
                })
                .detach();
            }
            (Page::Trust, Trust) => {
                self.known
                    .insert(self.addr.unwrap(), self.fingerprint.clone());
                self.page = Page::Connecting;
                self.control = Cancel;
                self.send(Command::Accept);
            }
            _ => {}
        }
    }

    fn key(&mut self, e: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        let k = &e.keystroke;
        let name = k.key.as_str();
        if self.page == Page::Live {
            if let Some(input) = self.term.input(k, cx) {
                self.send(Command::Input(Secret::new(input)))
            }
        } else if name == "tab" {
            let order: &[Control] = match self.page {
                Page::Form if self.use_key => &[
                    Input(0),
                    Input(1),
                    Input(2),
                    Method,
                    File,
                    Input(3),
                    Cancel,
                    Connect,
                ],
                Page::Form => &[
                    Input(0),
                    Input(1),
                    Input(2),
                    Method,
                    Input(3),
                    Cancel,
                    Connect,
                ],
                Page::Trust => &[Cancel, Trust],
                _ => return,
            };
            self.control = cycle(order, self.control, k.modifiers.shift);
            self.select_all = true;
        } else if name == "escape" {
            self.activate(Cancel, cx);
        } else if self.control == Method && matches!(name, "left" | "right") {
            self.method(name == "right");
        } else if name == "enter" || (name == "space" && !matches!(self.control, Input(_))) {
            if !e.is_held {
                self.activate(self.control, cx);
            }
        } else if let (Page::Form, Input(i)) = (self.page, self.control) {
            if name != "a" || !k.modifiers.control {
                self.clear_error(Input(i));
            }
            let field = &mut self.fields[i];
            match name {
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
        cx.notify();
    }

    fn button(&self, control: Control, label: &'static str, cx: &Context<Self>) -> Stateful<Div> {
        let primary = matches!(control, Connect | New | Trust);
        let focused = self.control == control;
        div()
            .id(label)
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .h(px(CONTROL))
            .px_4()
            .rounded_md()
            .border_1()
            .border_color(rgb(match (focused, primary) {
                (true, true) => TEXT,
                (true, false) => PRIMARY,
                (false, true) => PRIMARY,
                _ => INPUT,
            }))
            .bg(rgb(if primary { PRIMARY } else { SURFACE }))
            .text_color(rgb(if primary { BG } else { TEXT }))
            .font_weight(FontWeight::SEMIBOLD)
            .hover(move |d| {
                let d = d.bg(rgb(if primary { PRIMARY_HOVER } else { HOVER }));
                if control == Disconnect {
                    d.text_color(rgb(ERROR))
                } else {
                    d
                }
            })
            .active(move |d| d.bg(rgb(if primary { PRIMARY_DOWN } else { BG })))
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
                    .text_color(rgb(ERROR))
                    .child(self.error.clone()),
            )
        })
    }

    fn field(&self, i: usize, label: &'static str, cx: &Context<Self>) -> Div {
        let active = self.control == Input(i);
        let invalid = self.invalid == Some(Input(i));
        let value = if i == 3 {
            "•".repeat(self.fields[i].chars().count())
        } else {
            self.fields[i].to_string()
        };
        let selected = active && self.select_all && !value.is_empty();
        let input = div()
            .id(("input", i))
            .cursor_text()
            .flex()
            .items_center()
            .justify_end()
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
            .when(!invalid && !active, |d| {
                d.hover(|d| d.border_color(rgb(MUTED)))
            })
            .bg(rgb(BG))
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .overflow_hidden()
                    .justify_end()
                    .child(
                        div()
                            .flex_none()
                            .whitespace_nowrap()
                            .when(selected, |d| d.bg(rgb(SELECTION)))
                            .child(value),
                    )
                    .when(active && !selected, |d| {
                        d.child(div().flex_none().w(px(1.)).h(px(16.)).bg(rgb(PRIMARY)))
                    })
                    .child(div().flex_grow(1.)),
            )
            .on_click(cx.listener(move |a, _, _, cx| {
                a.control = Input(i);
                a.select_all = true;
                cx.notify()
            }));
        self.feedback(
            Some(Input(i)),
            div().flex().flex_col().gap_1().child(label).child(input),
        )
    }

    fn authentication(&self, cx: &Context<Self>) -> Div {
        let segment = |key: bool, label: &'static str| {
            let selected = key == self.use_key;
            div()
                .id(label)
                .flex()
                .flex_1()
                .items_center()
                .justify_center()
                .rounded_sm()
                .text_color(rgb(if selected { TEXT } else { MUTED }))
                .when(selected, |d| {
                    d.bg(rgb(SELECTED)).font_weight(FontWeight::SEMIBOLD)
                })
                .when(!selected, |d| {
                    d.hover(|d| d.bg(rgb(HOVER)).text_color(rgb(TEXT)))
                })
                .active(|d| d.bg(rgb(INPUT)))
                .child(label)
                .on_click(cx.listener(move |a, _, _, cx| {
                    a.method(key);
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
            .bg(rgb(SURFACE));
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
            Page::Home => div().flex().flex_col().items_center().gap_4()
                .child(title("Yett")).child(self.button(New,"New SSH connection",cx)),
            Page::Form => panel
                .child(title("New SSH connection"))
                .child(div().flex().gap_3()
                    .child(div().flex_1().min_w_0().child(self.field(0,"IP address",cx)))
                    .child(div().w(px(96.)).child(self.field(1,"Port",cx))))
                .child(self.field(2,"Username",cx))
                .child(self.authentication(cx))
                .when(self.use_key,|p| p.child(self.feedback(Some(File),
                    div().flex().flex_col().gap_1().child(div().flex().items_center().gap_3()
                        .child(self.button(File,"Choose key…",cx))
                        .child(div().min_w_0().truncate().text_color(rgb(MUTED)).child(
                            self.path.as_ref().and_then(|p| p.file_name())
                            .map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(||"No file selected".into())
                        ))))))
                .child(self.field(3,if self.use_key {"Passphrase (optional)"} else {"Password"},cx))
                .map(|d| self.feedback(None,d))
                .child(actions().child(self.button(Connect,"Connect",cx))),
            Page::Connecting => panel.child(title("Connecting…"))
                .child(div().font_family("Consolas").child(self.addr.unwrap().to_string()))
                .child(actions()),
            Page::Trust => panel.child(title("Verify host key"))
                .child(div().font_family("Consolas").child(self.addr.unwrap().to_string()))
                .child("Check this SHA-256 fingerprint with your server administrator before connecting.")
                .child(div().font_family("Consolas").text_size(px(13.)).p_3().rounded_md().bg(rgb(BG)).child(self.fingerprint.clone()))
                .child(div().text_color(rgb(MUTED)).child("Yett remembers this key until you quit."))
                .child(actions().child(self.button(Trust,"Trust and connect",cx))),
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
            .text_color(rgb(TEXT))
            .font_family("Segoe UI")
            .text_sm()
            .overflow_hidden();
        if self.page != Page::Live {
            return root.child(
                div()
                    .id("connection-scroll")
                    .size_full()
                    .overflow_y_scroll()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .items_center()
                            .justify_center()
                            .min_h_full()
                            .p_3()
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
            ((f32::from(size.height) - TOOLBAR - 2. * INSET) / HEIGHT).max(1.) as usize,
        );
        if self.term.size != grid {
            self.term.resize(grid);
            self.send(Command::Resize(grid.0 as u32, grid.1 as u32));
        }
        root.child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .px_3()
                .h(px(TOOLBAR))
                .flex_none()
                .bg(rgb(SURFACE))
                .border_b_1()
                .border_color(rgb(BORDER))
                .child(div().text_xs().text_color(rgb(PRIMARY)).child("Connected"))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_family("Consolas")
                        .child(format!("{}@{}", self.fields[2].trim(), self.addr.unwrap())),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(MUTED))
                        .child(format!("{} × {}", grid.0, grid.1)),
                )
                .child(self.button(Disconnect, "Disconnect", cx)),
        )
        .child(
            div()
                .p(px(INSET))
                .child(self.term.view(width))
                .on_scroll(cx.listener(|a, e: &ScrollEvent, _, cx| {
                    a.term.scroll(
                        (f32::from(e.delta.pixel_delta(px(HEIGHT)).y) / HEIGHT).round() as i32,
                    );
                    cx.notify()
                })),
        )
    }
}
fn main() {
    gpui_platform::application().run(|cx| {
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
            |window, cx| {
                cx.new(|cx| {
                    let focus = cx.focus_handle();
                    window.focus(&focus, cx);
                    Yett {
                        focus,
                        page: Page::Form,
                        fields: ["", "22", "", ""].map(|s| Secret::new(s.to_owned())),
                        control: Input(0),
                        invalid: None,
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
        );
        cx.spawn(async move |cx| {
            opening.await.expect("Could not open Yett");
            cx.update(|cx| cx.activate(true));
        })
        .detach();
    })
}
