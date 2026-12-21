use alacritty_terminal::{
    Term,
    event::{Event, EventListener},
    grid::{Dimensions, Scroll},
    index::{Column, Line, Point as CellPoint, Side},
    selection::{Selection, SelectionRange, SelectionType},
    term::{Config, TermDamage, TermMode, cell::Flags},
    vte::ansi::{Color, CursorShape, NamedColor, Processor},
};
use gpui::{prelude::FluentBuilder, *};
use std::cell::RefCell;

pub const BG: u32 = 0x101419;
pub const HEIGHT: f32 = 20.;
#[derive(Clone)]
pub struct Replies(pub std::rc::Rc<RefCell<Vec<String>>>);
impl EventListener for Replies {
    fn send_event(&self, e: Event) {
        if let Event::PtyWrite(text) = e {
            self.0.borrow_mut().push(text);
        }
    }
}
#[derive(Clone, Copy, PartialEq)]
pub struct Grid(pub usize, pub usize);
impl Dimensions for Grid {
    fn columns(&self) -> usize {
        self.0
    }
    fn screen_lines(&self) -> usize {
        self.1
    }
    fn total_lines(&self) -> usize {
        self.1
    }
}
struct Run {
    text: SharedString,
    style: (u32, u32, bool),
    cells: usize,
}
pub struct Terminal {
    rows: Vec<Vec<Run>>,
    term: Term<Replies>,
    parser: Processor,
    pub size: Grid,
    replies: Replies,
    fraction: f32,
    selection: Option<SelectionRange>,
    pub warning: Option<&'static str>,
}
impl Terminal {
    pub fn new() -> Self {
        let size = Grid(80, 24);
        let replies = Replies(Default::default());
        Self {
            rows: Vec::new(),
            term: Term::new(
                Config {
                    scrolling_history: 3000,
                    ..Default::default()
                },
                &size,
                replies.clone(),
            ),
            parser: Processor::new(),
            size,
            replies,
            fraction: 0.,
            selection: None,
            warning: None,
        }
    }
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<String> {
        self.parser.advance(&mut self.term, bytes);
        self.replies.0.take()
    }
    pub fn resize(&mut self, size: Grid) {
        self.rows.clear();
        self.term.resize(size);
        self.size = size
    }
    pub fn scroll(&mut self, delta: i32) {
        self.term.scroll_display(Scroll::Delta(delta))
    }
    #[cfg(test)]
    pub(crate) fn alternate(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }
    pub fn selected(&self) -> bool {
        self.term.selection.is_some()
    }
    pub fn in_history(&self) -> bool {
        self.term.grid().display_offset() != 0
    }
    pub fn bottom(&mut self) {
        self.fraction = 0.;
        self.term.scroll_display(Scroll::Bottom);
    }
    pub fn wheel(&mut self, lines: f32) {
        self.fraction += lines;
        let n = self.fraction.trunc() as i32;
        self.fraction -= n as f32;
        if n != 0 {
            self.scroll(n)
        }
    }
    pub fn select(&mut self, x: f32, y: f32, start: bool) {
        let x = x.clamp(0., self.size.0 as f32 - 0.01);
        let pos = CellPoint::new(
            Line(
                (y as i32).clamp(0, self.size.1 as i32 - 1)
                    - self.term.grid().display_offset() as i32,
            ),
            Column(x as usize),
        );
        let side = if x.fract() < 0.5 {
            Side::Left
        } else {
            Side::Right
        };
        if start {
            self.term.selection = Some(Selection::new(SelectionType::Simple, pos, side))
        } else if let Some(sel) = &mut self.term.selection {
            sel.update(pos, side)
        }
    }
    pub fn input(&mut self, k: &Keystroke, cx: &mut App) -> Option<String> {
        let mode = *self.term.mode();
        let kname = k.key.as_str();
        self.warning = None;
        if k.modifiers.control && k.modifiers.shift && kname.eq_ignore_ascii_case("c") {
            if let Some(text) = self.term.selection_to_string() {
                cx.write_to_clipboard(ClipboardItem::new_string(text))
            }
            return None;
        }
        let text = if k.modifiers.control && k.modifiers.shift && kname.eq_ignore_ascii_case("v") {
            let mut s = cx.read_from_clipboard()?.text()?;
            if s.len() > 65536 {
                self.warning = Some("Paste limit is 65,536 bytes.");
                return None;
            }
            if mode.contains(TermMode::BRACKETED_PASTE) {
                s = format!("\x1b[200~{}\x1b[201~", s.replace('\x1b', ""))
            }
            s
        } else if k.modifiers.control && kname.len() == 1 {
            ((kname.as_bytes()[0] & 31) as char).to_string()
        } else {
            match kname {
                "enter" => "\r".into(),
                "tab" => "\t".into(),
                "escape" => "\x1b".into(),
                "backspace" => "\x7f".into(),
                "delete" => "\x1b[3~".into(),
                "pageup" => "\x1b[5~".into(),
                "pagedown" => "\x1b[6~".into(),
                "up" | "down" | "right" | "left" | "home" | "end" => {
                    let suffix = match kname {
                        "up" => "A",
                        "down" => "B",
                        "right" => "C",
                        "left" => "D",
                        "home" => "H",
                        _ => "F",
                    };
                    format!(
                        "\x1b{}{suffix}",
                        if mode.contains(TermMode::APP_CURSOR) {
                            "O"
                        } else {
                            "["
                        }
                    )
                }
                "space" => " ".into(),
                _ => k.key_char.clone()?,
            }
        };
        if self.in_history() {
            self.bottom()
        }
        self.term.selection = None;
        Some(text)
    }
    fn refresh(&mut self) {
        let mut dirty = vec![self.rows.is_empty(); self.size.1];
        self.rows.resize_with(self.size.1, Vec::new);
        match self.term.damage() {
            TermDamage::Full => dirty.fill(true),
            TermDamage::Partial(lines) => {
                for line in lines {
                    dirty[line.line] = true
                }
            }
        }
        self.term.reset_damage();
        let data = self.term.renderable_content();
        if data.selection != self.selection {
            dirty.fill(true);
            self.selection = data.selection;
        }
        let mut text = String::new();
        let mut style = (0, 0, false);
        let mut count = 0;
        for (y, dirty) in dirty.into_iter().enumerate() {
            if !dirty {
                continue;
            }
            let row = &mut self.rows[y];
            for col in 0..self.size.0 {
                let point =
                    CellPoint::new(Line(y as i32 - data.display_offset as i32), Column(col));
                let cell = &self.term.grid()[point];
                if col == 0 {
                    row.clear()
                }
                let cursor = point == data.cursor.point && data.cursor.shape != CursorShape::Hidden;
                let mut fg = color(cell.fg);
                let mut bg = color(cell.bg);
                if cell.flags.contains(Flags::INVERSE) {
                    std::mem::swap(&mut fg, &mut bg);
                }
                if data.selection.is_some_and(|sel| sel.contains(point)) {
                    bg = 0x28594d;
                    fg = 0xffffff;
                }
                if cursor {
                    fg = BG;
                    bg = 0x81e3bf;
                }
                let next = (fg, bg, cell.flags.contains(Flags::BOLD));
                if count > 0 && next != style {
                    row.push(Run {
                        text: std::mem::take(&mut text).into(),
                        style,
                        cells: count,
                    });
                    count = 0;
                }
                style = next;
                count += 1;
                if !cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    text.push(if cell.flags.contains(Flags::HIDDEN) {
                        ' '
                    } else {
                        cell.c
                    });
                    if let Some(extra) = cell.zerowidth() {
                        text.extend(extra);
                    }
                }
                if col + 1 == self.size.0 {
                    row.push(Run {
                        text: std::mem::take(&mut text).into(),
                        style,
                        cells: count,
                    });
                    count = 0;
                }
            }
        }
    }
    pub fn view(&mut self, width: f32) -> Div {
        self.refresh();
        div()
            .flex()
            .flex_col()
            .font_family("Consolas")
            .text_size(px(16.))
            .line_height(px(HEIGHT))
            .whitespace_nowrap()
            .children(self.rows.iter().map(|row| {
                div().flex().h(px(HEIGHT)).children(
                    row.iter()
                        .map(|run| span(run.text.clone(), run.style, run.cells as f32 * width)),
                )
            }))
    }
}
fn span(text: SharedString, (fg, bg, bold): (u32, u32, bool), width: f32) -> Div {
    div()
        .w(px(width))
        .h(px(HEIGHT))
        .bg(rgb(bg))
        .text_color(rgb(fg))
        .when(bold, |d| d.font_weight(FontWeight::BOLD))
        .child(text)
}
fn color(c: Color) -> u32 {
    match c {
        Color::Spec(c) => u32::from_be_bytes([0, c.r, c.g, c.b]),
        Color::Named(NamedColor::Background) => BG,
        Color::Named(n) if (n as usize) < 16 => palette(n as u32),
        Color::Indexed(i) => palette(i as u32),
        _ => 0xdde4ec,
    }
}
fn palette(i: u32) -> u32 {
    match i {
        0..=15 => [
            0x202530, 0xf07178, 0x98c379, 0xe5c07b, 0x61afef, 0xc678dd, 0x56b6c2, 0xdce1eb,
            0x697588, 0xff9098, 0xb3ed94, 0xffda96, 0x91ceff, 0xe4a1ff, 0x82e0ec, 0xffffff,
        ][i as usize],
        16..=231 => {
            let v = i - 16;
            let f = |x: u32| if x == 0 { 0 } else { 55 + 40 * x };
            f(v / 36) << 16 | f(v / 6 % 6) << 8 | f(v % 6)
        }
        _ => (8 + 10 * (i - 232)) * 0x010101,
    }
}

#[cfg(test)]
mod tests {
    use super::{Grid, Terminal};
    fn line(term: &Terminal, i: usize) -> String {
        term.rows[i]
            .iter()
            .map(|run| run.text.as_ref())
            .collect::<String>()
            .trim_end()
            .to_owned()
    }
    #[test]
    fn split_utf8_and_cursor_reply() {
        let mut term = Terminal::new();
        let data = "naïve!".as_bytes();
        term.feed(&data[..3]);
        term.feed(&data[3..]);
        assert_eq!(term.feed(b"\x1b[6n"), vec!["\x1b[1;7R"]);
        term.refresh();
        assert_eq!(line(&term, 0), "naïve!");
    }
    #[test]
    fn cached_rows_and_alternate_screen() {
        let mut term = Terminal::new();
        term.feed(b"alpha\r\nbeta");
        term.refresh();
        term.feed(b"\r\x1b[Kgamma");
        term.refresh();
        assert_eq!(line(&term, 0), "alpha");
        assert_eq!(line(&term, 1), "gamma");
        term.feed(b"\x1b[?1049h\x1b[Hvim");
        term.refresh();
        assert_eq!(line(&term, 0), "vim");
        term.feed(b"\x1b[?1049l");
        term.refresh();
        assert_eq!(line(&term, 1), "gamma");
    }
    #[test]
    fn selection_in_history_and_wrapped_unicode() {
        let mut t = Terminal::new();
        t.resize(Grid(6, 2));
        t.feed("абвг界де\r\nnext".as_bytes());
        t.wheel(0.45);
        assert!(!t.in_history());
        t.wheel(0.6);
        assert!(t.in_history());
        t.select(0., 0., true);
        t.select(1.9, 1., false);
        assert_eq!(t.term.selection_to_string().as_deref(), Some("абвг界де"));
        t.refresh();
        assert_eq!(t.rows[0][0].style.1, 0x28594d);
        t.bottom();
        assert!(!t.in_history());
    }
    #[test]
    fn history_and_resize() {
        let mut term = Terminal::new();
        term.resize(Grid(10, 2));
        term.feed(b"a\r\nb\r\nc");
        term.refresh();
        assert_eq!(line(&term, 0), "b");
        term.scroll(1);
        term.refresh();
        assert_eq!(line(&term, 0), "a");
        term.resize(Grid(20, 5));
        term.refresh();
        assert_eq!(term.rows.len(), 5);
        for row in &term.rows {
            assert_eq!(row.iter().map(|r| r.cells).sum::<usize>(), 20);
        }
    }
}
