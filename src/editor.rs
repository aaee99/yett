use crate::ssh::Secret;
use std::ops::Range;

#[derive(Default)]
pub struct Editor {
    pub caret: usize,
    anchor: usize,
}
impl Editor {
    pub fn select_all(&mut self, len: usize) {
        self.anchor = 0;
        self.caret = len
    }
    pub fn set(&mut self, pos: usize, extend: bool) {
        self.caret = pos;
        if !extend {
            self.anchor = pos
        }
    }
    pub fn range(&self, len: usize) -> Range<usize> {
        self.anchor.min(self.caret).min(len)..self.anchor.max(self.caret).min(len)
    }
    pub fn edit(
        &mut self,
        field: &mut Secret,
        key: &str,
        shift: bool,
        input: Option<&str>,
    ) -> Result<bool, &'static str> {
        let len = field.chars().count();
        let mut range = self.range(len);
        let pos = self.caret.min(len);
        match key {
            "home" => self.set(0, shift),
            "end" => self.set(len, shift),
            "left" => self.set(
                if !shift && !range.is_empty() {
                    range.start
                } else {
                    pos.saturating_sub(1)
                },
                shift,
            ),
            "right" => self.set(
                if !shift && !range.is_empty() {
                    range.end
                } else {
                    (pos + 1).min(len)
                },
                shift,
            ),
            _ => {
                let text = match key {
                    "backspace" | "delete" => {
                        if range.is_empty() {
                            if key == "backspace" {
                                range.start = pos.saturating_sub(1)
                            } else {
                                range.end = (pos + 1).min(len)
                            }
                        }
                        ""
                    }
                    _ => match input {
                        Some(s) if !s.is_empty() => s,
                        _ => return Ok(false),
                    },
                };
                if text.chars().any(char::is_control) {
                    return Err("Use a single line without control characters.");
                }
                let n = text.chars().count();
                if len - range.len() + n > 4096 {
                    return Err("Limit is 4,096 characters. Nothing was pasted.");
                }
                // Replace in a fresh buffer so removed bytes are wiped with the old value.
                let mut next = Secret::new(String::with_capacity(field.len() + text.len()));
                next.extend(field.chars().take(range.start));
                next.push_str(text);
                next.extend(field.chars().skip(range.end));
                *field = next;
                self.set(range.start + n, false);
                return Ok(true);
            }
        }
        Ok(false)
    }
}
#[test]
fn edit_unicode_and_reject_whole_paste() {
    let mut f = Secret::new("а界bc".into());
    let mut e = Editor::default();
    e.set(1, false);
    e.edit(&mut f, "delete", false, None).unwrap();
    assert_eq!(&**f, "аbc");
    e.edit(&mut f, "right", true, None).unwrap();
    e.edit(&mut f, "v", false, Some("ё")).unwrap();
    assert_eq!(&**f, "аёc");
    assert!(e.edit(&mut f, "v", false, Some(&"x".repeat(4096))).is_err());
    assert_eq!(&**f, "аёc");
}
