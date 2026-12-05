//! 单行编辑状态；每个字段独立持有，字符索引不混用 UTF-8 字节偏移。

#[derive(Clone)]
struct Snapshot {
    text: String,
    caret: usize,
    anchor: Option<usize>,
}

#[derive(Default)]
pub struct TextEdit {
    pub caret: usize,
    pub anchor: Option<usize>,
    pub scroll_x: f32,
    pub dragging: bool,
    undo: Vec<Snapshot>,
    redo: Vec<Snapshot>,
}

/// WM_CHAR 为 UTF-16 code unit；代理对必须组装后再插入 UTF-8 字符串。
#[derive(Default)]
pub struct Utf16Input {
    high: Option<u16>,
}

impl Utf16Input {
    pub fn clear(&mut self) { self.high = None; }

    pub fn feed(&mut self, unit: u16) -> Option<char> {
        if (0xD800..=0xDBFF).contains(&unit) {
            self.high = Some(unit);
            return None;
        }
        if (0xDC00..=0xDFFF).contains(&unit) {
            return self.high.take().and_then(|high| {
                char::from_u32(0x10000 + (((high as u32 - 0xD800) << 10) | (unit as u32 - 0xDC00)))
            });
        }
        self.high = None;
        char::from_u32(unit as u32)
    }
}

fn byte_at(text: &str, index: usize) -> usize {
    text.char_indices().nth(index).map(|(i, _)| i).unwrap_or(text.len())
}

/// 滚动保持插入点可见；绘制、点击定位共享这个口径。
pub fn visible_scroll(current: f32, caret_px: f32, full_width: f32, view_width: f32) -> f32 {
    let width = view_width.max(2.0);
    let mut scroll = current.max(0.0);
    if caret_px < scroll {
        scroll = caret_px;
    } else if caret_px > scroll + width - 2.0 {
        scroll = caret_px - width + 2.0;
    }
    scroll.clamp(0.0, (full_width - width + 2.0).max(0.0))
}

impl TextEdit {
    pub fn selection(&self) -> Option<(usize, usize)> {
        self.anchor.filter(|&a| a != self.caret)
            .map(|a| (a.min(self.caret), a.max(self.caret)))
    }

    pub fn selected(&self, text: &str) -> String {
        self.selection().map(|(a, b)| text[byte_at(text, a)..byte_at(text, b)].to_string())
            .unwrap_or_default()
    }

    pub fn set_caret(&mut self, pos: usize, extend: bool, len: usize) {
        let old = self.caret.min(len);
        self.caret = pos.min(len);
        if extend {
            self.anchor.get_or_insert(old);
        } else {
            self.anchor = None;
        }
    }

    pub fn select_all(&mut self, text: &str) {
        self.anchor = Some(0);
        self.caret = text.chars().count();
    }

    pub fn select_word(&mut self, text: &str, pos: usize) {
        self.end_drag();
        let chars:Vec<char>=text.chars().collect();
        if chars.is_empty(){self.caret=0;self.anchor=None;return;}
        let index=pos.min(chars.len()-1);
        let kind=|c:char|if c.is_whitespace(){0}else if matches!(c as u32,0x3400..=0x4DBF|0x4E00..=0x9FFF|0xF900..=0xFAFF|0x20000..=0x323AF){1}else if c.is_alphanumeric()||matches!(c,'_'|'-'|'.'|'@'){2}else{3};
        let category=kind(chars[index]);let mut start=index;let mut end=index+1;
        if category!=3{while start>0&&kind(chars[start-1])==category{start-=1;}while end<chars.len()&&kind(chars[end])==category{end+=1;}}
        self.anchor=Some(start);self.caret=end;
    }

    pub fn move_left(&mut self, text: &str, extend: bool) {
        let next = if !extend {
            self.selection().map(|(a, _)| a).unwrap_or(self.caret.saturating_sub(1))
        } else { self.caret.saturating_sub(1) };
        self.set_caret(next, extend, text.chars().count());
    }

    pub fn move_right(&mut self, text: &str, extend: bool) {
        let next = if !extend {
            self.selection().map(|(_, b)| b).unwrap_or(self.caret.saturating_add(1))
        } else { self.caret.saturating_add(1) };
        self.set_caret(next, extend, text.chars().count());
    }

    pub fn home(&mut self, text: &str, extend: bool) {
        self.set_caret(0, extend, text.chars().count());
    }

    pub fn end(&mut self, text: &str, extend: bool) {
        self.set_caret(text.chars().count(), extend, text.chars().count());
    }

    fn snapshot(&self, text: &str) -> Snapshot {
        Snapshot { text: text.to_string(), caret: self.caret, anchor: self.anchor }
    }

    fn remember(&mut self, text: &str) {
        if self.undo.len() == 50 { self.undo.remove(0); }
        self.undo.push(self.snapshot(text));
        self.redo.clear();
    }

    pub fn insert(&mut self, text: &mut String, piece: &str) {
        if piece.is_empty() { return; }
        self.remember(text);
        let len = text.chars().count();
        let (a, b) = self.selection().unwrap_or((self.caret.min(len), self.caret.min(len)));
        text.replace_range(byte_at(text, a)..byte_at(text, b), piece);
        self.caret = a + piece.chars().count();
        self.anchor = None;
    }

    pub fn clamp_chars(&mut self, text: &mut String, max_chars: usize) {
        let len = text.chars().count();
        if len > max_chars {
            text.truncate(byte_at(text, max_chars));
        }
        let capped = len.min(max_chars);
        self.caret = self.caret.min(capped);
        self.anchor = self.anchor.map(|a| a.min(capped));
    }

    pub fn delete_selection(&mut self, text: &mut String) -> bool {
        let Some((a, b)) = self.selection() else { return false };
        self.remember(text);
        text.replace_range(byte_at(text, a)..byte_at(text, b), "");
        self.caret = a;
        self.anchor = None;
        true
    }

    pub fn backspace(&mut self, text: &mut String) {
        if self.delete_selection(text) { return; }
        self.caret = self.caret.min(text.chars().count());
        if self.caret == 0 { return; }
        self.remember(text);
        text.replace_range(byte_at(text, self.caret - 1)..byte_at(text, self.caret), "");
        self.caret -= 1;
        self.anchor = None;
    }

    pub fn delete(&mut self, text: &mut String) {
        if self.delete_selection(text) { return; }
        self.caret = self.caret.min(text.chars().count());
        if self.caret == text.chars().count() { return; }
        self.remember(text);
        text.replace_range(byte_at(text, self.caret)..byte_at(text, self.caret + 1), "");
        self.anchor = None;
    }

    fn restore(&mut self, text: &mut String, value: Snapshot) {
        *text = value.text;
        self.caret = value.caret.min(text.chars().count());
        self.anchor = value.anchor.map(|a| a.min(text.chars().count()));
    }

    pub fn undo(&mut self, text: &mut String) {
        if let Some(value) = self.undo.pop() {
            self.redo.push(self.snapshot(text));
            self.restore(text, value);
        }
    }

    pub fn redo(&mut self, text: &mut String) {
        if let Some(value) = self.redo.pop() {
            self.undo.push(self.snapshot(text));
            self.restore(text, value);
        }
    }

    pub fn begin_drag(&mut self, pos: usize, len: usize, extend: bool) {
        self.set_caret(pos, extend, len);
        if self.anchor.is_none() { self.anchor = Some(self.caret); }
        self.dragging = true;
    }

    pub fn drag_to(&mut self, pos: usize, len: usize) {
        if self.dragging { self.set_caret(pos, true, len); }
    }

    pub fn end_drag(&mut self) { self.dragging = false; }

    pub fn clear_history(&mut self) {
        self.undo.clear();
        self.redo.clear();
        self.anchor = None;
        self.dragging = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_selection_keeps_addresses_and_chinese_phrases_together() {
        let mut edit=TextEdit::default();
        for (text,pos,expected) in [("student.name@stu.nchu.edu.cn other",5,"student.name@stu.nchu.edu.cn"),("10.1.88.4/next",3,"10.1.88.4"),("校园网络 测试",1,"校园网络"),("abc  def",3,"  "),("abc/def",3,"/"),("中🦀文",1,"🦀"),("abc",99,"abc")]{edit.select_word(text,pos);assert_eq!(edit.selected(text),expected);assert!(!edit.dragging);}
        edit.select_word("",usize::MAX);assert_eq!(edit.selection(),None);assert_eq!(edit.caret,0);
    }

    #[test]
    fn replacing_a_double_selected_word_keeps_the_original_undo_identity() {
        let mut text="中文 alpha beta".to_string();let mut edit=TextEdit::default();
        edit.select_word(&text,5);edit.insert(&mut text,"new");assert_eq!(text,"中文 new beta");
        edit.undo(&mut text);assert_eq!(text,"中文 alpha beta");assert_eq!(edit.selected(&text),"alpha");
        edit.redo(&mut text);assert_eq!(text,"中文 new beta");
    }

    #[test]
    fn field_history_cannot_restore_password_into_account() {
        let mut account = "student".to_string();
        let mut password = "SyntheticSecret!".to_string();
        let mut account_edit = TextEdit::default();
        let mut password_edit = TextEdit::default();
        password_edit.end(&password, false);
        password_edit.insert(&mut password, "x");
        account_edit.undo(&mut account);
        assert_eq!(account, "student");
        password_edit.undo(&mut password);
        assert_eq!(password, "SyntheticSecret!");
    }

    #[test]
    fn unicode_selection_replace_undo_and_redo() {
        let mut text = "学号🦀abc".to_string();
        let mut edit = TextEdit::default();
        edit.set_caret(1, false, 6);
        edit.set_caret(4, true, 6);
        assert_eq!(edit.selected(&text), "号🦀a");
        edit.insert(&mut text, "测试");
        assert_eq!(text, "学测试bc");
        edit.undo(&mut text);
        assert_eq!(text, "学号🦀abc");
        assert_eq!(edit.selected(&text), "号🦀a");
        edit.redo(&mut text);
        assert_eq!(text, "学测试bc");
    }

    #[test]
    fn dragging_and_shift_navigation_preserve_anchor() {
        let mut edit = TextEdit::default();
        edit.begin_drag(4, 6, false);
        edit.drag_to(1, 6);
        edit.end_drag();
        assert_eq!(edit.selection(), Some((1, 4)));
        edit.move_left("abcdef", false);
        assert_eq!(edit.caret, 1);
        assert_eq!(edit.selection(), None);
        edit.end("abcdef", true);
        assert_eq!(edit.selection(), Some((1, 6)));
    }

    #[test]
    fn deleting_unicode_and_empty_boundaries() {
        let mut text = "a🦀中".to_string();
        let mut edit = TextEdit::default();
        edit.set_caret(2, false, 3);
        edit.backspace(&mut text);
        assert_eq!(text, "a中");
        edit.delete(&mut text);
        assert_eq!(text, "a");
        edit.home(&text, false);
        edit.backspace(&mut text);
        assert_eq!(text, "a");
        edit.select_all(&text);
        assert!(edit.delete_selection(&mut text));
        assert!(text.is_empty());
    }

    #[test]
    fn scroll_keeps_caret_in_view_and_returns_when_text_shrinks() {
        assert_eq!(visible_scroll(0.0, 200.0, 220.0, 100.0), 102.0);
        assert_eq!(visible_scroll(102.0, 20.0, 220.0, 100.0), 20.0);
        assert_eq!(visible_scroll(100.0, 20.0, 40.0, 100.0), 0.0);
    }

    #[test]
    fn utf16_surrogates_form_one_character_and_do_not_cross_focus() {
        let mut decoder = Utf16Input::default();
        assert_eq!(decoder.feed(0xD83E), None);
        assert_eq!(decoder.feed(0xDD80), Some('🦀'));
        assert_eq!(decoder.feed(0xD83E), None);
        decoder.clear();
        assert_eq!(decoder.feed(0xDD80), None);
        assert_eq!(decoder.feed('中' as u16), Some('中'));
    }
}
