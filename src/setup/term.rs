//! The prompts setup is made of: pick one, pick several, type a line, yes/no.
//!
//! Two front ends share the [`Ui`] trait. [`TermUi`] draws inline in a real
//! terminal (arrow keys, an editable line with a prefilled value, Esc to go
//! back one question). [`LineUi`] reads one answer per line from any reader,
//! which is what runs when stdin is not a terminal, with `--plain`, and in the
//! tests.

use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crossterm::cursor::{MoveToColumn, MoveUp};
use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use crossterm::terminal::{self, Clear, ClearType};
use crossterm::{execute, queue};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Why a prompt returned without an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stop {
    /// Esc (or `<` in line mode): go back one question.
    Back,
    /// Ctrl-C, or the input ended.
    Cancel,
}

pub(crate) type Ask<T> = Result<T, Stop>;

/// Interface language of the prompts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lang {
    En,
    Zh,
}

impl Lang {
    /// The language the environment asks for (`LC_ALL`, `LC_MESSAGES`, `LANG`).
    pub(crate) fn from_env() -> Self {
        for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(value) = std::env::var(key) {
                if value.trim().is_empty() {
                    continue;
                }
                return if value.to_ascii_lowercase().starts_with("zh") {
                    Lang::Zh
                } else {
                    Lang::En
                };
            }
        }
        Lang::En
    }

    pub(crate) fn pick<'a>(self, en: &'a str, zh: &'a str) -> &'a str {
        match self {
            Lang::En => en,
            Lang::Zh => zh,
        }
    }
}

/// One row of a pick list.
#[derive(Debug, Clone)]
pub(crate) struct Choice {
    pub label: String,
    pub hint: String,
}

impl Choice {
    pub(crate) fn new(label: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            hint: hint.into(),
        }
    }
}

type Validator<'a> = &'a dyn Fn(&str) -> Result<(), String>;

/// A typed answer.
#[derive(Default)]
pub(crate) struct Input<'a> {
    pub question: &'a str,
    /// One dim line under the question (where to get the value, an example).
    pub help: &'a str,
    /// Prefilled, editable text.
    pub initial: &'a str,
    /// Hide what is typed.
    pub secret: bool,
    /// A password: not even its first and last characters are shown back.
    pub password: bool,
    /// For a secret that already has a value: its masked form. An empty
    /// answer then means "keep it" and the prompt returns an empty string.
    pub keep: &'a str,
    pub allow_empty: bool,
    pub validate: Option<Validator<'a>>,
}

/// Stops its spinner when dropped.
pub(crate) struct Spinner {
    stop: Option<(Arc<AtomicBool>, std::thread::JoinHandle<()>)>,
}

impl Spinner {
    fn none() -> Self {
        Self { stop: None }
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        if let Some((flag, handle)) = self.stop.take() {
            flag.store(true, Ordering::SeqCst);
            let _ = handle.join();
        }
    }
}

pub(crate) trait Ui {
    fn lang(&self) -> Lang;
    fn set_lang(&mut self, lang: Lang);
    /// A step title.
    fn section(&mut self, title: &str);
    /// Plain explanatory text (may span lines).
    fn say(&mut self, text: &str);
    fn ok(&mut self, text: &str);
    fn warn(&mut self, text: &str);
    fn fail(&mut self, text: &str);
    fn select(&mut self, question: &str, choices: &[Choice], default: usize) -> Ask<usize>;
    fn multi_select(&mut self, question: &str, choices: &[Choice], on: &[bool]) -> Ask<Vec<bool>>;
    fn input(&mut self, spec: &Input<'_>) -> Ask<String>;
    fn confirm(&mut self, question: &str, default: bool) -> Ask<bool>;
    /// Show that something slow is running until the result is dropped.
    fn spin(&mut self, label: &str) -> Spinner;
    /// Call `tick` (a short blocking step) again and again until it returns
    /// true. Esc stops the wait with [`Stop::Back`].
    fn wait(&mut self, label: &str, tick: &mut dyn FnMut() -> bool) -> Ask<()>;
}

// ---------------------------------------------------------------------------
// Text helpers
// ---------------------------------------------------------------------------

/// `text` cut to at most `max` terminal columns, with `…` when cut.
pub(crate) fn fit(text: &str, max: usize) -> String {
    if UnicodeWidthStr::width(text) <= max {
        return text.to_string();
    }
    if max == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut used = 0;
    for ch in text.chars() {
        let w = UnicodeWidthChar::width(ch).unwrap_or(0);
        if used + w > max.saturating_sub(1) {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

/// `text` broken into lines of at most `max` terminal columns, at spaces
/// where there are any (CJK text breaks between characters).
pub(crate) fn wrap(text: &str, max: usize) -> Vec<String> {
    let max = max.max(8);
    let mut lines = Vec::new();
    for paragraph in text.lines() {
        let mut line = String::new();
        let mut width = 0usize;
        for word in paragraph.split(' ') {
            let word_width = UnicodeWidthStr::width(word);
            let gap = usize::from(!line.is_empty());
            if width + gap + word_width <= max {
                if gap == 1 {
                    line.push(' ');
                }
                line.push_str(word);
                width += gap + word_width;
                continue;
            }
            if !line.is_empty() && word_width <= max {
                lines.push(std::mem::take(&mut line));
                line.push_str(word);
                width = word_width;
                continue;
            }
            // A word longer than a line (a URL, or text without spaces).
            if gap == 1 && width + 1 < max {
                line.push(' ');
                width += 1;
            }
            for ch in word.chars() {
                let w = char_width(ch);
                if width + w > max {
                    lines.push(std::mem::take(&mut line));
                    width = 0;
                }
                line.push(ch);
                width += w;
            }
        }
        lines.push(line);
    }
    lines
}

/// A secret shown as its first and last characters.
pub(crate) fn mask(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "••••".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

fn char_width(ch: char) -> usize {
    UnicodeWidthChar::width(ch).unwrap_or(0)
}

/// Does `needle` (lower case) occur in the row?
fn row_matches(choice: &Choice, needle: &str) -> bool {
    needle.is_empty()
        || choice.label.to_lowercase().contains(needle)
        || choice.hint.to_lowercase().contains(needle)
}

// ---------------------------------------------------------------------------
// Line editing (pure, shared by the terminal prompt and its tests)
// ---------------------------------------------------------------------------

/// The text of an input prompt and where the cursor is in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LineEdit {
    chars: Vec<char>,
    cursor: usize,
}

impl LineEdit {
    pub(crate) fn new(initial: &str) -> Self {
        let chars: Vec<char> = initial.chars().collect();
        let cursor = chars.len();
        Self { chars, cursor }
    }

    pub(crate) fn text(&self) -> String {
        self.chars.iter().collect()
    }

    pub(crate) fn insert_str(&mut self, text: &str) {
        for ch in text.chars() {
            if ch == '\n' || ch == '\r' || ch.is_control() {
                continue;
            }
            self.chars.insert(self.cursor, ch);
            self.cursor += 1;
        }
    }

    fn word_start(&self) -> usize {
        let mut at = self.cursor;
        while at > 0 && self.chars[at - 1].is_whitespace() {
            at -= 1;
        }
        while at > 0 && !self.chars[at - 1].is_whitespace() {
            at -= 1;
        }
        at
    }

    /// Apply one key. Returns false when the key is not an editing key.
    pub(crate) fn key(&mut self, key: &KeyEvent) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Char('a') if ctrl => self.cursor = 0,
            KeyCode::Char('e') if ctrl => self.cursor = self.chars.len(),
            KeyCode::Char('u') if ctrl => {
                self.chars.drain(..self.cursor);
                self.cursor = 0;
            }
            KeyCode::Char('k') if ctrl => self.chars.truncate(self.cursor),
            KeyCode::Char('w') if ctrl => {
                let start = self.word_start();
                self.chars.drain(start..self.cursor);
                self.cursor = start;
            }
            KeyCode::Backspace if alt || ctrl => {
                let start = self.word_start();
                self.chars.drain(start..self.cursor);
                self.cursor = start;
            }
            KeyCode::Char(ch) if !ctrl && !alt => {
                self.chars.insert(self.cursor, ch);
                self.cursor += 1;
            }
            KeyCode::Backspace => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    self.chars.remove(self.cursor);
                }
            }
            KeyCode::Delete => {
                if self.cursor < self.chars.len() {
                    self.chars.remove(self.cursor);
                }
            }
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(self.chars.len()),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.chars.len(),
            _ => return false,
        }
        true
    }

    /// What to draw in `width` columns, and the cursor's column inside it.
    /// Long text scrolls sideways so the cursor stays visible.
    pub(crate) fn view(&self, width: usize, secret: bool) -> (String, usize) {
        let width = width.max(4);
        let shown: Vec<char> = if secret {
            self.chars.iter().map(|_| '•').collect()
        } else {
            self.chars.clone()
        };
        // First visible char: walk back from the cursor while it still fits.
        let mut start = self.cursor;
        let mut used = 0;
        while start > 0 {
            let w = char_width(shown[start - 1]);
            if used + w > width.saturating_sub(1) {
                break;
            }
            used += w;
            start -= 1;
        }
        let cursor_col = used;
        let mut out = String::new();
        let mut total = 0;
        for ch in &shown[start..] {
            let w = char_width(*ch);
            if total + w > width {
                break;
            }
            out.push(*ch);
            total += w;
        }
        (out, cursor_col)
    }
}

// ---------------------------------------------------------------------------
// Terminal front end
// ---------------------------------------------------------------------------

struct RawMode;

impl RawMode {
    fn enter() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        let _ = execute!(io::stdout(), EnableBracketedPaste);
        Ok(Self)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), DisableBracketedPaste);
        let _ = terminal::disable_raw_mode();
    }
}

#[derive(Clone, Copy)]
struct Glyphs {
    ask: &'static str,
    done: &'static str,
    pointer: &'static str,
    on: &'static str,
    off: &'static str,
    warn: &'static str,
    fail: &'static str,
    caret: &'static str,
    frames: &'static [&'static str],
}

const UNICODE_GLYPHS: Glyphs = Glyphs {
    ask: "?",
    done: "✔",
    pointer: "❯",
    on: "◉",
    off: "◯",
    warn: "!",
    fail: "✖",
    caret: "›",
    frames: &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"],
};

const ASCII_GLYPHS: Glyphs = Glyphs {
    ask: "?",
    done: "*",
    pointer: ">",
    on: "[x]",
    off: "[ ]",
    warn: "!",
    fail: "x",
    caret: ">",
    frames: &["|", "/", "-", "\\"],
};

fn glyphs() -> Glyphs {
    // The classic Windows console cannot draw these; Windows Terminal can.
    if cfg!(windows) && std::env::var_os("WT_SESSION").is_none() {
        ASCII_GLYPHS
    } else {
        UNICODE_GLYPHS
    }
}

#[derive(Clone, Copy)]
struct Paint {
    on: bool,
}

impl Paint {
    fn wrap(self, code: &str, text: &str) -> String {
        if self.on {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
    fn bold(self, t: &str) -> String {
        self.wrap("1", t)
    }
    fn dim(self, t: &str) -> String {
        self.wrap("2", t)
    }
    fn cyan(self, t: &str) -> String {
        self.wrap("36", t)
    }
    fn green(self, t: &str) -> String {
        self.wrap("32", t)
    }
    fn yellow(self, t: &str) -> String {
        self.wrap("33", t)
    }
    fn red(self, t: &str) -> String {
        self.wrap("31", t)
    }
}

/// Inline prompts in a real terminal.
pub(crate) struct TermUi {
    lang: Lang,
    glyphs: Glyphs,
    paint: Paint,
}

/// Is this process attached to a terminal that can run [`TermUi`]?
pub(crate) fn interactive_terminal() -> bool {
    io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true)
}

impl TermUi {
    pub(crate) fn new(lang: Lang) -> Self {
        Self {
            lang,
            glyphs: glyphs(),
            paint: Paint {
                on: std::env::var_os("NO_COLOR").is_none(),
            },
        }
    }

    fn width(&self) -> usize {
        terminal::size()
            .map(|(w, _)| w as usize)
            .unwrap_or(80)
            .clamp(20, 200)
    }

    /// Draw `lines` (already styled, already fitted) replacing the block
    /// drawn before; `at` is the line the cursor was left on.
    fn redraw(&self, at: &mut usize, lines: &[String], cursor: Option<(usize, usize)>) {
        let mut out = io::stdout();
        if *at > 0 {
            let _ = queue!(out, MoveUp(*at as u16));
        }
        let _ = queue!(out, MoveToColumn(0), Clear(ClearType::FromCursorDown));
        for line in lines {
            let _ = write!(out, "{line}\r\n");
        }
        *at = lines.len();
        if let Some((line, col)) = cursor {
            let up = lines.len().saturating_sub(line);
            if up > 0 {
                let _ = queue!(out, MoveUp(up as u16));
            }
            let _ = queue!(out, MoveToColumn(col as u16));
            *at = line;
        }
        let _ = out.flush();
    }

    fn answered(&self, at: &mut usize, question: &str, answer: &str) {
        let width = self.width();
        let line = format!(
            "{} {} {} {}",
            self.paint.green(self.glyphs.done),
            self.paint.bold(&fit(question, width / 2)),
            self.paint.dim("·"),
            self.paint
                .cyan(&fit(answer, width.saturating_sub(width / 2 + 6)))
        );
        self.redraw(at, &[line], None);
    }

    fn clear_block(&self, at: &mut usize) {
        self.redraw(at, &[], None);
    }

    fn read_key(&self) -> Ask<Event> {
        loop {
            match event::read() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Release => continue,
                Ok(Event::Key(key))
                    if key.modifiers.contains(KeyModifiers::CONTROL)
                        && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('d')) =>
                {
                    return Err(Stop::Cancel)
                }
                Ok(ev) => return Ok(ev),
                Err(_) => return Err(Stop::Cancel),
            }
        }
    }

    fn question_line(&self, question: &str, keys: &str) -> String {
        let width = self.width();
        let q = fit(question, width.saturating_sub(4));
        let room = width.saturating_sub(UnicodeWidthStr::width(q.as_str()) + 6);
        let keys = if room >= 12 {
            fit(keys, room)
        } else {
            String::new()
        };
        format!(
            "{} {}  {}",
            self.paint.cyan(self.glyphs.ask),
            self.paint.bold(&q),
            self.paint.dim(&keys)
        )
    }

    fn list_prompt(
        &mut self,
        question: &str,
        choices: &[Choice],
        default: usize,
        multi: Option<&[bool]>,
    ) -> Ask<(usize, Vec<bool>)> {
        const WINDOW: usize = 10;
        if choices.is_empty() {
            return Err(Stop::Cancel);
        }
        let _raw = RawMode::enter().map_err(|_| Stop::Cancel)?;
        let mut checked: Vec<bool> = multi
            .map(|m| m.to_vec())
            .unwrap_or_else(|| vec![false; choices.len()]);
        checked.resize(choices.len(), false);
        let mut filter = String::new();
        let mut selected = default.min(choices.len() - 1);
        let mut top = 0usize;
        let mut at = 0usize;
        let can_filter = multi.is_none() && choices.len() > 7;
        let keys = match (multi.is_some(), can_filter, self.lang) {
            (false, true, Lang::En) => "↑↓ move · type to filter · Enter choose · Esc back",
            (false, true, Lang::Zh) => "↑↓ 移动 · 输入可筛选 · 回车确认 · Esc 返回",
            (false, false, Lang::En) => "↑↓ move · Enter choose · Esc back",
            (false, false, Lang::Zh) => "↑↓ 移动 · 回车确认 · Esc 返回",
            (true, _, Lang::En) => "↑↓ move · Space toggle · Enter done · Esc back",
            (true, _, Lang::Zh) => "↑↓ 移动 · 空格勾选 · 回车完成 · Esc 返回",
        };
        loop {
            let needle = filter.to_lowercase();
            let visible: Vec<usize> = (0..choices.len())
                .filter(|i| row_matches(&choices[*i], &needle))
                .collect();
            if !visible.contains(&selected) {
                if let Some(first) = visible.first() {
                    selected = *first;
                }
            }
            let pos = visible.iter().position(|i| *i == selected).unwrap_or(0);
            if pos < top {
                top = pos;
            }
            if pos >= top + WINDOW {
                top = pos + 1 - WINDOW;
            }
            if top + WINDOW > visible.len() {
                top = visible.len().saturating_sub(WINDOW);
            }

            let width = self.width();
            let mut lines = vec![self.question_line(question, keys)];
            if !filter.is_empty() {
                let label = self.lang.pick("filter:", "筛选：");
                let room = width.saturating_sub(UnicodeWidthStr::width(label) + 5);
                // Show the end of a long filter: that is where typing happens.
                let chars: Vec<char> = filter.chars().collect();
                let mut shown = String::new();
                let mut used = 0;
                for ch in chars.iter().rev() {
                    let w = char_width(*ch);
                    if used + w > room {
                        break;
                    }
                    shown.insert(0, *ch);
                    used += w;
                }
                lines.push(format!("  {} {}", self.paint.dim(label), shown));
            }
            if visible.is_empty() {
                lines.push(format!(
                    "    {}",
                    self.paint.dim(self.lang.pick(
                        "nothing matches (Backspace to clear)",
                        "没有匹配项（退格清除筛选）"
                    ))
                ));
            }
            if top > 0 {
                lines.push(format!("    {}", self.paint.dim("↑ …")));
            }
            for index in visible.iter().skip(top).take(WINDOW) {
                let choice = &choices[*index];
                let is_selected = *index == selected;
                let pointer = if is_selected {
                    self.paint.cyan(self.glyphs.pointer)
                } else {
                    " ".repeat(UnicodeWidthStr::width(self.glyphs.pointer))
                };
                let mark = if multi.is_some() {
                    let glyph = if checked[*index] {
                        self.paint.green(self.glyphs.on)
                    } else {
                        self.paint.dim(self.glyphs.off)
                    };
                    format!("{glyph} ")
                } else {
                    String::new()
                };
                let label_room = width.saturating_sub(10);
                let label = fit(&choice.label, label_room);
                let hint_room =
                    label_room.saturating_sub(UnicodeWidthStr::width(label.as_str()) + 2);
                let hint = if choice.hint.is_empty() || hint_room < 6 {
                    String::new()
                } else {
                    format!("  {}", self.paint.dim(&fit(&choice.hint, hint_room)))
                };
                let label = if is_selected {
                    self.paint.cyan(&label)
                } else {
                    label
                };
                lines.push(format!("  {pointer} {mark}{label}{hint}"));
            }
            let below = visible.len().saturating_sub(top + WINDOW);
            if below > 0 {
                lines.push(format!(
                    "    {}",
                    self.paint
                        .dim(&format!("↓ {below} {}", self.lang.pick("more", "项")))
                ));
            }
            self.redraw(&mut at, &lines, None);

            let event = match self.read_key() {
                Ok(event) => event,
                Err(stop) => {
                    self.clear_block(&mut at);
                    return Err(stop);
                }
            };
            let Event::Key(key) = event else { continue };
            match key.code {
                KeyCode::Esc => {
                    if !filter.is_empty() {
                        filter.clear();
                        continue;
                    }
                    self.clear_block(&mut at);
                    return Err(Stop::Back);
                }
                KeyCode::Up => {
                    if pos > 0 {
                        selected = visible[pos - 1];
                    } else if let Some(last) = visible.last() {
                        selected = *last;
                    }
                }
                KeyCode::Down | KeyCode::Tab => {
                    if pos + 1 < visible.len() {
                        selected = visible[pos + 1];
                    } else if let Some(first) = visible.first() {
                        selected = *first;
                    }
                }
                KeyCode::PageUp => selected = visible[pos.saturating_sub(WINDOW)],
                KeyCode::PageDown => {
                    if !visible.is_empty() {
                        selected = visible[(pos + WINDOW).min(visible.len() - 1)];
                    }
                }
                KeyCode::Home => {
                    if let Some(first) = visible.first() {
                        selected = *first;
                    }
                }
                KeyCode::End => {
                    if let Some(last) = visible.last() {
                        selected = *last;
                    }
                }
                KeyCode::Char(' ') if multi.is_some() => {
                    if !visible.is_empty() {
                        checked[selected] = !checked[selected];
                    }
                }
                KeyCode::Enter => {
                    if visible.is_empty() {
                        continue;
                    }
                    let answer = if multi.is_some() {
                        let picked: Vec<&str> = choices
                            .iter()
                            .zip(&checked)
                            .filter(|(_, on)| **on)
                            .map(|(c, _)| c.label.as_str())
                            .collect();
                        if picked.is_empty() {
                            self.lang.pick("none", "无").to_string()
                        } else {
                            picked.join(", ")
                        }
                    } else {
                        choices[selected].label.clone()
                    };
                    self.answered(&mut at, question, &answer);
                    return Ok((selected, checked));
                }
                KeyCode::Backspace => {
                    filter.pop();
                }
                KeyCode::Char(ch)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    // A digit jumps to that row while nothing is filtered.
                    if filter.is_empty() && ch.is_ascii_digit() && choices.len() <= 9 {
                        let n = ch.to_digit(10).unwrap_or(0) as usize;
                        if n >= 1 && n <= choices.len() {
                            selected = n - 1;
                        }
                        continue;
                    }
                    if can_filter {
                        filter.push(ch);
                    } else if let Some(hit) = choices.iter().position(|c| {
                        c.label
                            .to_lowercase()
                            .starts_with(&ch.to_lowercase().to_string())
                    }) {
                        // Short lists: a letter jumps to the row it starts.
                        selected = hit;
                    }
                }
                _ => {}
            }
        }
    }

    fn status(&mut self, glyph: String, text: &str) {
        let mut out = io::stdout();
        let room = self.width().saturating_sub(3);
        for (i, line) in wrap(text, room).iter().enumerate() {
            if i == 0 {
                let _ = writeln!(out, "{glyph} {line}");
            } else {
                let _ = writeln!(out, "  {line}");
            }
        }
        let _ = out.flush();
    }
}

impl Ui for TermUi {
    fn lang(&self) -> Lang {
        self.lang
    }

    fn set_lang(&mut self, lang: Lang) {
        self.lang = lang;
    }

    fn section(&mut self, title: &str) {
        println!();
        println!("{}", self.paint.bold(&self.paint.cyan(title)));
    }

    fn say(&mut self, text: &str) {
        let room = self.width().saturating_sub(3);
        for line in wrap(text, room) {
            println!("  {}", self.paint.dim(&line));
        }
    }

    fn ok(&mut self, text: &str) {
        let glyph = self.paint.green(self.glyphs.done);
        self.status(glyph, text);
    }

    fn warn(&mut self, text: &str) {
        let glyph = self.paint.yellow(self.glyphs.warn);
        self.status(glyph, text);
    }

    fn fail(&mut self, text: &str) {
        let glyph = self.paint.red(self.glyphs.fail);
        self.status(glyph, text);
    }

    fn select(&mut self, question: &str, choices: &[Choice], default: usize) -> Ask<usize> {
        self.list_prompt(question, choices, default, None)
            .map(|(index, _)| index)
    }

    fn multi_select(&mut self, question: &str, choices: &[Choice], on: &[bool]) -> Ask<Vec<bool>> {
        self.list_prompt(question, choices, 0, Some(on))
            .map(|(_, checked)| checked)
    }

    fn input(&mut self, spec: &Input<'_>) -> Ask<String> {
        let _raw = RawMode::enter().map_err(|_| Stop::Cancel)?;
        let mut edit = LineEdit::new(spec.initial);
        let mut error = String::new();
        let mut at = 0usize;
        let keys = self
            .lang
            .pick("Enter confirm · Esc back", "回车确认 · Esc 返回");
        loop {
            let width = self.width();
            let mut lines = vec![self.question_line(spec.question, keys)];
            for line in wrap(spec.help, width.saturating_sub(3)) {
                lines.push(format!("  {}", self.paint.dim(&line)));
            }
            let prefix_width = 2 + UnicodeWidthStr::width(self.glyphs.caret) + 1;
            let room = width.saturating_sub(prefix_width + 1);
            let (shown, cursor_col) = edit.view(room, spec.secret);
            let placeholder = if edit.chars.is_empty() && !spec.keep.is_empty() {
                self.paint.dim(&fit(
                    &format!(
                        "{} {}",
                        spec.keep,
                        self.lang.pick(
                            "(Enter keeps it, type to replace)",
                            "（回车保留，输入则替换）"
                        )
                    ),
                    room,
                ))
            } else {
                String::new()
            };
            let input_line = lines.len();
            lines.push(format!(
                "  {} {}{}",
                self.paint.cyan(self.glyphs.caret),
                shown,
                placeholder
            ));
            if !error.is_empty() {
                lines.push(format!(
                    "  {}",
                    self.paint.red(&fit(&error, width.saturating_sub(3)))
                ));
            }
            self.redraw(
                &mut at,
                &lines,
                Some((input_line, prefix_width + cursor_col)),
            );

            let event = match self.read_key() {
                Ok(event) => event,
                Err(stop) => {
                    self.clear_block(&mut at);
                    return Err(stop);
                }
            };
            match event {
                Event::Paste(text) => {
                    edit.insert_str(&text);
                    error.clear();
                }
                Event::Key(key) => match key.code {
                    KeyCode::Esc => {
                        self.clear_block(&mut at);
                        return Err(Stop::Back);
                    }
                    KeyCode::Enter => {
                        let value = edit.text().trim().to_string();
                        if value.is_empty() && !spec.keep.is_empty() {
                            self.answered(&mut at, spec.question, spec.keep);
                            return Ok(String::new());
                        }
                        if value.is_empty() && !spec.allow_empty {
                            error = self
                                .lang
                                .pick("A value is needed here.", "这里需要填写。")
                                .to_string();
                            continue;
                        }
                        if let Some(validate) = spec.validate {
                            if !value.is_empty() {
                                if let Err(message) = validate(&value) {
                                    error = message;
                                    continue;
                                }
                            }
                        }
                        let shown = if value.is_empty() {
                            self.lang.pick("(empty)", "（空）").to_string()
                        } else if spec.password {
                            "••••••••".to_string()
                        } else if spec.secret {
                            mask(&value)
                        } else {
                            value.clone()
                        };
                        self.answered(&mut at, spec.question, &shown);
                        return Ok(value);
                    }
                    _ => {
                        if edit.key(&key) {
                            error.clear();
                        }
                    }
                },
                _ => {}
            }
        }
    }

    fn confirm(&mut self, question: &str, default: bool) -> Ask<bool> {
        let _raw = RawMode::enter().map_err(|_| Stop::Cancel)?;
        let mut value = default;
        let mut at = 0usize;
        let yes = self.lang.pick("Yes", "是");
        let no = self.lang.pick("No", "否");
        let keys = self.lang.pick(
            "y/n · ←→ switch · Enter confirm · Esc back",
            "y/n · ←→ 切换 · 回车确认 · Esc 返回",
        );
        loop {
            let (y, n) = if value {
                (
                    self.paint.cyan(&format!("{} {yes}", self.glyphs.pointer)),
                    format!("  {no}"),
                )
            } else {
                (
                    format!("  {yes}"),
                    self.paint.cyan(&format!("{} {no}", self.glyphs.pointer)),
                )
            };
            let lines = vec![self.question_line(question, keys), format!("  {y}   {n}")];
            self.redraw(&mut at, &lines, None);
            let event = match self.read_key() {
                Ok(event) => event,
                Err(stop) => {
                    self.clear_block(&mut at);
                    return Err(stop);
                }
            };
            let Event::Key(key) = event else { continue };
            match key.code {
                KeyCode::Esc => {
                    self.clear_block(&mut at);
                    return Err(Stop::Back);
                }
                KeyCode::Char('y') | KeyCode::Char('Y') => value = true,
                KeyCode::Char('n') | KeyCode::Char('N') => value = false,
                KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::Up | KeyCode::Down => {
                    value = !value;
                    continue;
                }
                KeyCode::Enter => {}
                _ => continue,
            }
            self.answered(&mut at, question, if value { yes } else { no });
            return Ok(value);
        }
    }

    fn spin(&mut self, label: &str) -> Spinner {
        let flag = Arc::new(AtomicBool::new(false));
        let stop = flag.clone();
        let frames = self.glyphs.frames;
        let paint = self.paint;
        let label = fit(label, self.width().saturating_sub(4));
        let cancelled = self
            .lang
            .pick(
                "Setup cancelled; nothing was saved.",
                "已取消设置，没有保存任何内容。",
            )
            .to_string();
        let handle = std::thread::spawn(move || {
            // Raw mode for the whole wait: keys pressed meanwhile are
            // swallowed instead of being echoed over the spinner.
            let raw = RawMode::enter().ok();
            let mut out = io::stdout();
            let mut frame = 0usize;
            while !stop.load(Ordering::SeqCst) {
                let _ = write!(
                    out,
                    "\r{} {}",
                    paint.cyan(frames[frame % frames.len()]),
                    paint.dim(&label)
                );
                let _ = out.flush();
                frame += 1;
                if raw.is_none() {
                    std::thread::sleep(Duration::from_millis(90));
                    continue;
                }
                let until = std::time::Instant::now() + Duration::from_millis(90);
                loop {
                    let left = until.saturating_duration_since(std::time::Instant::now());
                    if !event::poll(left).unwrap_or(false) {
                        break;
                    }
                    if let Ok(Event::Key(key)) = event::read() {
                        let ctrl_c = key.code == KeyCode::Char('c')
                            && key.modifiers.contains(KeyModifiers::CONTROL);
                        if ctrl_c && key.kind != KeyEventKind::Release {
                            // Nothing is written before the questions end,
                            // so leaving here loses nothing.
                            let _ = execute!(out, MoveToColumn(0), Clear(ClearType::CurrentLine));
                            drop(raw);
                            println!("  {cancelled}");
                            std::process::exit(130);
                        }
                    }
                }
            }
            let _ = execute!(out, MoveToColumn(0), Clear(ClearType::CurrentLine));
        });
        Spinner {
            stop: Some((flag, handle)),
        }
    }

    fn wait(&mut self, label: &str, tick: &mut dyn FnMut() -> bool) -> Ask<()> {
        let _raw = RawMode::enter().map_err(|_| Stop::Cancel)?;
        let label = fit(
            &format!(
                "{label}  {}",
                self.lang.pick("(Esc to skip)", "（Esc 跳过）")
            ),
            self.width().saturating_sub(4),
        );
        let mut out = io::stdout();
        let mut frame = 0usize;
        let clear = |out: &mut io::Stdout| {
            let _ = execute!(out, MoveToColumn(0), Clear(ClearType::CurrentLine));
        };
        loop {
            let _ = write!(
                out,
                "\r{} {}",
                self.paint
                    .cyan(self.glyphs.frames[frame % self.glyphs.frames.len()]),
                self.paint.dim(&label)
            );
            let _ = out.flush();
            frame += 1;
            while event::poll(Duration::from_millis(120)).unwrap_or(false) {
                match event::read() {
                    Ok(Event::Key(key)) if key.kind != KeyEventKind::Release => {
                        let ctrl_c = key.modifiers.contains(KeyModifiers::CONTROL)
                            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('d'));
                        if ctrl_c {
                            clear(&mut out);
                            return Err(Stop::Cancel);
                        }
                        if key.code == KeyCode::Esc {
                            clear(&mut out);
                            return Err(Stop::Back);
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {
                        clear(&mut out);
                        return Err(Stop::Cancel);
                    }
                }
            }
            if tick() {
                clear(&mut out);
                return Ok(());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Line front end
// ---------------------------------------------------------------------------

/// One answer per line. An empty line takes the default, `<` goes back.
pub(crate) struct LineUi<R: BufRead, W: Write> {
    lang: Lang,
    reader: R,
    out: W,
}

impl<R: BufRead, W: Write> LineUi<R, W> {
    pub(crate) fn new(lang: Lang, reader: R, out: W) -> Self {
        Self { lang, reader, out }
    }

    #[cfg(test)]
    pub(crate) fn into_output(self) -> W {
        self.out
    }

    fn read(&mut self) -> Ask<String> {
        let _ = self.out.flush();
        let mut line = String::new();
        match self.reader.read_line(&mut line) {
            Ok(0) | Err(_) => Err(Stop::Cancel),
            Ok(_) => {
                let line = line.trim().to_string();
                if line == "<" {
                    Err(Stop::Back)
                } else {
                    Ok(line)
                }
            }
        }
    }

    fn list(&mut self, question: &str, choices: &[Choice]) {
        let _ = writeln!(self.out, "? {question}");
        for (i, choice) in choices.iter().enumerate() {
            if choice.hint.is_empty() {
                let _ = writeln!(self.out, "  {}) {}", i + 1, choice.label);
            } else {
                let _ = writeln!(self.out, "  {}) {}  ({})", i + 1, choice.label, choice.hint);
            }
        }
    }

    /// A row named by its number or by the start of its label.
    fn row(choices: &[Choice], answer: &str) -> Option<usize> {
        if let Ok(n) = answer.parse::<usize>() {
            return (n >= 1 && n <= choices.len()).then(|| n - 1);
        }
        let needle = answer.to_lowercase();
        if let Some(exact) = choices
            .iter()
            .position(|c| c.label.to_lowercase() == needle)
        {
            return Some(exact);
        }
        let hits: Vec<usize> = choices
            .iter()
            .enumerate()
            .filter(|(_, c)| c.label.to_lowercase().starts_with(&needle))
            .map(|(i, _)| i)
            .collect();
        (hits.len() == 1).then(|| hits[0])
    }
}

impl<R: BufRead, W: Write> Ui for LineUi<R, W> {
    fn lang(&self) -> Lang {
        self.lang
    }

    fn set_lang(&mut self, lang: Lang) {
        self.lang = lang;
    }

    fn section(&mut self, title: &str) {
        let _ = writeln!(self.out, "\n== {title}");
    }

    fn say(&mut self, text: &str) {
        for line in text.lines() {
            let _ = writeln!(self.out, "  {line}");
        }
    }

    fn ok(&mut self, text: &str) {
        let _ = writeln!(self.out, "[ok] {text}");
    }

    fn warn(&mut self, text: &str) {
        let _ = writeln!(self.out, "[warn] {text}");
    }

    fn fail(&mut self, text: &str) {
        let _ = writeln!(self.out, "[failed] {text}");
    }

    fn select(&mut self, question: &str, choices: &[Choice], default: usize) -> Ask<usize> {
        if choices.is_empty() {
            return Err(Stop::Cancel);
        }
        let default = default.min(choices.len() - 1);
        self.list(question, choices);
        loop {
            let _ = write!(self.out, "  [{}] > ", default + 1);
            let answer = self.read()?;
            if answer.is_empty() {
                return Ok(default);
            }
            match Self::row(choices, &answer) {
                Some(index) => return Ok(index),
                None => {
                    let _ = writeln!(
                        self.out,
                        "  {}",
                        self.lang.pick(
                            "Type a number from the list (or the start of a name).",
                            "请输入列表中的编号（或名称开头）。"
                        )
                    );
                }
            }
        }
    }

    fn multi_select(&mut self, question: &str, choices: &[Choice], on: &[bool]) -> Ask<Vec<bool>> {
        self.list(question, choices);
        let current: Vec<String> = on
            .iter()
            .enumerate()
            .filter(|(_, v)| **v)
            .map(|(i, _)| (i + 1).to_string())
            .collect();
        loop {
            let _ = write!(
                self.out,
                "  {} [{}] > ",
                self.lang.pick(
                    "numbers separated by commas, 0 = none",
                    "编号用逗号分隔，0 表示都不选"
                ),
                current.join(",")
            );
            let answer = self.read()?;
            if answer.is_empty() {
                let mut picked = on.to_vec();
                picked.resize(choices.len(), false);
                return Ok(picked);
            }
            let mut picked = vec![false; choices.len()];
            let mut valid = true;
            for part in answer.split([',', ' ']).filter(|p| !p.is_empty()) {
                if part == "0" {
                    continue;
                }
                match Self::row(choices, part) {
                    Some(index) => picked[index] = true,
                    None => valid = false,
                }
            }
            if valid {
                return Ok(picked);
            }
            let _ = writeln!(
                self.out,
                "  {}",
                self.lang
                    .pick("Use numbers from the list.", "请使用列表中的编号。")
            );
        }
    }

    fn input(&mut self, spec: &Input<'_>) -> Ask<String> {
        let _ = writeln!(self.out, "? {}", spec.question);
        for line in spec.help.lines() {
            let _ = writeln!(self.out, "  {line}");
        }
        loop {
            let shown_default = if !spec.keep.is_empty() {
                format!(" [{}]", spec.keep)
            } else if !spec.initial.is_empty() {
                format!(" [{}]", spec.initial)
            } else {
                String::new()
            };
            let _ = write!(self.out, " {shown_default} > ");
            let answer = self.read()?;
            let value = if answer.is_empty() {
                if !spec.keep.is_empty() {
                    return Ok(String::new());
                }
                spec.initial.trim().to_string()
            } else if answer == "-" && spec.allow_empty {
                String::new()
            } else {
                answer
            };
            if value.is_empty() && !spec.allow_empty {
                let _ = writeln!(
                    self.out,
                    "  {}",
                    self.lang.pick("A value is needed here.", "这里需要填写。")
                );
                continue;
            }
            if let Some(validate) = spec.validate {
                if !value.is_empty() {
                    if let Err(message) = validate(&value) {
                        let _ = writeln!(self.out, "  {message}");
                        continue;
                    }
                }
            }
            return Ok(value);
        }
    }

    fn confirm(&mut self, question: &str, default: bool) -> Ask<bool> {
        loop {
            let _ = write!(
                self.out,
                "? {question} {} > ",
                if default { "[Y/n]" } else { "[y/N]" }
            );
            let answer = self.read()?.to_lowercase();
            match answer.as_str() {
                "" => return Ok(default),
                "y" | "yes" | "是" | "1" | "true" => return Ok(true),
                "n" | "no" | "否" | "0" | "false" => return Ok(false),
                _ => {
                    let _ = writeln!(self.out, "  y / n");
                }
            }
        }
    }

    fn spin(&mut self, label: &str) -> Spinner {
        let _ = writeln!(self.out, "… {label}");
        let _ = self.out.flush();
        Spinner::none()
    }

    fn wait(&mut self, label: &str, tick: &mut dyn FnMut() -> bool) -> Ask<()> {
        let _ = writeln!(self.out, "… {label}");
        let _ = self.out.flush();
        while !tick() {}
        Ok(())
    }
}

/// [`LineUi`] over the process's stdin and stdout.
pub(crate) fn stdio_line_ui(lang: Lang) -> LineUi<io::StdinLock<'static>, io::Stdout> {
    LineUi::new(lang, io::stdin().lock(), io::stdout())
}

#[cfg(test)]
pub(crate) fn scripted(answers: &str) -> LineUi<io::Cursor<Vec<u8>>, Vec<u8>> {
    LineUi::new(
        Lang::En,
        io::Cursor::new(answers.as_bytes().to_vec()),
        Vec::new(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl(ch: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(ch), KeyModifiers::CONTROL)
    }

    #[test]
    fn line_edit_starts_with_the_default_and_edits_in_the_middle() {
        let mut edit = LineEdit::new("gpt-5");
        assert_eq!(edit.cursor, 5);
        edit.key(&key(KeyCode::Left));
        edit.key(&key(KeyCode::Backspace));
        edit.key(&key(KeyCode::Char('_')));
        assert_eq!(edit.text(), "gpt_5");
        edit.key(&key(KeyCode::Home));
        edit.key(&key(KeyCode::Delete));
        assert_eq!(edit.text(), "pt_5");
        edit.key(&key(KeyCode::End));
        edit.key(&key(KeyCode::Char('!')));
        assert_eq!(edit.text(), "pt_5!");
    }

    #[test]
    fn line_edit_word_and_line_kills() {
        let mut edit = LineEdit::new("one two three");
        edit.key(&ctrl('w'));
        assert_eq!(edit.text(), "one two ");
        edit.key(&ctrl('a'));
        edit.key(&ctrl('k'));
        assert_eq!(edit.text(), "");
        edit.insert_str("abc def");
        edit.key(&key(KeyCode::Left));
        edit.key(&ctrl('u'));
        assert_eq!(edit.text(), "f");
    }

    #[test]
    fn paste_drops_newlines_and_control_characters() {
        let mut edit = LineEdit::new("");
        edit.insert_str("sk-abc\r\n\tdef\n");
        assert_eq!(edit.text(), "sk-abcdef");
    }

    #[test]
    fn long_text_scrolls_so_the_cursor_stays_in_view() {
        let edit = LineEdit::new(&"x".repeat(100));
        let (shown, col) = edit.view(20, false);
        assert!(UnicodeWidthStr::width(shown.as_str()) <= 20);
        assert!(col < 20);
        let mut at_start = edit.clone();
        at_start.key(&key(KeyCode::Home));
        let (shown, col) = at_start.view(20, false);
        assert_eq!(col, 0);
        assert_eq!(shown.chars().count(), 20);
    }

    #[test]
    fn wide_characters_count_two_columns() {
        let edit = LineEdit::new("小爪助手");
        let (shown, col) = edit.view(40, false);
        assert_eq!(shown, "小爪助手");
        assert_eq!(col, 8);
        assert_eq!(fit("小爪助手机器人", 7), "小爪助…");
    }

    #[test]
    fn wrap_breaks_at_spaces_and_inside_long_or_cjk_runs() {
        assert_eq!(
            wrap("one two three four", 9),
            vec!["one two", "three", "four"]
        );
        assert_eq!(wrap("a\nb", 9), vec!["a", "b"]);
        let cjk = wrap("回答几个问题就能用回车接受当前值", 10);
        assert!(cjk.len() >= 3);
        assert!(cjk.iter().all(|l| UnicodeWidthStr::width(l.as_str()) <= 10));
        let url = wrap("see https://example.com/a/very/long/path now", 12);
        assert!(url.iter().all(|l| UnicodeWidthStr::width(l.as_str()) <= 12));
        assert_eq!(
            url.concat().replace(' ', ""),
            "seehttps://example.com/a/very/long/pathnow"
        );
    }

    #[test]
    fn secret_view_never_shows_the_text() {
        let edit = LineEdit::new("sk-secret");
        let (shown, _) = edit.view(40, true);
        assert!(!shown.contains("secret"));
        assert_eq!(shown.chars().count(), 9);
        assert_eq!(mask("sk-ant-abcdefghijkl"), "sk-a…ijkl");
        assert_eq!(mask("short"), "••••");
    }

    #[test]
    fn line_select_takes_default_number_or_name() {
        let choices = vec![
            Choice::new("Anthropic", ""),
            Choice::new("OpenAI", ""),
            Choice::new("OpenRouter", ""),
        ];
        let mut ui = scripted("\n2\nanth\nopen\nopenr\n");
        assert_eq!(ui.select("q", &choices, 1), Ok(1));
        assert_eq!(ui.select("q", &choices, 0), Ok(1));
        assert_eq!(ui.select("q", &choices, 0), Ok(0));
        // "open" is ambiguous, so the prompt asks again and takes "openr".
        assert_eq!(ui.select("q", &choices, 0), Ok(2));
        assert_eq!(ui.select("q", &choices, 0), Err(Stop::Cancel));
    }

    #[test]
    fn line_input_default_keep_clear_and_back() {
        let mut ui = scripted("\nnew\n\n-\n<\n");
        let spec = Input {
            question: "Model",
            initial: "claude",
            allow_empty: true,
            ..Default::default()
        };
        assert_eq!(ui.input(&spec), Ok("claude".to_string()));
        assert_eq!(ui.input(&spec), Ok("new".to_string()));
        let secret = Input {
            question: "Key",
            secret: true,
            keep: "sk-a…ijkl",
            ..Default::default()
        };
        assert_eq!(ui.input(&secret), Ok(String::new()));
        assert_eq!(ui.input(&spec), Ok(String::new()));
        assert_eq!(ui.input(&spec), Err(Stop::Back));
    }

    #[test]
    fn line_input_repeats_until_valid() {
        let mut ui = scripted("abc\n\n42\n");
        let check = |v: &str| {
            v.parse::<u16>()
                .map(|_| ())
                .map_err(|_| "a number".to_string())
        };
        let spec = Input {
            question: "Port",
            validate: Some(&check),
            ..Default::default()
        };
        assert_eq!(ui.input(&spec), Ok("42".to_string()));
        let out = String::from_utf8(ui.into_output()).unwrap();
        assert!(out.contains("a number"));
        assert!(out.contains("A value is needed here."));
    }

    #[test]
    fn line_multi_select_and_confirm() {
        let choices = vec![
            Choice::new("Web", ""),
            Choice::new("Telegram", ""),
            Choice::new("Discord", ""),
        ];
        let mut ui = scripted("\n1,3\n0\ny\n\nmaybe\nn\n");
        assert_eq!(
            ui.multi_select("q", &choices, &[true, false, false]),
            Ok(vec![true, false, false])
        );
        assert_eq!(
            ui.multi_select("q", &choices, &[true, false, false]),
            Ok(vec![true, false, true])
        );
        assert_eq!(
            ui.multi_select("q", &choices, &[true, false, false]),
            Ok(vec![false, false, false])
        );
        assert_eq!(ui.confirm("q", false), Ok(true));
        assert_eq!(ui.confirm("q", true), Ok(true));
        assert_eq!(ui.confirm("q", true), Ok(false));
    }
}
