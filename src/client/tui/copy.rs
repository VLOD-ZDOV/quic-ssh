//! Simple local file picker for `qsh ui` (`u`): pick a file with arrow keys to
//! upload to the selected host, or press `:` / `m` for the manual `qsh cp` line.

use std::path::{Path, PathBuf};

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::Rect;
use ratatui::style::{Color, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, Paragraph, Wrap};
use ratatui::Frame;

#[derive(Clone, Debug, PartialEq)]
struct Entry {
    name: String,
    path: PathBuf,
    is_dir: bool,
    size: u64,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Stay,
    Close,
    /// Upload this local path to `alias:`.
    Upload(String, String),
    /// Switch to the manual copy prompt, pre-filled with this text.
    Manual(String),
}

pub struct Picker {
    pub alias: String,
    dir: PathBuf,
    entries: Vec<Entry>,
    selected: usize,
    scroll: usize,
    error: Option<String>,
}

impl Picker {
    pub fn new(alias: &str, dir: PathBuf) -> Picker {
        let mut p = Picker {
            alias: alias.to_string(),
            dir,
            entries: Vec::new(),
            selected: 0,
            scroll: 0,
            error: None,
        };
        p.reload();
        p
    }

    fn reload(&mut self) {
        self.entries.clear();
        self.selected = 0;
        self.scroll = 0;
        self.error = None;
        if let Some(parent) = self.dir.parent() {
            self.entries.push(Entry {
                name: "..".into(),
                path: parent.to_path_buf(),
                is_dir: true,
                size: 0,
            });
        }
        let rd = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) => {
                self.error = Some(format!("cannot read directory: {e}"));
                return;
            }
        };
        let mut items = Vec::new();
        for entry in rd.flatten() {
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(String::from) else { continue };
            let meta = entry.metadata().ok();
            let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
            let size = meta.as_ref().map_or(0, |m| m.len());
            items.push(Entry { name, path, is_dir, size });
        }
        items.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });
        self.entries.extend(items);
    }

    pub fn on_key(&mut self, k: KeyEvent) -> Outcome {
        match k.code {
            KeyCode::Esc | KeyCode::Char('q') => Outcome::Close,
            KeyCode::Down | KeyCode::Char('j') => {
                if !self.entries.is_empty() {
                    self.selected = (self.selected + 1).min(self.entries.len() - 1);
                }
                Outcome::Stay
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected = self.selected.saturating_sub(1);
                Outcome::Stay
            }
            KeyCode::Home => {
                self.selected = 0;
                Outcome::Stay
            }
            KeyCode::End => {
                self.selected = self.entries.len().saturating_sub(1);
                Outcome::Stay
            }
            KeyCode::Backspace | KeyCode::Left => {
                if let Some(parent) = self.dir.parent().map(Path::to_path_buf) {
                    self.dir = parent;
                    self.reload();
                }
                Outcome::Stay
            }
            KeyCode::Char(':') => Outcome::Manual(":".into()),
            KeyCode::Char('m') => Outcome::Manual(String::new()),
            KeyCode::Enter | KeyCode::Right => {
                let Some(e) = self.entries.get(self.selected).cloned() else { return Outcome::Stay };
                if e.is_dir {
                    self.dir = e.path;
                    self.reload();
                    Outcome::Stay
                } else {
                    Outcome::Upload(e.path.display().to_string(), format!("{}:", self.alias))
                }
            }
            _ => Outcome::Stay,
        }
    }

    pub fn draw(&mut self, f: &mut Frame, area: Rect) {
        let width = area.width.min(72);
        let max_rows = area.height.saturating_sub(8).clamp(4, 16) as usize;
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + max_rows {
            self.scroll = self.selected + 1 - max_rows;
        }

        let mut lines = Vec::new();
        lines.push(Line::from(vec![
            Span::styled("local: ", Style::new().fg(Color::DarkGray)),
            Span::styled(self.dir.display().to_string(), Style::new().fg(Color::Cyan)),
        ]));
        lines.push(Line::raw(""));

        if self.entries.is_empty() {
            lines.push(Line::styled("  (empty directory)", Style::new().fg(Color::DarkGray)));
        } else {
            for (idx, e) in self.entries.iter().enumerate().skip(self.scroll).take(max_rows) {
                let on = idx == self.selected;
                let style = if on { Style::new().bold().bg(Color::Rgb(40, 60, 90)) } else { Style::new() };
                let label = if e.is_dir { format!("{}/", e.name) } else { e.name.clone() };
                let mut spans = vec![
                    Span::styled(if on { "▶ " } else { "  " }, style),
                    Span::styled(label, if e.is_dir { style.fg(Color::Yellow) } else { style }),
                ];
                if !e.is_dir {
                    spans.push(Span::styled(format!("  {}", fmt_size(e.size)), Style::new().fg(Color::DarkGray)));
                }
                lines.push(Line::from(spans));
            }
        }

        if let Some(e) = &self.error {
            lines.push(Line::raw(""));
            lines.push(Line::styled(e.clone(), Style::new().fg(Color::Red)));
        }
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            "⏎ upload / open dir · ⌫ up · : download remote · m manual · Esc close",
            Style::new().fg(Color::DarkGray),
        ));

        let height = (lines.len() as u16 + 2).min(area.height);
        let popup = Rect { x: area.x + (area.width - width) / 2, y: area.y + (area.height - height) / 2, width, height };
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .title(format!(" upload to {} ", self.alias).bold())
            .border_style(Style::new().fg(Color::Green));
        f.render_widget(Clear, popup);
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(block), popup);
    }
}

fn fmt_size(n: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;
    if n >= GB {
        format!("{:.1} GB", n as f64 / GB as f64)
    } else if n >= MB {
        format!("{:.1} MB", n as f64 / MB as f64)
    } else if n >= KB {
        format!("{:.1} KB", n as f64 / KB as f64)
    } else {
        format!("{n} B")
    }
}
