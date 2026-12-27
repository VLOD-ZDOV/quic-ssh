//! Snippets panel for `qsh ui` (`S`): run saved commands on one host or all shown hosts.

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::Rect;
use ratatui::style::{Color, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, Paragraph, Wrap};
use ratatui::Frame;

use crate::client::snippets::Snippet;

#[derive(Debug, Default)]
struct Draft {
    name: String,
    cmd: String,
    focus: usize,
    back: usize,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Stay,
    Close,
    /// Run command on the selected host.
    RunOne(String),
    /// Run command on every host currently shown.
    RunAll(String),
}

pub struct Panel {
    pub alias: String,
    pub shown_count: usize,
    pub list: Vec<Snippet>,
    pub changed: bool,
    selected: usize,
    draft: Option<Draft>,
    error: Option<String>,
}

impl Panel {
    pub fn new(alias: &str, shown_count: usize, list: Vec<Snippet>) -> Panel {
        Panel {
            alias: alias.to_string(),
            shown_count,
            list,
            changed: false,
            selected: 0,
            draft: None,
            error: None,
        }
    }

    pub fn on_key(&mut self, k: KeyEvent) -> Outcome {
        if let Some(d) = &mut self.draft {
            match k.code {
                KeyCode::Esc => {
                    self.draft = None;
                    self.error = None;
                }
                KeyCode::Tab | KeyCode::Down => {
                    d.focus = (d.focus + 1).min(1);
                    d.back = 0;
                }
                KeyCode::BackTab | KeyCode::Up => {
                    d.focus = d.focus.saturating_sub(1);
                    d.back = 0;
                }
                KeyCode::Enter if d.focus == 0 => {
                    d.focus = 1;
                    d.back = 0;
                }
                KeyCode::Enter => {
                    let name = d.name.trim().to_string();
                    let cmd = d.cmd.trim().to_string();
                    if name.is_empty() || cmd.is_empty() {
                        self.error = Some("enter both a name and a command".into());
                    } else {
                        self.list.push(Snippet { name, cmd });
                        self.selected = self.list.len() - 1;
                        self.changed = true;
                        self.draft = None;
                        self.error = None;
                    }
                }
                key => {
                    let field = if d.focus == 0 { &mut d.name } else { &mut d.cmd };
                    super::text::edit(field, &mut d.back, key);
                    if matches!(key, KeyCode::Char(_)) {
                        self.error = None;
                    }
                }
            }
            return Outcome::Stay;
        }
        self.error = None;
        match k.code {
            KeyCode::Esc | KeyCode::Char('q') => Outcome::Close,
            KeyCode::Down | KeyCode::Char('j') => {
                if !self.list.is_empty() {
                    self.selected = (self.selected + 1).min(self.list.len() - 1);
                }
                Outcome::Stay
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected = self.selected.saturating_sub(1);
                Outcome::Stay
            }
            KeyCode::Char('a') | KeyCode::Char('n') | KeyCode::Insert => {
                self.draft = Some(Draft::default());
                Outcome::Stay
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                if self.selected < self.list.len() {
                    self.list.remove(self.selected);
                    self.selected = self.selected.min(self.list.len().saturating_sub(1));
                    self.changed = true;
                }
                Outcome::Stay
            }
            KeyCode::Enter => self.list.get(self.selected).map_or(Outcome::Stay, |s| Outcome::RunOne(s.cmd.clone())),
            KeyCode::Char('x') => self.list.get(self.selected).map_or(Outcome::Stay, |s| Outcome::RunAll(s.cmd.clone())),
            _ => Outcome::Stay,
        }
    }

    pub fn draw(&self, f: &mut Frame, area: Rect) {
        let width = area.width.min(76);
        let mut lines = Vec::new();
        if self.list.is_empty() {
            lines.push(Line::styled("  no snippets yet: press a to add one", Style::new().fg(Color::DarkGray)));
        }
        for (i, s) in self.list.iter().enumerate() {
            let on = i == self.selected && self.draft.is_none();
            let style = if on { Style::new().bold().bg(Color::Rgb(40, 60, 90)) } else { Style::new() };
            lines.push(Line::from(vec![
                Span::styled(if on { "▶ " } else { "  " }, style),
                Span::styled(s.name.clone(), style.fg(if on { Color::White } else { Color::Cyan })),
                Span::styled(format!("  {}", s.cmd), Style::new().fg(Color::DarkGray)),
            ]));
        }
        if let Some(d) = &self.draft {
            lines.push(Line::raw(""));
            let field = |i: usize, label: &str, val: &str, hint: &str| {
                let focused = d.focus == i;
                let lbl = Span::styled(format!("{label:>9}  "), Style::new().fg(if focused { Color::Cyan } else { Color::DarkGray }));
                if val.is_empty() && !focused {
                    return Line::from(vec![lbl, Span::styled(hint.to_string(), Style::new().fg(Color::DarkGray))]);
                }
                let style = if focused { Style::new().bold().bg(Color::Rgb(40, 60, 90)) } else { Style::new() };
                let shown = if focused { super::text::with_cursor(val, d.back) } else { val.to_string() };
                Line::from(vec![lbl, Span::styled(shown, style)])
            };
            lines.push(field(0, "name", &d.name, "e.g. Restart nginx"));
            lines.push(field(1, "command", &d.cmd, "e.g. sudo systemctl restart nginx"));
        }
        if let Some(e) = &self.error {
            lines.push(Line::raw(""));
            lines.push(Line::styled(e.clone(), Style::new().fg(Color::Red)));
        }
        lines.push(Line::raw(""));
        let hint = if self.draft.is_some() {
            "Tab next · ⏎ save · Esc cancel".to_string()
        } else {
            format!("⏎ run on {} · x run on all {} · a add · d delete · Esc close", self.alias, self.shown_count)
        };
        lines.push(Line::styled(hint, Style::new().fg(Color::DarkGray)));

        let height = (lines.len() as u16 + 2).min(area.height);
        let popup = Rect { x: area.x + (area.width - width) / 2, y: area.y + (area.height - height) / 2, width, height };
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .title(" snippets ".bold())
            .border_style(Style::new().fg(Color::Yellow));
        f.render_widget(Clear, popup);
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(block), popup);
    }
}
