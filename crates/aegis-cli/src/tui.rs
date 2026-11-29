use std::io::{self, IsTerminal};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use aegis_core::{Action, ActionKind, Approval, HttpMethod, RoE, Target, Tier};
use aegis_guard::{Decision, PolicyEngine};
use anyhow::{Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

type Backend = CrosstermBackend<io::Stdout>;

pub fn run(roe_path: &Path) -> Result<ExitCode> {
    if !io::stdout().is_terminal() {
        println!(
            "aegis tui: no TTY detected.\n\
             Use `aegis roe validate <roe>` or `aegis policy check ...` instead."
        );
        return Ok(ExitCode::SUCCESS);
    }

    let roe = RoE::load(roe_path).with_context(|| format!("loading RoE {}", roe_path.display()))?;
    let engine = PolicyEngine::from_roe(&roe).context("compiling the scope")?;

    let mut app = App::new(roe, engine);
    let mut terminal = init_terminal()?;
    let outcome = app.run(&mut terminal);
    restore_terminal(&mut terminal)?;
    outcome?;

    Ok(ExitCode::SUCCESS)
}

fn init_terminal() -> Result<Terminal<Backend>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    Ok(Terminal::new(CrosstermBackend::new(stdout))?)
}

fn restore_terminal(terminal: &mut Terminal<Backend>) -> Result<()> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

struct App {
    roe: RoE,
    engine: PolicyEngine,
    events: Vec<String>,
    pending: Vec<Action>,
    quit: bool,
}

impl App {
    fn new(roe: RoE, engine: PolicyEngine) -> Self {
        let mut app = Self {
            roe,
            engine,
            events: Vec::new(),
            pending: Vec::new(),
            quit: false,
        };
        app.push(format!(
            "engagement \"{}\" loaded - scope compiled",
            app.roe.metadata.engagement
        ));
        if !app.roe.is_active_now() {
            app.push("WARNING: the validity window is closed or not open yet");
        }
        app
    }

    fn push(&mut self, message: impl Into<String>) {
        self.events.push(message.into());
        if self.events.len() > 500 {
            self.events.remove(0);
        }
    }

    fn sample_target(&self) -> Option<String> {
        let summary = self.engine.scope().summary();
        if let Some(domain) = summary
            .domains
            .iter()
            .find(|entry| !entry.starts_with("*."))
        {
            return Some(format!("https://{domain}/"));
        }
        summary
            .cidrs
            .first()
            .map(|cidr| cidr.split('/').next().unwrap_or(cidr).to_owned())
    }

    fn submit(&mut self, kind: ActionKind, method: Option<HttpMethod>) {
        let Some(raw) = self.sample_target() else {
            self.push("no sample target in the scope");
            return;
        };
        let Ok(target) = Target::parse(&raw) else {
            self.push(format!("invalid sample target: {raw}"));
            return;
        };

        let mut action = Action::new(kind, target);
        if let Some(method) = method {
            action = action.with_method(method);
        }

        let assessment = self.engine.assess(&action);
        self.push(format!(
            "{} {} -> {} (tier {})",
            action.kind,
            action.target,
            assessment.decision.as_str(),
            assessment.tier.as_u8()
        ));

        if assessment.decision == Decision::RequireApproval {
            self.pending.push(action);
        }
    }

    fn resolve_pending(&mut self, approve: bool) {
        if self.pending.is_empty() {
            self.push("nothing waiting for approval");
            return;
        }
        let action = self.pending.remove(0);
        let verdict = if approve { "approved" } else { "denied" };
        self.push(format!("HITL: {} {} {verdict}", action.kind, action.target));
    }

    fn handle_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
            KeyCode::Char('p') => self.submit(ActionKind::HttpRequest, Some(HttpMethod::Get)),
            KeyCode::Char('t') => self.submit(ActionKind::TlsHandshake, None),
            KeyCode::Char('s') => self.submit(ActionKind::PortScan, None),
            KeyCode::Char('x') => self.submit(ActionKind::ExploitAttempt, None),
            KeyCode::Char('a') => self.resolve_pending(true),
            KeyCode::Char('d') => self.resolve_pending(false),
            _ => {}
        }
    }

    fn run(&mut self, terminal: &mut Terminal<Backend>) -> Result<()> {
        while !self.quit {
            terminal.draw(|frame| self.draw(frame))?;
            if event::poll(Duration::from_millis(250))? {
                if let Event::Key(key) = event::read()? {
                    if key.kind == KeyEventKind::Press {
                        self.handle_key(key.code);
                    }
                }
            }
        }
        Ok(())
    }

    fn draw(&self, frame: &mut Frame<'_>) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(8),
                Constraint::Length(10),
                Constraint::Length(2),
            ])
            .split(frame.area());

        self.draw_header(frame, chunks[0]);

        let columns = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(chunks[1]);

        self.draw_scope(frame, columns[0]);
        self.draw_policy(frame, columns[1]);
        self.draw_events(frame, chunks[2]);
        self.draw_help(frame, chunks[3]);
    }

    fn draw_header(&self, frame: &mut Frame<'_>, area: Rect) {
        let status = if self.roe.is_active_now() {
            Span::styled("active", Style::default().fg(Color::Green))
        } else {
            Span::styled("outside the window", Style::default().fg(Color::Red))
        };

        let line = Line::from(vec![
            Span::styled(
                " AEGIS ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(" {}  ", self.roe.metadata.engagement)),
            Span::styled(
                format!("[{}]  ", self.roe.metadata.client),
                Style::default().fg(Color::Gray),
            ),
            Span::styled(
                format!(
                    "{} -> {}  ",
                    self.roe.metadata.valid_from.date(),
                    self.roe.metadata.valid_until.date()
                ),
                Style::default().fg(Color::DarkGray),
            ),
            status,
        ]);

        frame.render_widget(
            Paragraph::new(line).block(Block::default().borders(Borders::ALL)),
            area,
        );
    }

    fn draw_scope(&self, frame: &mut Frame<'_>, area: Rect) {
        let summary = self.engine.scope().summary();
        let mut lines = vec![
            section("domains", &summary.domains),
            section("networks", &summary.cidrs),
            section("ports", &summary.ports),
            section("methods", &summary.methods),
        ];

        let mut exclusions = summary.excluded_domains.clone();
        exclusions.extend(summary.excluded_cidrs.iter().cloned());
        if !exclusions.is_empty() {
            lines.push(section("exclusions", &exclusions));
        }

        lines.push(Line::from(vec![
            Span::styled("private : ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                if summary.allow_private_ranges {
                    "allowed"
                } else {
                    "denied"
                },
                Style::default().fg(if summary.allow_private_ranges {
                    Color::Yellow
                } else {
                    Color::Green
                }),
            ),
        ]));

        frame.render_widget(
            Paragraph::new(lines)
                .block(Block::default().borders(Borders::ALL).title(" scope "))
                .wrap(Wrap { trim: true }),
            area,
        );
    }

    fn draw_policy(&self, frame: &mut Frame<'_>, area: Rect) {
        let mut items: Vec<ListItem<'_>> = Tier::ALL
            .iter()
            .map(|tier| {
                let approval = self.roe.approval_for(*tier);
                let colour = match approval {
                    Approval::Auto => Color::Green,
                    Approval::Human => Color::Yellow,
                    Approval::Forbidden => Color::Red,
                };
                ListItem::new(policy_line(*tier, approval, colour))
            })
            .collect();

        items.push(ListItem::new(Line::from("")));
        items.push(ListItem::new(Line::from(Span::styled(
            format!("waiting for approval: {}", self.pending.len()),
            Style::default().fg(if self.pending.is_empty() {
                Color::DarkGray
            } else {
                Color::Yellow
            }),
        ))));

        frame.render_widget(
            List::new(items).block(Block::default().borders(Borders::ALL).title(" policy ")),
            area,
        );
    }

    fn draw_events(&self, frame: &mut Frame<'_>, area: Rect) {
        let items: Vec<ListItem<'_>> = self
            .events
            .iter()
            .rev()
            .take(area.height.saturating_sub(2) as usize)
            .rev()
            .map(|event| ListItem::new(event.clone()))
            .collect();

        frame.render_widget(
            List::new(items).block(Block::default().borders(Borders::ALL).title(" events ")),
            area,
        );
    }

    fn draw_help(&self, frame: &mut Frame<'_>, area: Rect) {
        let help = Line::from(vec![
            Span::styled(" p ", Style::default().fg(Color::Cyan)),
            Span::raw("GET  "),
            Span::styled(" t ", Style::default().fg(Color::Cyan)),
            Span::raw("TLS  "),
            Span::styled(" s ", Style::default().fg(Color::Cyan)),
            Span::raw("scan  "),
            Span::styled(" x ", Style::default().fg(Color::Cyan)),
            Span::raw("exploit  "),
            Span::styled(" a ", Style::default().fg(Color::Green)),
            Span::raw("approve  "),
            Span::styled(" d ", Style::default().fg(Color::Red)),
            Span::raw("deny  "),
            Span::styled(" q ", Style::default().fg(Color::Cyan)),
            Span::raw("quit"),
        ]);
        frame.render_widget(Paragraph::new(help), area);
    }
}

/// One row of the policy panel: tier, approval label, description.
///
/// The label is padded for alignment, but the separator is an explicit space
/// of its own: padding alone would glue `forbidden` and `high impact...`
/// together the day a label reaches the column width.
fn policy_line(tier: Tier, approval: Approval, colour: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            format!("tier {} ", tier.as_u8()),
            Style::default().fg(Color::Cyan),
        ),
        Span::styled(
            format!("{:<9}", approval.as_str()),
            Style::default().fg(colour),
        ),
        Span::raw(" "),
        Span::styled(tier.description(), Style::default().fg(Color::DarkGray)),
    ])
}

fn section(title: &str, values: &[String]) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{title} : "), Style::default().fg(Color::DarkGray)),
        Span::raw(if values.is_empty() {
            "-".to_owned()
        } else {
            values.join(", ")
        }),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_of(line: &Line<'_>) -> String {
        line.spans
            .iter()
            .map(|span| span.content.as_ref())
            .collect()
    }

    #[test]
    fn the_policy_panel_separates_every_label_from_its_description() {
        for tier in Tier::ALL {
            for approval in [Approval::Auto, Approval::Human, Approval::Forbidden] {
                let line = policy_line(tier, approval, Color::Green);
                let text = text_of(&line);
                let label = approval.as_str();
                let start = text.find(label).expect("label present");
                let after = &text[start + label.len()..];
                assert!(
                    after.starts_with(' '),
                    "{label} is glued to its description: {text:?}"
                );
                assert_eq!(
                    after.trim_start(),
                    tier.description(),
                    "unexpected text after {label}: {text:?}"
                );
            }
        }
    }

    #[test]
    fn the_policy_panel_labels_line_up() {
        let tier = Tier::T1;
        let columns: Vec<usize> = [Approval::Auto, Approval::Human, Approval::Forbidden]
            .iter()
            .map(|approval| {
                let text = text_of(&policy_line(tier, *approval, Color::Green));
                text.find(tier.description())
                    .unwrap_or_else(|| panic!("description missing in {text:?}"))
            })
            .collect();
        assert_eq!(columns[0], columns[1], "{columns:?}");
        assert_eq!(columns[1], columns[2], "{columns:?}");
    }
}
