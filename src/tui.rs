use crate::client::ClientSession;
use crate::protocol::{Request, Response};
use anyhow::{anyhow, Result};
use crossterm::{
    event::{self, Event, KeyCode, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, Paragraph},
    Terminal,
};
use std::io::{stdout, IsTerminal};
use std::time::Duration;

/// Result of an interactive PTY session.
#[derive(Debug, Clone, Copy)]
pub enum TuiSessionEnd {
    /// Remote process exited with this code.
    PtyExit { exit_code: i32 },
    /// User disconnected via the host overlay (Ctrl+] then d/q).
    UserDisconnect,
}

/// Run an SSH-style interactive TUI session against a remote PTY.
///
/// Host chrome is minimal: only `Ctrl+]` toggles the control overlay.
/// Overlay-only keys: `Esc`/`r` return to passthrough; `d`/`q` disconnect.
pub async fn run_tui(
    client: &ClientSession,
    peer_name: &str,
    cmd: &str,
    args: &[String],
) -> Result<TuiSessionEnd> {
    if !std::io::stdin().is_terminal() {
        return Err(anyhow!(
            "interactive exec requires a TTY (stdin is not a terminal)"
        ));
    }

    enable_raw_mode()?;
    let mut stdout = stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let (cols, rows) = crossterm::terminal::size()?;
    let mut vt_parser = vt100::Parser::new(rows, cols, 1000);

    let start_resp = client
        .send_req(Request::PtyStart {
            cols,
            rows,
            cmd: cmd.to_string(),
            args: args.to_vec(),
        })
        .await;

    let start_resp = match start_resp {
        Ok(r) => r,
        Err(e) => {
            let _ = disable_raw_mode();
            let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
            return Err(e);
        }
    };

    match start_resp {
        Response::PtyStarted => {}
        Response::Error(e) => {
            disable_raw_mode()?;
            execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
            return Err(anyhow!("Failed to start PTY session: {}", e));
        }
        _ => {
            disable_raw_mode()?;
            execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
            return Err(anyhow!("Unexpected PTY start response"));
        }
    }

    let mut overlay_open = false;
    let mut session_end: Option<TuiSessionEnd> = None;

    while session_end.is_none() {
        terminal.draw(|f| {
            let size = f.size();
            let screen_text = vt_parser.screen().contents();

            if overlay_open {
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Min(3), Constraint::Length(5)])
                    .split(size);

                let pty_widget = Paragraph::new(screen_text)
                    .block(Block::default().borders(Borders::ALL).title(format!(" Remote App: {} ", cmd)));
                f.render_widget(pty_widget, chunks[0]);

                let status_text = format!(
                    " [Connected to: {}] | [Hotkey: Ctrl+] to toggle overlay]\n Controls: [Esc/r] Return to Passthrough | [d] Disconnect | [q] Quit",
                    peer_name
                );
                let overlay_widget = Paragraph::new(status_text)
                    .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
                    .block(Block::default().borders(Borders::ALL).title(" simple-remote TUI Control Overlay "));
                f.render_widget(overlay_widget, chunks[1]);
            } else {
                let pty_widget = Paragraph::new(screen_text);
                f.render_widget(pty_widget, size);
            }
        })?;

        tokio::select! {
            resp_res = client.recv_response() => {
                match resp_res {
                    Ok(Response::PtyOutput { data }) => {
                        vt_parser.process(&data);
                    }
                    Ok(Response::PtyExit { exit_code }) => {
                        session_end = Some(TuiSessionEnd::PtyExit { exit_code });
                    }
                    Err(_) => {
                        session_end = Some(TuiSessionEnd::UserDisconnect);
                    }
                    _ => {}
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(10)) => {
                if event::poll(Duration::from_millis(0))? {
                    match event::read()? {
                        Event::Key(key_event) => {
                            if key_event.modifiers.contains(KeyModifiers::CONTROL)
                                && key_event.code == KeyCode::Char(']')
                            {
                                overlay_open = !overlay_open;
                            } else if overlay_open {
                                match key_event.code {
                                    KeyCode::Esc | KeyCode::Char('r') => {
                                        overlay_open = false;
                                    }
                                    KeyCode::Char('d') | KeyCode::Char('q') => {
                                        session_end = Some(TuiSessionEnd::UserDisconnect);
                                    }
                                    _ => {}
                                }
                            } else {
                                let raw_bytes = encode_key_event(key_event);
                                if !raw_bytes.is_empty() {
                                    let _ = client
                                        .send_only(&Request::PtyInput { data: raw_bytes })
                                        .await;
                                }
                            }
                        }
                        Event::Resize(new_cols, new_rows) => {
                            vt_parser.set_size(new_rows, new_cols);
                            let _ = client
                                .send_only(&Request::PtyResize {
                                    cols: new_cols,
                                    rows: new_rows,
                                })
                                .await;
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let _ = client.send_only(&Request::PtyEnd).await;
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    Ok(session_end.unwrap_or(TuiSessionEnd::UserDisconnect))
}

pub fn encode_key_event(event: crossterm::event::KeyEvent) -> Vec<u8> {
    use crossterm::event::{KeyCode, KeyModifiers};

    let mut buf = Vec::new();
    let ctrl = event.modifiers.contains(KeyModifiers::CONTROL);
    let alt = event.modifiers.contains(KeyModifiers::ALT);

    if alt {
        buf.push(0x1b);
    }

    match event.code {
        KeyCode::Char(c) => {
            if ctrl {
                if c.is_ascii_lowercase() {
                    let ascii = (c as u8) - b'a' + 1;
                    buf.push(ascii);
                } else if c.is_ascii_uppercase() {
                    let ascii = (c as u8) - b'A' + 1;
                    buf.push(ascii);
                } else {
                    match c {
                        '[' => buf.push(0x1b),
                        '\\' => buf.push(0x1c),
                        ']' => buf.push(0x1d),
                        '^' => buf.push(0x1e),
                        '_' => buf.push(0x1f),
                        _ => {
                            let mut tmp = [0u8; 4];
                            buf.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
                        }
                    }
                }
            } else {
                let mut tmp = [0u8; 4];
                buf.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
            }
        }
        KeyCode::Enter => buf.push(b'\r'),
        KeyCode::Tab => buf.push(b'\t'),
        KeyCode::BackTab => buf.extend_from_slice(b"\x1b[Z"),
        KeyCode::Backspace => buf.push(0x7f),
        KeyCode::Esc => buf.push(0x1b),
        KeyCode::Up => buf.extend_from_slice(b"\x1b[A"),
        KeyCode::Down => buf.extend_from_slice(b"\x1b[B"),
        KeyCode::Right => buf.extend_from_slice(b"\x1b[C"),
        KeyCode::Left => buf.extend_from_slice(b"\x1b[D"),
        KeyCode::Home => buf.extend_from_slice(b"\x1b[H"),
        KeyCode::End => buf.extend_from_slice(b"\x1b[F"),
        KeyCode::PageUp => buf.extend_from_slice(b"\x1b[5~"),
        KeyCode::PageDown => buf.extend_from_slice(b"\x1b[6~"),
        KeyCode::Insert => buf.extend_from_slice(b"\x1b[2~"),
        KeyCode::Delete => buf.extend_from_slice(b"\x1b[3~"),
        KeyCode::F(1) => buf.extend_from_slice(b"\x1bOP"),
        KeyCode::F(2) => buf.extend_from_slice(b"\x1bOQ"),
        KeyCode::F(3) => buf.extend_from_slice(b"\x1bOR"),
        KeyCode::F(4) => buf.extend_from_slice(b"\x1bOS"),
        KeyCode::F(5) => buf.extend_from_slice(b"\x1b[15~"),
        KeyCode::F(6) => buf.extend_from_slice(b"\x1b[17~"),
        KeyCode::F(7) => buf.extend_from_slice(b"\x1b[18~"),
        KeyCode::F(8) => buf.extend_from_slice(b"\x1b[19~"),
        KeyCode::F(9) => buf.extend_from_slice(b"\x1b[20~"),
        KeyCode::F(10) => buf.extend_from_slice(b"\x1b[21~"),
        KeyCode::F(11) => buf.extend_from_slice(b"\x1b[23~"),
        KeyCode::F(12) => buf.extend_from_slice(b"\x1b[24~"),
        _ => {}
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    #[test]
    fn encode_arrow_keys() {
        let up = encode_key_event(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
        assert_eq!(up, b"\x1b[A");
    }

    #[test]
    fn encode_ctrl_bracket_is_gs() {
        // Ctrl+] is the host overlay chord; encoding still produces ASCII GS (0x1d)
        // so we know what would be sent if passthrough ever forwarded it.
        let k = encode_key_event(KeyEvent::new(KeyCode::Char(']'), KeyModifiers::CONTROL));
        assert_eq!(k, vec![0x1d]);
    }
}
