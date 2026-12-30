//! OSC 133 shell-integration scanner (audit section 3 parity
//! item 7, local part). Runs over the raw PTY byte stream in
//! parallel with the emulator parser; tolerates split chunks and
//! never buffers more than 64 bytes of a marker.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellMark {
    PromptStart,
    CommandStart,
    OutputStart,
    CommandEnd { exit_code: Option<i32> },
}

#[derive(Debug, Default)]
pub struct Osc133Scanner {
    state: State,
    buffer: Vec<u8>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    Esc,
    Osc,
    OscEsc,
}

impl Osc133Scanner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Vec<ShellMark> {
        let mut marks = Vec::new();
        for &byte in bytes {
            match self.state {
                State::Ground => {
                    if byte == 0x1b {
                        self.state = State::Esc;
                    }
                }
                State::Esc => {
                    if byte == b']' {
                        self.state = State::Osc;
                        self.buffer.clear();
                    } else {
                        self.state = State::Ground;
                    }
                }
                State::Osc => match byte {
                    0x07 => {
                        if let Some(mark) = parse_marker(&self.buffer) {
                            marks.push(mark);
                        }
                        self.state = State::Ground;
                    }
                    0x1b => self.state = State::OscEsc,
                    _ => {
                        self.buffer.push(byte);
                        if self.buffer.len() > 64 {
                            self.state = State::Ground;
                            self.buffer.clear();
                        }
                    }
                },
                State::OscEsc => {
                    if byte == b'\\'
                        && let Some(mark) = parse_marker(&self.buffer)
                    {
                        marks.push(mark);
                    }
                    self.state = State::Ground;
                }
            }
        }
        marks
    }
}

fn parse_marker(buffer: &[u8]) -> Option<ShellMark> {
    let text = std::str::from_utf8(buffer).ok()?;
    let rest = text.strip_prefix("133;")?;
    let mut parts = rest.split(';');
    match parts.next()? {
        "A" => Some(ShellMark::PromptStart),
        "B" => Some(ShellMark::CommandStart),
        "C" => Some(ShellMark::OutputStart),
        "D" => Some(ShellMark::CommandEnd {
            exit_code: parts.next().and_then(|code| code.parse().ok()),
        }),
        _ => None,
    }
}

/// Command lifecycle tracked from marks.
#[derive(Debug, Default)]
pub struct ShellIntegration {
    pub last_exit_code: Option<i32>,
    pub command_running: bool,
    pub commands_completed: u64,
    pub prompts_seen: u64,
}

impl ShellIntegration {
    pub fn apply(&mut self, mark: ShellMark) {
        match mark {
            ShellMark::PromptStart => self.prompts_seen += 1,
            ShellMark::CommandStart => {}
            ShellMark::OutputStart => self.command_running = true,
            ShellMark::CommandEnd { exit_code } => {
                self.command_running = false;
                self.commands_completed += 1;
                if exit_code.is_some() {
                    self.last_exit_code = exit_code;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_marks_bel_st_and_split_chunks() {
        let mut scanner = Osc133Scanner::new();
        let marks = scanner.feed(b"\x1b]133;A\x07$ \x1b]133;B\x07ls\r\n\x1b]133;C\x07file\r\n");
        assert_eq!(
            marks,
            vec![
                ShellMark::PromptStart,
                ShellMark::CommandStart,
                ShellMark::OutputStart
            ]
        );
        assert!(scanner.feed(b"\x1b]133;D;").is_empty());
        assert_eq!(
            scanner.feed(b"2\x1b\\"),
            vec![ShellMark::CommandEnd { exit_code: Some(2) }]
        );
        let long_title = format!("\x1b]0;{}\x07", "x".repeat(500));
        assert!(scanner.feed(long_title.as_bytes()).is_empty());
    }
}
