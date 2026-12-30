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
        let mut i = 0;
        while i < bytes.len() {
            match self.state {
                State::Ground => {
                    // Plain output is the common case: skip it a
                    // word at a time looking for ESC.
                    match crate::scan::find_byte(&bytes[i..], 0x1b) {
                        Some(offset) => {
                            i += offset + 1;
                            self.state = State::Esc;
                        }
                        None => break,
                    }
                }
                State::Esc => {
                    if bytes[i] == b']' {
                        self.state = State::Osc;
                        self.buffer.clear();
                    } else {
                        self.state = State::Ground;
                    }
                    i += 1;
                }
                State::Osc => {
                    let rest = &bytes[i..];
                    let terminator = crate::scan::find_byte2(rest, 0x07, 0x1b);
                    let take = terminator.unwrap_or(rest.len());
                    // The buffer cap abandons the sequence: the
                    // byte that pushes it past 64 is consumed,
                    // the rest is ground-state output again.
                    let room = 64usize.saturating_sub(self.buffer.len());
                    if take > room {
                        i += room + 1;
                        self.state = State::Ground;
                        self.buffer.clear();
                        continue;
                    }
                    self.buffer.extend_from_slice(&rest[..take]);
                    i += take;
                    match terminator {
                        Some(_) if bytes[i] == 0x07 => {
                            if let Some(mark) = parse_marker(&self.buffer) {
                                marks.push(mark);
                            }
                            self.state = State::Ground;
                            i += 1;
                        }
                        Some(_) => {
                            self.state = State::OscEsc;
                            i += 1;
                        }
                        None => break,
                    }
                }
                State::OscEsc => {
                    if bytes[i] == b'\\'
                        && let Some(mark) = parse_marker(&self.buffer)
                    {
                        marks.push(mark);
                    }
                    self.state = State::Ground;
                    i += 1;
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

/// One finished command block (issue #28): its captured output
/// (ANSI/OSC stripped, capped) and exit code, for jump/copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandBlock {
    pub output: String,
    pub exit_code: Option<i32>,
}

pub const COMMAND_BLOCK_CAP: usize = 50;
pub const COMMAND_OUTPUT_CAP: usize = 64 * 1024;

/// Command lifecycle tracked from marks.
#[derive(Debug, Default)]
pub struct ShellIntegration {
    pub last_exit_code: Option<i32>,
    pub command_running: bool,
    pub commands_completed: u64,
    pub prompts_seen: u64,
    pub blocks: std::collections::VecDeque<CommandBlock>,
    current_output: String,
}

impl ShellIntegration {
    pub fn apply(&mut self, mark: ShellMark) {
        match mark {
            ShellMark::PromptStart => self.prompts_seen += 1,
            ShellMark::CommandStart => {}
            ShellMark::OutputStart => {
                self.command_running = true;
                self.current_output.clear();
            }
            ShellMark::CommandEnd { exit_code } => {
                self.command_running = false;
                self.commands_completed += 1;
                if exit_code.is_some() {
                    self.last_exit_code = exit_code;
                }
                self.blocks.push_back(CommandBlock {
                    output: std::mem::take(&mut self.current_output),
                    exit_code,
                });
                while self.blocks.len() > COMMAND_BLOCK_CAP {
                    self.blocks.pop_front();
                }
            }
        }
    }
}

impl ShellIntegration {
    /// Capture displayable output while a command runs. Escape
    /// sequences (CSI/OSC/other) are stripped; the cap keeps a
    /// noisy command from growing memory. Call with the same raw
    /// chunks fed to the scanner, before applying their marks is
    /// fine: output between C and D marks in one chunk is kept
    /// approximately (the whole chunk), which is the honest
    /// lightweight trade-off documented for #28.
    pub fn feed_output(&mut self, bytes: &[u8]) {
        // Once the capture is full, further output is dropped
        // without scanning it: a flooding command used to pay a
        // full escape-strip of every chunk for text that was
        // then thrown away.
        if !self.command_running || self.current_output.len() >= COMMAND_OUTPUT_CAP {
            return;
        }
        let room = COMMAND_OUTPUT_CAP - self.current_output.len();
        self.current_output.reserve(room.min(bytes.len()));
        strip_escapes_into(bytes, &mut self.current_output, COMMAND_OUTPUT_CAP);
    }

    pub fn last_block(&self) -> Option<&CommandBlock> {
        self.blocks.back()
    }
}

/// Strip ANSI CSI, OSC and other ESC sequences, keep printable
/// text plus newline/tab.
pub fn strip_escapes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    strip_escapes_into(bytes, &mut out, usize::MAX);
    out
}

/// Append the stripped text to `out`, stopping at `limit` bytes
/// (on a char boundary). Runs of printable text are copied in
/// bulk and validated as UTF-8 once per run; the previous
/// implementation re-validated the whole remaining slice for
/// every character, which made a 64 KiB chunk quadratic
/// (~0.7 s measured) on the output path.
fn strip_escapes_into(bytes: &[u8], out: &mut String, limit: usize) {
    let mut i = 0;
    while i < bytes.len() && out.len() < limit {
        match bytes[i] {
            0x1b => {
                i += 1;
                match bytes.get(i) {
                    Some(b'[') => {
                        i += 1;
                        while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                            i += 1;
                        }
                        i += 1;
                    }
                    Some(b']') => {
                        i += 1;
                        while i < bytes.len() && bytes[i] != 0x07 {
                            if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'\\') {
                                i += 1;
                                break;
                            }
                            i += 1;
                        }
                        i += 1;
                    }
                    Some(_) => i += 1,
                    None => {}
                }
            }
            b'\n' | b'\t' => {
                out.push(bytes[i] as char);
                i += 1;
            }
            byte if byte >= 0x20 && byte != 0x7f => {
                // Printable run: everything up to the next ESC
                // or control byte (UTF-8 continuation bytes are
                // >= 0x80, so they stay inside the run).
                let start = i;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b == 0x1b || (b < 0x20 && b != b'\n' && b != b'\t') || b == 0x7f {
                        break;
                    }
                    i += 1;
                }
                push_valid_utf8(&bytes[start..i], out, limit);
            }
            // CR and other controls are dropped.
            _ => i += 1,
        }
    }
}

/// Append the valid UTF-8 segments of `run`, skipping invalid
/// bytes (the terminal shows nothing for them either), and stop
/// at `limit` bytes on a char boundary.
fn push_valid_utf8(run: &[u8], out: &mut String, limit: usize) {
    let mut rest = run;
    while !rest.is_empty() && out.len() < limit {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                push_capped(out, text, limit);
                return;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                if valid > 0 {
                    let text = std::str::from_utf8(&rest[..valid]).unwrap_or("");
                    if !push_capped(out, text, limit) {
                        return;
                    }
                }
                match error.error_len() {
                    Some(len) => rest = &rest[valid + len..],
                    // Incomplete sequence at the run's end: the
                    // partial bytes are dropped, exactly as the
                    // per-char decoder dropped them one by one.
                    None => return,
                }
            }
        }
    }
}

/// Push as much of `text` as fits under `limit` bytes, on a
/// char boundary. Returns false when the limit cut it short.
fn push_capped(out: &mut String, text: &str, limit: usize) -> bool {
    let room = limit.saturating_sub(out.len());
    if text.len() <= room {
        out.push_str(text);
        return true;
    }
    let mut end = room;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    out.push_str(&text[..end]);
    false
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

    #[test]
    fn command_blocks_capture_output_and_exit() {
        let mut integration = ShellIntegration::default();
        integration.apply(ShellMark::PromptStart);
        integration.apply(ShellMark::OutputStart);
        integration.feed_output(b"\x1b[32mhello\x1b[0m\r\nworld\n");
        integration.apply(ShellMark::CommandEnd { exit_code: Some(0) });
        let block = integration.last_block().unwrap();
        assert_eq!(block.output, "hello\nworld\n");
        assert_eq!(block.exit_code, Some(0));
        assert_eq!(strip_escapes(b"a\x1b]0;title\x07b"), "ab");
    }

    #[test]
    fn strip_escapes_handles_invalid_utf8_and_controls() {
        // Invalid bytes are skipped, valid multibyte text and
        // newline/tab survive, CR and other controls drop.
        assert_eq!(strip_escapes("héllo\tworld\n".as_bytes()), "héllo\tworld\n");
        assert_eq!(strip_escapes(b"a\xff\xfeb"), "ab");
        assert_eq!(strip_escapes(b"a\xc3b"), "ab"); // lone lead byte
        assert_eq!(strip_escapes(b"a\xc3"), "a"); // truncated at end
        assert_eq!(strip_escapes(b"a\r\x00\x07b\x7fc"), "abc");
        assert_eq!(strip_escapes(b"\xe2\x82\xac"), "€");
        // Overlong / surrogate encodings are invalid, skipped.
        assert_eq!(strip_escapes(b"a\xc0\xafb"), "ab");
        assert_eq!(strip_escapes(b"a\xed\xa0\x80b"), "ab");
    }

    #[test]
    fn command_output_cap_is_bytes_and_stops_scanning() {
        let mut integration = ShellIntegration::default();
        integration.apply(ShellMark::OutputStart);
        // Multibyte text: the cap is a byte cap, not chars.
        let chunk = "€".repeat(40_000);
        integration.feed_output(chunk.as_bytes());
        integration.apply(ShellMark::CommandEnd { exit_code: Some(0) });
        let block = integration.last_block().unwrap();
        assert!(block.output.len() <= COMMAND_OUTPUT_CAP);
        assert!(block.output.len() > COMMAND_OUTPUT_CAP - 3);
    }

    #[test]
    fn scanner_resyncs_after_overlong_osc() {
        let mut scanner = Osc133Scanner::new();
        let mut input = format!("\x1b]0;{}\x07", "x".repeat(200)).into_bytes();
        input.extend_from_slice(b"\x1b]133;A\x07");
        assert_eq!(scanner.feed(&input), vec![ShellMark::PromptStart]);
        // Split across chunks at every boundary.
        let full = b"pre \x1b]133;D;3\x07 post";
        for split in 0..full.len() {
            let mut scanner = Osc133Scanner::new();
            let mut marks = scanner.feed(&full[..split]);
            marks.extend(scanner.feed(&full[split..]));
            assert_eq!(
                marks,
                vec![ShellMark::CommandEnd { exit_code: Some(3) }],
                "split at {split}"
            );
        }
    }
}
