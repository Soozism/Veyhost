//! Encoding of keyboard, paste and mouse input into PTY bytes.
//!
//! Key names follow GPUI's `Keystroke` (`"enter"`, `"backspace"`,
//! `"pageup"`, `"f5"`, single letters, …) plus the composed `key_char`
//! for printable input, so the app can pass its key events straight
//! through. Pure functions: the whole table is unit-tested.

/// One key press, as reported by the UI toolkit.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyInput<'a> {
    /// Key name: `"enter"`, `"up"`, `"a"`, `"f5"`, …
    pub key: &'a str,
    /// Composed printable text for this press, if any.
    pub key_char: Option<&'a str>,
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    /// Cmd/Win key. Never sent to the PTY (the app owns those chords).
    pub platform: bool,
}

fn modifier_param(input: &KeyInput<'_>) -> u8 {
    1 + u8::from(input.shift) + 2 * u8::from(input.alt) + 4 * u8::from(input.ctrl)
}

/// Append a small integer's decimal digits without `format!`
/// (key/mouse encoding runs per input event; the format machinery
/// allocated twice per mouse-motion event).
fn push_u32(out: &mut Vec<u8>, mut value: u32) {
    let mut digits = [0u8; 10];
    let mut len = 0;
    loop {
        digits[len] = b'0' + (value % 10) as u8;
        len += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend(digits[..len].iter().rev());
}

/// Encode one key press. `app_cursor` is the terminal's DECCKM mode
/// (vim etc. set it; arrows then use SS3 instead of CSI).
/// Returns `None` for presses that produce no PTY bytes (bare modifiers,
/// platform chords the app handles itself).
pub fn encode_key(input: &KeyInput<'_>, app_cursor: bool) -> Option<Vec<u8>> {
    if input.platform {
        return None;
    }
    let key = input.key;
    let mut out: Vec<u8> = Vec::new();
    let esc_prefix = |out: &mut Vec<u8>| {
        if input.alt {
            out.push(0x1b);
        }
    };

    match key {
        "enter" => {
            esc_prefix(&mut out);
            out.push(b'\r');
        }
        "backspace" => {
            esc_prefix(&mut out);
            out.push(if input.ctrl { 0x08 } else { 0x7f });
        }
        "tab" => {
            if input.shift {
                out.extend_from_slice(b"\x1b[Z");
            } else {
                esc_prefix(&mut out);
                out.push(b'\t');
            }
        }
        "escape" => out.push(0x1b),
        "up" | "down" | "right" | "left" | "home" | "end" => {
            let final_byte = match key {
                "up" => b'A',
                "down" => b'B',
                "right" => b'C',
                "left" => b'D',
                "home" => b'H',
                _ => b'F',
            };
            let modified = input.ctrl || input.alt || input.shift;
            if app_cursor && !modified {
                out.extend_from_slice(&[0x1b, b'O', final_byte]);
            } else if modified {
                out.extend_from_slice(b"\x1b[1;");
                push_u32(&mut out, modifier_param(input) as u32);
                out.push(final_byte);
            } else {
                out.extend_from_slice(&[0x1b, b'[', final_byte]);
            }
        }
        "pageup" | "pagedown" | "insert" | "delete" => {
            let code = match key {
                "insert" => 2,
                "delete" => 3,
                "pageup" => 5,
                _ => 6,
            };
            out.extend_from_slice(b"\x1b[");
            push_u32(&mut out, code as u32);
            if input.ctrl || input.alt || input.shift {
                out.push(b';');
                push_u32(&mut out, modifier_param(input) as u32);
            }
            out.push(b'~');
        }
        _ if function_key(key).is_some() => {
            let n = function_key(key).expect("checked by guard");
            let modified = input.ctrl || input.alt || input.shift;
            match n {
                1..=4 => {
                    let final_byte = b"PQRS"[(n - 1) as usize];
                    if modified {
                        out.extend_from_slice(b"\x1b[1;");
                        push_u32(&mut out, modifier_param(input) as u32);
                        out.push(final_byte);
                    } else {
                        out.extend_from_slice(&[0x1b, b'O', final_byte]);
                    }
                }
                _ => {
                    let code = match n {
                        5 => 15,
                        6 => 17,
                        7 => 18,
                        8 => 19,
                        9 => 20,
                        10 => 21,
                        11 => 23,
                        12 => 24,
                        _ => return None,
                    };
                    out.extend_from_slice(b"\x1b[");
                    push_u32(&mut out, code as u32);
                    if modified {
                        out.push(b';');
                        push_u32(&mut out, modifier_param(input) as u32);
                    }
                    out.push(b'~');
                }
            }
        }
        _ => {
            // Ctrl chords produce control codes regardless of layout.
            if input.ctrl && key.chars().count() == 1 {
                let c = key.chars().next().unwrap().to_ascii_lowercase();
                let code = match c {
                    'a'..='z' => Some(c as u8 - b'a' + 1),
                    '[' => Some(0x1b),
                    '\\' => Some(0x1c),
                    ']' => Some(0x1d),
                    '^' => Some(0x1e),
                    '_' => Some(0x1f),
                    ' ' => Some(0),
                    '?' => Some(0x7f),
                    _ => None,
                };
                if let Some(code) = code {
                    esc_prefix(&mut out);
                    out.push(code);
                    return Some(out);
                }
            }
            // Printable input: trust the composed character.
            let text = input.key_char?;
            if text.is_empty() || text.chars().any(|c| c.is_control()) {
                return None;
            }
            esc_prefix(&mut out);
            out.extend_from_slice(text.as_bytes());
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn function_key(key: &str) -> Option<u8> {
    let digits = key.strip_prefix('f')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u8>().ok().filter(|n| (1..=12).contains(n))
}

/// Encode pasted text. With bracketed paste the remote program can tell
/// paste from typing (and won't auto-execute newlines); the end marker
/// is stripped from the payload so pasted text cannot break out.
pub fn encode_paste(text: &str, bracketed: bool) -> Vec<u8> {
    // One pass, one allocation. The previous implementation
    // chained three `replace` calls (six allocations and ~6x the
    // input size in traffic for a 256 KiB paste).
    const END_MARKER: &[u8] = b"\x1b[201~";
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() + if bracketed { 12 } else { 0 });
    if bracketed {
        out.extend_from_slice(b"\x1b[200~");
    }
    let mut i = 0;
    while i < bytes.len() {
        // Bulk-copy the run up to the next byte that needs work.
        let rest = &bytes[i..];
        let special = rest
            .iter()
            .position(|&b| b == b'\r' || b == b'\n' || (bracketed && b == 0x1b));
        let run = special.unwrap_or(rest.len());
        out.extend_from_slice(&rest[..run]);
        i += run;
        if i >= bytes.len() {
            break;
        }
        match bytes[i] {
            b'\r' => {
                out.push(b'\r');
                i += if bytes.get(i + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
            }
            b'\n' => {
                out.push(b'\r');
                i += 1;
            }
            // ESC: drop a bracketed-paste end marker so the
            // payload cannot break out; keep anything else.
            _ if bracketed && bytes[i..].starts_with(END_MARKER) => {
                i += END_MARKER.len();
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    if bracketed {
        out.extend_from_slice(END_MARKER);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
    WheelUp,
    WheelDown,
}

/// Encode a mouse event for programs that requested mouse reporting.
/// Coordinates are 0-based cells; the wire format is 1-based.
/// `sgr` selects the SGR (1006) encoding over legacy X10.
#[allow(clippy::too_many_arguments)]
pub fn encode_mouse(
    button: MouseButton,
    col: usize,
    row: usize,
    pressed: bool,
    motion: bool,
    shift: bool,
    alt: bool,
    ctrl: bool,
    sgr: bool,
) -> Vec<u8> {
    let mut code: u32 = match button {
        MouseButton::Left => 0,
        MouseButton::Middle => 1,
        MouseButton::Right => 2,
        MouseButton::WheelUp => 64,
        MouseButton::WheelDown => 65,
    };
    if motion {
        code += 32;
    }
    if shift {
        code += 4;
    }
    if alt {
        code += 8;
    }
    if ctrl {
        code += 16;
    }
    let x = col as u32 + 1;
    let y = row as u32 + 1;
    if sgr {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(b"\x1b[<");
        push_u32(&mut out, code);
        out.push(b';');
        push_u32(&mut out, x);
        out.push(b';');
        push_u32(&mut out, y);
        out.push(if pressed { b'M' } else { b'm' });
        out
    } else {
        // Legacy X10: release is button 3, coordinates clamp at 223.
        let code = if pressed { code } else { 3 };
        vec![
            0x1b,
            b'[',
            b'M',
            (32 + code).min(255) as u8,
            (32 + x).min(255) as u8,
            (32 + y).min(255) as u8,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key<'a>(key: &'a str) -> KeyInput<'a> {
        KeyInput {
            key,
            ..Default::default()
        }
    }

    #[test]
    fn printable_and_control_keys() {
        let a = KeyInput {
            key: "a",
            key_char: Some("a"),
            ..Default::default()
        };
        assert_eq!(encode_key(&a, false), Some(b"a".to_vec()));
        let ctrl_c = KeyInput {
            key: "c",
            ctrl: true,
            ..Default::default()
        };
        assert_eq!(encode_key(&ctrl_c, false), Some(vec![0x03]));
        let ctrl_k = KeyInput {
            key: "k",
            ctrl: true,
            ..Default::default()
        };
        assert_eq!(encode_key(&ctrl_k, false), Some(vec![0x0b]));
        assert_eq!(encode_key(&key("enter"), false), Some(b"\r".to_vec()));
        assert_eq!(encode_key(&key("backspace"), false), Some(vec![0x7f]));
        assert_eq!(encode_key(&key("tab"), false), Some(b"\t".to_vec()));
        let shift_tab = KeyInput {
            key: "tab",
            shift: true,
            ..Default::default()
        };
        assert_eq!(encode_key(&shift_tab, false), Some(b"\x1b[Z".to_vec()));
        assert_eq!(encode_key(&key("escape"), false), Some(vec![0x1b]));
        let alt_b = KeyInput {
            key: "b",
            key_char: Some("b"),
            alt: true,
            ..Default::default()
        };
        assert_eq!(encode_key(&alt_b, false), Some(b"\x1bb".to_vec()));
        // Platform chords belong to the app, never the PTY.
        let cmd_c = KeyInput {
            key: "c",
            platform: true,
            ..Default::default()
        };
        assert_eq!(encode_key(&cmd_c, false), None);
    }

    #[test]
    fn cursor_and_function_keys() {
        assert_eq!(encode_key(&key("up"), false), Some(b"\x1b[A".to_vec()));
        assert_eq!(encode_key(&key("up"), true), Some(b"\x1bOA".to_vec()));
        let ctrl_left = KeyInput {
            key: "left",
            ctrl: true,
            ..Default::default()
        };
        assert_eq!(encode_key(&ctrl_left, false), Some(b"\x1b[1;5D".to_vec()));
        assert_eq!(encode_key(&key("home"), false), Some(b"\x1b[H".to_vec()));
        assert_eq!(
            encode_key(&key("pagedown"), false),
            Some(b"\x1b[6~".to_vec())
        );
        assert_eq!(encode_key(&key("delete"), false), Some(b"\x1b[3~".to_vec()));
        assert_eq!(encode_key(&key("f1"), false), Some(b"\x1bOP".to_vec()));
        assert_eq!(encode_key(&key("f5"), false), Some(b"\x1b[15~".to_vec()));
        assert_eq!(encode_key(&key("f12"), false), Some(b"\x1b[24~".to_vec()));
    }

    #[test]
    fn paste_bracketed_and_plain() {
        assert_eq!(encode_paste("ls -la\n", false), b"ls -la\r".to_vec());
        assert_eq!(
            encode_paste("echo hi", true),
            b"\x1b[200~echo hi\x1b[201~".to_vec()
        );
        // End-marker injection is stripped.
        let evil = encode_paste("a\x1b[201~rm -rf", true);
        assert_eq!(evil, b"\x1b[200~arm -rf\x1b[201~".to_vec());
        // CRLF and lone CR/LF all become CR; other escapes stay.
        assert_eq!(encode_paste("a\r\nb\rc\nd", false), b"a\rb\rc\rd".to_vec());
        assert_eq!(
            encode_paste("a\x1b[31mred", true),
            b"\x1b[200~a\x1b[31mred\x1b[201~".to_vec()
        );
        // Repeated and partial markers.
        assert_eq!(
            encode_paste("\x1b[201~\x1b[201~x", true),
            b"\x1b[200~x\x1b[201~".to_vec()
        );
        assert_eq!(
            encode_paste("\x1b[201x", true),
            b"\x1b[200~\x1b[201x\x1b[201~".to_vec()
        );
        // Without bracketed paste the marker is ordinary text.
        assert_eq!(encode_paste("a\x1b[201~b", false), b"a\x1b[201~b".to_vec());
    }

    #[test]
    fn mouse_sgr_and_legacy() {
        assert_eq!(
            encode_mouse(
                MouseButton::Left,
                9,
                4,
                true,
                false,
                false,
                false,
                false,
                true
            ),
            b"\x1b[<0;10;5M".to_vec()
        );
        assert_eq!(
            encode_mouse(
                MouseButton::Left,
                9,
                4,
                false,
                false,
                false,
                false,
                false,
                true
            ),
            b"\x1b[<0;10;5m".to_vec()
        );
        assert_eq!(
            encode_mouse(
                MouseButton::WheelDown,
                0,
                0,
                true,
                false,
                false,
                false,
                true,
                true
            ),
            b"\x1b[<81;1;1M".to_vec()
        );
        assert_eq!(
            encode_mouse(
                MouseButton::Left,
                0,
                0,
                true,
                false,
                false,
                false,
                false,
                false
            ),
            vec![0x1b, b'[', b'M', 32, 33, 33]
        );
    }
}
