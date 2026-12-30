//! Telnet IAC negotiation filter (issue #104, lightweight part).
//!
//! Pure byte-stream state machine: strips IAC command sequences
//! from a Telnet server's output so the terminal emulator only
//! sees displayable bytes, and produces the negotiation replies
//! to write back. Policy is minimal and safe: refuse every
//! option the server asks us to enable (`WONT`), refuse to enable
//! options on the server (`DONT`) except ECHO and
//! SUPPRESS-GO-AHEAD which interactive sessions expect, and skip
//! subnegotiations entirely. Escaped `IAC IAC` yields one 0xFF
//! data byte. Split chunks are tolerated; at most one partial
//! command is buffered (subnegotiation payload discarded as it
//! arrives), so a hostile server cannot grow memory.
//!
//! The app's Telnet transport (issue #104) drives this filter
//! over a plain TCP session; NAWS window-size negotiation is
//! supported so full-screen programs size correctly.

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;
const OPT_NAWS: u8 = 31;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum State {
    #[default]
    Data,
    Iac,
    /// Saw IAC + WILL/WONT/DO/DONT, awaiting the option byte.
    Option(u8),
    Subnegotiation,
    SubnegotiationIac,
}

/// Output of one [`TelnetFilter::feed`]: bytes for the terminal
/// and negotiation replies for the socket.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TelnetOutput {
    pub data: Vec<u8>,
    pub replies: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct TelnetFilter {
    state: State,
    cols: u16,
    rows: u16,
    naws_negotiated: bool,
}

/// Escape outgoing data for Telnet (0xFF doubled).
pub fn telnet_escape(data: &[u8]) -> Vec<u8> {
    // Keystrokes almost never contain 0xFF: one scan + memcpy.
    if crate::scan::find_byte(data, IAC).is_none() {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(data.len() + 8);
    let mut rest = data;
    while let Some(at) = crate::scan::find_byte(rest, IAC) {
        out.extend_from_slice(&rest[..=at]);
        out.push(IAC);
        rest = &rest[at + 1..];
    }
    out.extend_from_slice(rest);
    out
}

fn naws_subnegotiation(cols: u16, rows: u16) -> Vec<u8> {
    let mut out = vec![IAC, SB, OPT_NAWS];
    for value in [cols, rows] {
        for byte in value.to_be_bytes() {
            out.push(byte);
            if byte == IAC {
                out.push(IAC);
            }
        }
    }
    out.extend_from_slice(&[IAC, SE]);
    out
}

impl TelnetFilter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record the window size; returns the NAWS subnegotiation
    /// to send when the server already negotiated NAWS.
    pub fn set_window_size(&mut self, cols: u32, rows: u32) -> Option<Vec<u8>> {
        self.cols = cols.clamp(1, u16::MAX as u32) as u16;
        self.rows = rows.clamp(1, u16::MAX as u32) as u16;
        self.naws_negotiated
            .then(|| naws_subnegotiation(self.cols, self.rows))
    }

    pub fn feed(&mut self, bytes: &[u8]) -> TelnetOutput {
        // Data can never exceed the input; reserving once avoids
        // the growth reallocations of a byte-at-a-time push loop
        // (15 allocations per 64 KiB chunk measured).
        let mut out = TelnetOutput {
            data: Vec::with_capacity(bytes.len()),
            replies: Vec::new(),
        };
        let mut i = 0;
        while i < bytes.len() {
            match self.state {
                State::Data => {
                    // Bulk-copy plain runs between IAC bytes.
                    match crate::scan::find_byte(&bytes[i..], IAC) {
                        Some(offset) => {
                            out.data.extend_from_slice(&bytes[i..i + offset]);
                            i += offset + 1;
                            self.state = State::Iac;
                        }
                        None => {
                            out.data.extend_from_slice(&bytes[i..]);
                            break;
                        }
                    }
                }
                State::Iac => {
                    let byte = bytes[i];
                    i += 1;
                    match byte {
                        IAC => {
                            out.data.push(IAC);
                            self.state = State::Data;
                        }
                        WILL | WONT | DO | DONT => self.state = State::Option(byte),
                        SB => self.state = State::Subnegotiation,
                        // NOP/GA/BRK/etc.: single-byte commands, drop.
                        _ => self.state = State::Data,
                    }
                }
                State::Option(command) => {
                    let byte = bytes[i];
                    i += 1;
                    match command {
                        // Server offers to enable an option: accept
                        // only ECHO/SGA, refuse the rest.
                        WILL => {
                            let reply = if matches!(byte, OPT_ECHO | OPT_SGA) {
                                DO
                            } else {
                                DONT
                            };
                            out.replies.extend_from_slice(&[IAC, reply, byte]);
                        }
                        // Server asks us to enable: refuse
                        // everything except NAWS, which we do
                        // implement (window size).
                        DO if byte == OPT_NAWS => {
                            self.naws_negotiated = true;
                            out.replies.extend_from_slice(&[IAC, WILL, OPT_NAWS]);
                            if self.cols > 0 && self.rows > 0 {
                                out.replies
                                    .extend_from_slice(&naws_subnegotiation(self.cols, self.rows));
                            }
                        }
                        DO => out.replies.extend_from_slice(&[IAC, WONT, byte]),
                        // WONT/DONT need no answer (avoids loops).
                        _ => {}
                    }
                    self.state = State::Data;
                }
                State::Subnegotiation => {
                    // Discard the payload in bulk up to IAC.
                    match crate::scan::find_byte(&bytes[i..], IAC) {
                        Some(offset) => {
                            i += offset + 1;
                            self.state = State::SubnegotiationIac;
                        }
                        None => break,
                    }
                }
                State::SubnegotiationIac => {
                    let byte = bytes[i];
                    i += 1;
                    self.state = match byte {
                        SE => State::Data,
                        IAC => State::Subnegotiation,
                        WILL | WONT | DO | DONT => State::Option(byte),
                        SB => State::Subnegotiation,
                        _ => State::Data,
                    };
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_negotiation_and_replies() {
        let mut filter = TelnetFilter::new();
        let out = filter.feed(&[IAC, WILL, 1, IAC, WILL, 24, IAC, DO, 1, b'h', b'i']);
        assert_eq!(out.data, b"hi");
        assert_eq!(out.replies, vec![IAC, DO, 1, IAC, DONT, 24, IAC, WONT, 1]);
    }

    #[test]
    fn escaped_iac_and_subnegotiation() {
        let mut filter = TelnetFilter::new();
        let out = filter.feed(&[b'a', IAC, IAC, b'b', IAC, SB, 24, 0, b'x', IAC, SE, b'c']);
        assert_eq!(out.data, vec![b'a', IAC, b'b', b'c']);
        assert!(out.replies.is_empty());
    }

    #[test]
    fn naws_negotiation_and_resize() {
        let mut filter = TelnetFilter::new();
        assert!(filter.set_window_size(80, 24).is_none());
        let out = filter.feed(&[IAC, DO, OPT_NAWS]);
        assert_eq!(
            out.replies,
            [vec![IAC, WILL, OPT_NAWS], naws_subnegotiation(80, 24)].concat()
        );
        assert_eq!(
            filter.set_window_size(120, 40),
            Some(naws_subnegotiation(120, 40))
        );
        assert_eq!(telnet_escape(&[0xFF, b'a']), [0xFF, 0xFF, b'a']);
    }

    #[test]
    fn split_chunks() {
        let mut filter = TelnetFilter::new();
        assert!(filter.feed(&[IAC]).data.is_empty());
        assert!(filter.feed(&[WILL]).replies.is_empty());
        let out = filter.feed(&[3, b'$']);
        assert_eq!(out.replies, vec![IAC, DO, 3]);
        assert_eq!(out.data, b"$");
        let out = filter.feed(&[IAC, WONT, 1, IAC, DONT, 3]);
        assert!(out.replies.is_empty());
    }
}
