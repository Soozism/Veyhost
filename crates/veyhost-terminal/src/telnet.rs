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
//! Protocol core only: wiring a Telnet transport and
//! serial/Mosh/X11 remain separate work (see
//! docs/issues-86-104-verification.md).

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;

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
}

impl TelnetFilter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, bytes: &[u8]) -> TelnetOutput {
        let mut out = TelnetOutput::default();
        for &byte in bytes {
            match self.state {
                State::Data => {
                    if byte == IAC {
                        self.state = State::Iac;
                    } else {
                        out.data.push(byte);
                    }
                }
                State::Iac => match byte {
                    IAC => {
                        out.data.push(IAC);
                        self.state = State::Data;
                    }
                    WILL | WONT | DO | DONT => self.state = State::Option(byte),
                    SB => self.state = State::Subnegotiation,
                    // NOP/GA/BRK/etc.: single-byte commands, drop.
                    _ => self.state = State::Data,
                },
                State::Option(command) => {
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
                        // Server asks us to enable: always refuse.
                        DO => out.replies.extend_from_slice(&[IAC, WONT, byte]),
                        // WONT/DONT need no answer (avoids loops).
                        _ => {}
                    }
                    self.state = State::Data;
                }
                State::Subnegotiation => {
                    if byte == IAC {
                        self.state = State::SubnegotiationIac;
                    }
                }
                State::SubnegotiationIac => {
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
        let out = filter.feed(&[IAC, WILL, 1, IAC, WILL, 24, IAC, DO, 31, b'h', b'i']);
        assert_eq!(out.data, b"hi");
        assert_eq!(out.replies, vec![IAC, DO, 1, IAC, DONT, 24, IAC, WONT, 31]);
    }

    #[test]
    fn escaped_iac_and_subnegotiation() {
        let mut filter = TelnetFilter::new();
        let out = filter.feed(&[b'a', IAC, IAC, b'b', IAC, SB, 24, 0, b'x', IAC, SE, b'c']);
        assert_eq!(out.data, vec![b'a', IAC, b'b', b'c']);
        assert!(out.replies.is_empty());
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
