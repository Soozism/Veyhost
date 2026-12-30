//! Session recording in the asciinema cast v2 format, plus a basic
//! replay player (issue #5).
//!
//! A cast is JSON lines: one header object
//! (`{"version":2,"width":…,"height":…,…}`) then one event array per
//! line (`[time, "o", data]` for output, `"i"` for input, `"r"` for
//! resize as `"colsxrows"`, `"m"` for markers). Files written here
//! play in asciinema's own player; files recorded by asciinema open
//! in the replay viewer.
//!
//! Privacy: the recorder the app uses captures **output only**.
//! Keystrokes are never recorded, so a password typed at a prompt
//! cannot end up in an exported cast (the prompt's echo-off output
//! contains nothing either). [`CastRecorder::record_input`] exists
//! for format completeness and tests; the app does not call it.
//!
//! The player is a pure state machine over a [`Terminal`]: the UI
//! advances it from its ticker and paints snapshots, so replay
//! renders exactly like a live session (colors, alt screen, resize
//! events). Seeking backwards rebuilds the emulator and replays
//! from the start — casts are small enough for that to be instant
//! at terminal scale, and it keeps one code path.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::Terminal;

/// Cast format version this module writes (asciinema v2).
pub const CAST_VERSION: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastHeader {
    pub version: u32,
    pub width: usize,
    pub height: usize,
    /// Unix seconds when recording started, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Environment facts asciinema records (TERM, SHELL, …). The app
    /// records TERM only — a cast is meant to be shareable, and the
    /// local shell path / username are not the viewer's business.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

impl CastHeader {
    pub fn new(width: usize, height: usize) -> Self {
        Self {
            version: CAST_VERSION,
            width: width.max(2),
            height: height.max(1),
            timestamp: None,
            title: None,
            env: BTreeMap::from([("TERM".to_string(), "xterm-256color".to_string())]),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum CastEventKind {
    Output(String),
    Input(String),
    Resize { cols: usize, rows: usize },
    Marker(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct CastEvent {
    /// Seconds since recording start.
    pub time: f64,
    pub kind: CastEventKind,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Cast {
    pub header: CastHeader,
    pub events: Vec<CastEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CastError(pub String);

impl fmt::Display for CastError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for CastError {}

impl Cast {
    /// Total duration in seconds (last event time, 0 when empty).
    pub fn duration(&self) -> f64 {
        self.events.last().map_or(0.0, |e| e.time)
    }

    /// Serialize as asciinema cast v2 (JSON lines, trailing newline).
    pub fn to_cast_string(&self) -> String {
        // Stream each event straight into the output buffer.
        // The previous version cloned every event's data, built
        // a serde_json::Value tree per event, and allocated a
        // fresh String per line (25k allocations for a 5k-event
        // cast, measured).
        let capacity = self
            .events
            .iter()
            .map(|event| match &event.kind {
                CastEventKind::Output(data)
                | CastEventKind::Input(data)
                | CastEventKind::Marker(data) => data.len() + 24,
                CastEventKind::Resize { .. } => 32,
            })
            .sum::<usize>()
            .saturating_add(128);
        let mut out = Vec::with_capacity(capacity);
        serde_json::to_writer(&mut out, &self.header).expect("header serializes");
        out.push(b'\n');
        for event in &self.events {
            // Round to microseconds: full f64 printing makes casts
            // noisy without buying timing accuracy.
            let time = (event.time * 1_000_000.0).round() / 1_000_000.0;
            match &event.kind {
                CastEventKind::Output(data) => {
                    serde_json::to_writer(&mut out, &(time, "o", data.as_str()))
                }
                CastEventKind::Input(data) => {
                    serde_json::to_writer(&mut out, &(time, "i", data.as_str()))
                }
                CastEventKind::Marker(data) => {
                    serde_json::to_writer(&mut out, &(time, "m", data.as_str()))
                }
                CastEventKind::Resize { cols, rows } => {
                    let data = format!("{cols}x{rows}");
                    serde_json::to_writer(&mut out, &(time, "r", data.as_str()))
                }
            }
            .expect("event serializes");
            out.push(b'\n');
        }
        String::from_utf8(out).expect("JSON is UTF-8")
    }

    /// Parse a cast v2 file. Unknown event codes are skipped (the
    /// format is explicitly extensible); malformed lines are an
    /// error naming the line, never a silent truncation.
    pub fn parse(text: &str) -> Result<Cast, CastError> {
        let mut lines = text.lines().filter(|line| !line.trim().is_empty());
        let header_line = lines
            .next()
            .ok_or_else(|| CastError("empty cast file".into()))?;
        let header: CastHeader = serde_json::from_str(header_line)
            .map_err(|e| CastError(format!("invalid cast header: {e}")))?;
        if header.version != CAST_VERSION {
            return Err(CastError(format!(
                "unsupported cast version {} (expected {CAST_VERSION})",
                header.version
            )));
        }
        let mut events = Vec::new();
        for (index, line) in lines.enumerate() {
            // Deserialize straight into the tuple instead of a
            // serde_json::Value tree (40k allocations for a
            // 5k-event cast, measured). Cow borrows the code and
            // any escape-free data in place.
            let (time, code, data): (f64, std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>) =
                serde_json::from_str(line)
                    .map_err(|e| CastError(format!("invalid event on line {}: {e}", index + 2)))?;
            let kind = match code.as_ref() {
                "o" => CastEventKind::Output(data.into_owned()),
                "i" => CastEventKind::Input(data.into_owned()),
                "m" => CastEventKind::Marker(data.into_owned()),
                "r" => {
                    let (cols, rows) = data
                        .split_once('x')
                        .and_then(|(c, r)| Some((c.parse().ok()?, r.parse().ok()?)))
                        .ok_or_else(|| {
                            CastError(format!(
                                "resize event on line {} is not \"colsxrows\"",
                                index + 2
                            ))
                        })?;
                    CastEventKind::Resize { cols, rows }
                }
                // Unknown codes: skip, per the format's extensibility.
                _ => continue,
            };
            events.push(CastEvent { time, kind });
        }
        // Players assume non-decreasing times; enforce it so a
        // hand-edited cast cannot wedge the replay state machine.
        // Recorded casts are already ordered: the linear check
        // avoids an O(n log n) sort of owned events per load.
        if !events.is_sorted_by(|a, b| a.time <= b.time) {
            events.sort_by(|a, b| a.time.total_cmp(&b.time));
        }
        Ok(Cast { header, events })
    }
}

/// Incremental recorder. The app feeds it output bytes with elapsed
/// times from its own clock; UTF-8 sequences split across PTY chunks
/// are held back until complete so the cast never contains a
/// replacement character the terminal itself did not show.
pub struct CastRecorder {
    header: CastHeader,
    events: Vec<CastEvent>,
    /// Output bytes not yet decodable (split UTF-8 tail).
    pending: Vec<u8>,
    pending_time: f64,
}

impl CastRecorder {
    pub fn new(mut header: CastHeader) -> Self {
        header.width = header.width.max(2);
        header.height = header.height.max(1);
        Self {
            header,
            events: Vec::new(),
            pending: Vec::new(),
            pending_time: 0.0,
        }
    }

    pub fn record_output(&mut self, time: f64, bytes: &[u8]) {
        if self.pending.is_empty() {
            self.pending_time = time;
            // Fast path: a whole valid chunk (the common case)
            // never touches the pending buffer.
            if let Ok(text) = std::str::from_utf8(bytes) {
                self.push_output(time, text);
                return;
            }
        }
        self.pending.extend_from_slice(bytes);
        // Decode what is decodable. Invalid sequences become one
        // replacement char each — what the terminal itself shows
        // for them — and only a genuinely incomplete tail stays
        // pending. The previous version stopped at the first
        // invalid byte forever: binary output grew `pending`
        // without bound and rescanned it on every chunk.
        let mut text = String::new();
        let mut consumed = 0;
        loop {
            match std::str::from_utf8(&self.pending[consumed..]) {
                Ok(valid) => {
                    text.push_str(valid);
                    consumed = self.pending.len();
                    break;
                }
                Err(error) => {
                    let valid = error.valid_up_to();
                    if valid > 0 {
                        text.push_str(
                            std::str::from_utf8(&self.pending[consumed..consumed + valid])
                                .unwrap_or(""),
                        );
                        consumed += valid;
                    }
                    match error.error_len() {
                        Some(len) => {
                            text.push('\u{fffd}');
                            consumed += len;
                        }
                        // Incomplete tail: hold it for the next chunk.
                        None => break,
                    }
                }
            }
        }
        self.pending.drain(..consumed);
        if text.is_empty() {
            return;
        }
        let at = self.pending_time;
        self.push_output(at, &text);
        self.pending_time = time;
    }

    /// Append output text, merging into the previous event when
    /// it shares the timestamp (one PTY burst arrives as several
    /// chunks).
    fn push_output(&mut self, time: f64, text: &str) {
        if text.is_empty() {
            return;
        }
        if let Some(last) = self.events.last_mut()
            && last.time == time
            && let CastEventKind::Output(data) = &mut last.kind
        {
            data.push_str(text);
        } else {
            self.events.push(CastEvent {
                time,
                kind: CastEventKind::Output(text.to_string()),
            });
        }
    }

    /// Record keystrokes. The app deliberately never calls this (see
    /// module docs); it exists so the format round-trips completely.
    pub fn record_input(&mut self, time: f64, bytes: &[u8]) {
        self.events.push(CastEvent {
            time,
            kind: CastEventKind::Input(String::from_utf8_lossy(bytes).into_owned()),
        });
    }

    pub fn record_resize(&mut self, time: f64, cols: usize, rows: usize) {
        self.events.push(CastEvent {
            time,
            kind: CastEventKind::Resize { cols, rows },
        });
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    pub fn finish(mut self) -> Cast {
        if !self.pending.is_empty() {
            let text = String::from_utf8_lossy(&self.pending).into_owned();
            self.events.push(CastEvent {
                time: self.pending_time,
                kind: CastEventKind::Output(text),
            });
        }
        Cast {
            header: self.header,
            events: self.events,
        }
    }
}

/// Basic replay viewer state: play/pause, speed, seek, restart.
/// Input and marker events do not affect the picture (asciinema's
/// player treats them the same way).
pub struct CastPlayer {
    cast: Cast,
    term: Terminal,
    /// Playhead position in seconds.
    position: f64,
    /// Index of the next event not yet applied.
    next_event: usize,
    playing: bool,
    speed: f64,
}

impl CastPlayer {
    pub fn new(cast: Cast) -> Self {
        let term = Terminal::new(cast.header.width, cast.header.height);
        Self {
            cast,
            term,
            position: 0.0,
            next_event: 0,
            playing: false,
            speed: 1.0,
        }
    }

    pub fn cast(&self) -> &Cast {
        &self.cast
    }

    pub fn term(&self) -> &Terminal {
        &self.term
    }

    pub fn position(&self) -> f64 {
        self.position
    }

    pub fn duration(&self) -> f64 {
        self.cast.duration()
    }

    pub fn is_playing(&self) -> bool {
        self.playing
    }

    pub fn speed(&self) -> f64 {
        self.speed
    }

    pub fn set_speed(&mut self, speed: f64) {
        self.speed = speed.clamp(0.25, 4.0);
    }

    /// Cycle 0.5 → 1 → 2 → 4 → 0.5 (the speed button).
    pub fn cycle_speed(&mut self) -> f64 {
        self.speed = match self.speed {
            s if s < 0.75 => 1.0,
            s if s < 1.5 => 2.0,
            s if s < 3.0 => 4.0,
            _ => 0.5,
        };
        self.speed
    }

    pub fn play(&mut self) {
        if self.position >= self.duration() {
            self.seek(0.0);
        }
        self.playing = true;
    }

    pub fn pause(&mut self) {
        self.playing = false;
    }

    pub fn toggle(&mut self) {
        if self.playing {
            self.pause();
        } else {
            self.play();
        }
    }

    pub fn restart(&mut self) {
        self.seek(0.0);
        self.playing = true;
    }

    /// Move the playhead, applying (or rebuilding and re-applying)
    /// every event up to `time`.
    pub fn seek(&mut self, time: f64) {
        let time = time.clamp(0.0, self.duration());
        if time < self.position {
            self.term = Terminal::new(self.cast.header.width, self.cast.header.height);
            self.next_event = 0;
        }
        self.position = time;
        self.apply_due();
    }

    /// Advance by `dt` wall seconds when playing. Returns true when
    /// the picture or playhead changed (the UI repaints then).
    pub fn advance(&mut self, dt: f64) -> bool {
        if !self.playing || dt <= 0.0 {
            return false;
        }
        let target = (self.position + dt * self.speed).min(self.duration());
        let changed = target != self.position;
        self.position = target;
        self.apply_due();
        if self.position >= self.duration() {
            self.playing = false;
        }
        changed
    }

    fn apply_due(&mut self) {
        while let Some(event) = self.cast.events.get(self.next_event) {
            if event.time > self.position {
                break;
            }
            match &event.kind {
                CastEventKind::Output(data) => {
                    self.term.feed(data.as_bytes());
                }
                CastEventKind::Resize { cols, rows } => {
                    self.term.resize(*cols, *rows);
                }
                CastEventKind::Input(_) | CastEventKind::Marker(_) => {}
            }
            self.next_event += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cast() -> Cast {
        let mut recorder = CastRecorder::new(CastHeader {
            title: Some("demo".into()),
            timestamp: Some(1_700_000_000),
            ..CastHeader::new(20, 4)
        });
        recorder.record_output(0.0, b"hello\r\n");
        recorder.record_output(0.5, b"\x1b[31mred\x1b[0m\r\n");
        recorder.record_resize(1.0, 30, 5);
        recorder.record_output(1.5, b"wide");
        recorder.finish()
    }

    #[test]
    fn cast_round_trips_through_v2_text() {
        let cast = sample_cast();
        let text = cast.to_cast_string();
        assert!(text.starts_with("{\"version\":2,\"width\":20,\"height\":4"));
        assert!(text.contains("[0.5,\"o\",\"\\u001b[31mred\\u001b[0m\\r\\n\"]"));
        assert!(text.contains("[1.0,\"r\",\"30x5\"]"));
        let parsed = Cast::parse(&text).expect("parse own cast");
        assert_eq!(parsed, cast);
        assert_eq!(parsed.duration(), 1.5);
    }

    #[test]
    fn parse_rejects_bad_files_and_skips_unknown_events() {
        assert!(Cast::parse("").is_err());
        assert!(Cast::parse("{\"version\":1,\"width\":80,\"height\":24}").is_err());
        assert!(Cast::parse("{\"version\":2,\"width\":80,\"height\":24}\nnot json").is_err());
        let cast = Cast::parse(
            "{\"version\":2,\"width\":80,\"height\":24}\n\
             [0.0,\"o\",\"hi\"]\n[0.1,\"x\",\"future\"]\n[0.2,\"m\",\"mark\"]\n",
        )
        .expect("unknown events skipped");
        assert_eq!(cast.events.len(), 2);
    }

    #[test]
    fn recorder_holds_split_utf8_until_complete() {
        let mut recorder = CastRecorder::new(CastHeader::new(20, 4));
        let bytes = "héllo".as_bytes();
        recorder.record_output(0.0, &bytes[..2]); // 'h' + first byte of é
        recorder.record_output(0.1, &bytes[2..]);
        let cast = recorder.finish();
        let text: String = cast
            .events
            .iter()
            .map(|e| match &e.kind {
                CastEventKind::Output(data) => data.clone(),
                _ => String::new(),
            })
            .collect();
        assert_eq!(text, "héllo");
        assert!(!text.contains('\u{fffd}'));
    }

    #[test]
    fn recorder_replaces_invalid_utf8_without_growing_pending() {
        let mut recorder = CastRecorder::new(CastHeader::new(20, 4));
        // Binary spew: every chunk is invalid UTF-8. The pending
        // tail must stay bounded and the output must be recorded
        // (as replacement chars, like the terminal shows).
        for i in 0..100 {
            recorder.record_output(i as f64, &[0xff; 1024]);
        }
        recorder.record_output(100.0, b"done");
        let cast = recorder.finish();
        assert_eq!(cast.events.len(), 101);
        let text: String = cast
            .events
            .iter()
            .map(|e| match &e.kind {
                CastEventKind::Output(data) => data.clone(),
                _ => String::new(),
            })
            .collect();
        assert!(text.ends_with("done"));
        assert_eq!(text.matches('\u{fffd}').count(), 100 * 1024);
        // A split valid sequence is still held, not replaced.
        let mut recorder = CastRecorder::new(CastHeader::new(20, 4));
        recorder.record_output(0.0, &[0xc3]);
        recorder.record_output(0.1, &[0xa9]);
        let cast = recorder.finish();
        assert_eq!(cast.events.len(), 1);
        assert!(matches!(&cast.events[0].kind, CastEventKind::Output(d) if d == "é"));
    }

    #[test]
    fn player_plays_seeks_and_resizes() {
        let mut player = CastPlayer::new(sample_cast());
        assert_eq!(player.duration(), 1.5);
        player.play();
        assert!(player.advance(0.6));
        let rows = player.term().snapshot().rows;
        assert_eq!(rows[0][0].ch, 'h');
        assert_eq!(rows[1][0].ch, 'r');
        // Seek past the resize: grid grows, later output lands.
        player.seek(1.5);
        assert_eq!(player.term().cols(), 30);
        assert_eq!(player.term().rows(), 5);
        assert!(!player.advance(1.0) || !player.is_playing());
        // Seek backwards rebuilds: resize undone, output rewound.
        player.seek(0.0);
        assert_eq!(player.term().cols(), 20);
        assert_eq!(player.term().snapshot().rows[1][0].ch, ' ');
        player.restart();
        assert!(player.is_playing());
        player.advance(10.0);
        assert_eq!(player.position(), 1.5);
        assert!(!player.is_playing(), "stops at the end");
        // Play from the end restarts instead of sticking.
        player.play();
        assert_eq!(player.position(), 0.0);
        assert_eq!(player.cycle_speed(), 2.0);
    }
}
