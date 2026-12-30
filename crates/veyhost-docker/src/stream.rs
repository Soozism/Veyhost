//! Streaming/framing layer of the Engine API client: chunked
//! transfer decoding, newline buffering, the multiplexed log
//! demuxer and the log/events readers. Split out of `lib.rs`
//! (file-size cap); all decoders are cursor-based so consuming
//! a frame/line never memmoves the rest of the packet.

use serde_json::Value;
use tokio::io::AsyncReadExt;

use super::{
    BufferedStream, DaemonEvent, DockerError, HttpResponse, LogLine, LogStreamKind, MAX_BODY_BYTES,
    Result, find_subslice,
};

/// Incremental chunked-transfer decoder (pure, unit-tested).
/// A read cursor replaces the old `drain(..)` per chunk, which
/// memmoved the rest of the buffer for every chunk in a packet
/// (quadratic on log/pull streams of many small chunks).
#[derive(Default)]
pub(crate) struct ChunkedDecoder {
    buffer: Vec<u8>,
    pos: usize,
    /// Bytes left in the current chunk; `None` = expecting a size
    /// line, `Some(0)` = expecting the trailing CRLF.
    remaining: Option<usize>,
    pub(crate) done: bool,
}

impl ChunkedDecoder {
    /// Feed bytes; returns decoded body bytes. `done` once the
    /// terminal 0-chunk (and its trailers) arrived.
    pub(crate) fn feed(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        if self.pos == self.buffer.len() {
            self.buffer.clear();
            self.pos = 0;
        } else if self.pos >= 8192 {
            self.buffer.drain(..self.pos);
            self.pos = 0;
        }
        self.buffer.extend_from_slice(data);
        let mut out = Vec::with_capacity(data.len());
        loop {
            if self.done {
                break;
            }
            match self.remaining {
                None => {
                    let Some(rel) = find_subslice(&self.buffer[self.pos..], b"\r\n") else {
                        // No size line yet: cap the buffer so a
                        // daemon streaming endless non-CRLF bytes
                        // cannot grow it without bound (#60).
                        if self.buffer.len() - self.pos > 8192 {
                            return Err(DockerError::Protocol("chunk size line too large".into()));
                        }
                        break;
                    };
                    let end = self.pos + rel;
                    let line = &self.buffer[self.pos..end];
                    let size_text = line.split(|b| *b == b';').next().unwrap_or(&[]);
                    let size_text = trim_ascii(size_text);
                    let size = std::str::from_utf8(size_text)
                        .ok()
                        .and_then(|text| usize::from_str_radix(text, 16).ok())
                        .ok_or_else(|| {
                            DockerError::Protocol(format!(
                                "bad chunk size: {:?}",
                                String::from_utf8_lossy(size_text)
                            ))
                        })?;
                    self.pos = end + 2;
                    if size == 0 {
                        self.done = true;
                        // Trailers end at a blank line; consume what
                        // is already here, ignore the rest (the
                        // channel closes after this response anyway).
                        self.buffer.clear();
                        self.pos = 0;
                    } else {
                        self.remaining = Some(size);
                    }
                }
                Some(0) => {
                    // The chunk's trailing CRLF; it may not have
                    // arrived yet.
                    if self.buffer.len() - self.pos < 2 {
                        break;
                    }
                    if &self.buffer[self.pos..self.pos + 2] != b"\r\n" {
                        return Err(DockerError::Protocol("chunk not followed by CRLF".into()));
                    }
                    self.pos += 2;
                    self.remaining = None;
                }
                Some(remaining) => {
                    let available = self.buffer.len() - self.pos;
                    if available == 0 {
                        break;
                    }
                    let take = remaining.min(available);
                    out.extend_from_slice(&self.buffer[self.pos..self.pos + take]);
                    self.pos += take;
                    self.remaining = Some(remaining - take);
                }
            }
        }
        if self.pos == self.buffer.len() {
            self.buffer.clear();
            self.pos = 0;
        }
        Ok(out)
    }
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

/// Newline-delimited stream buffer with a read cursor (daemon
/// events, pull progress): lines are parsed in place instead of
/// `drain(..=pos).collect()` per line, which memmoved and copied
/// the whole pending buffer for every line in a packet.
#[derive(Default)]
pub(crate) struct LineBuffer {
    pub(crate) buf: Vec<u8>,
    pub(crate) pos: usize,
}

impl LineBuffer {
    pub(crate) fn extend(&mut self, data: &[u8]) {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 8192 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(data);
    }

    /// End offset (exclusive, newline included) of the next
    /// complete line, if one is buffered.
    pub(crate) fn line_end(&self) -> Option<usize> {
        self.buf[self.pos..]
            .iter()
            .position(|b| *b == b'\n')
            .map(|rel| self.pos + rel + 1)
    }

    pub(crate) fn consume(&mut self, end: usize) {
        self.pos = end;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
    }

    pub(crate) fn pending_len(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub(crate) fn pending_is_blank(&self) -> bool {
        self.buf[self.pos..].iter().all(|b| b.is_ascii_whitespace())
    }

    pub(crate) fn take_pending(&mut self) -> Vec<u8> {
        let pending = self.buf[self.pos..].to_vec();
        self.buf.clear();
        self.pos = 0;
        pending
    }
}

/// Incremental demuxer for the container log stream. Non-TTY
/// containers multiplex stdout/stderr as 8-byte-header frames
/// (stream byte, 3 reserved, big-endian length); TTY containers
/// send raw bytes. The first frame decides: a plausible header
/// means multiplexed, anything else is raw. Pure and unit-tested;
/// frames and lines may split across packets arbitrarily.
#[derive(Default)]
pub struct LogDemuxer {
    buffer: Vec<u8>,
    /// Read cursor into `buffer`: frames are consumed in place.
    /// The old `drain(..8 + length)` per frame memmoved the rest
    /// of the packet for every frame (quadratic at log-flood
    /// rates) and copied each payload again before line-splitting.
    pos: usize,
    mode: Option<bool>, // Some(true) = multiplexed
    partial: Vec<(LogStreamKind, Vec<u8>)>,
}

impl LogDemuxer {
    /// Feed bytes; returns complete lines (without the newline).
    pub fn feed(&mut self, data: &[u8]) -> Vec<LogLine> {
        if self.pos == self.buffer.len() {
            self.buffer.clear();
            self.pos = 0;
        } else if self.pos >= 8192 {
            self.buffer.drain(..self.pos);
            self.pos = 0;
        }
        self.buffer.extend_from_slice(data);
        if self.mode.is_none() {
            if self.buffer.len() - self.pos < 8 {
                return Vec::new();
            }
            let header = &self.buffer[self.pos..self.pos + 8];
            let length = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
            self.mode = Some(
                matches!(header[0], 1 | 2)
                    && header[1] == 0
                    && header[2] == 0
                    && header[3] == 0
                    && length < 16 * 1024 * 1024,
            );
        }
        let mut lines = Vec::new();
        if self.mode == Some(true) {
            loop {
                let available = self.buffer.len() - self.pos;
                if available < 8 {
                    break;
                }
                let kind = if self.buffer[self.pos] == 2 {
                    LogStreamKind::Stderr
                } else {
                    LogStreamKind::Stdout
                };
                let length = u32::from_be_bytes([
                    self.buffer[self.pos + 4],
                    self.buffer[self.pos + 5],
                    self.buffer[self.pos + 6],
                    self.buffer[self.pos + 7],
                ]) as usize;
                if length > 16 * 1024 * 1024 {
                    // Implausible frame (#60): waiting for it
                    // would buffer without bound. Surface what we
                    // have as raw text and stop demuxing frames.
                    self.mode = Some(false);
                    let start = self.pos;
                    Self::push_payload(
                        &mut self.partial,
                        LogStreamKind::Raw,
                        &self.buffer[start..],
                        &mut lines,
                    );
                    self.buffer.clear();
                    self.pos = 0;
                    break;
                }
                if available < 8 + length {
                    break;
                }
                let start = self.pos + 8;
                Self::push_payload(
                    &mut self.partial,
                    kind,
                    &self.buffer[start..start + length],
                    &mut lines,
                );
                self.pos = start + length;
            }
        } else {
            let start = self.pos;
            Self::push_payload(
                &mut self.partial,
                LogStreamKind::Raw,
                &self.buffer[start..],
                &mut lines,
            );
            self.buffer.clear();
            self.pos = 0;
        }
        if self.pos == self.buffer.len() {
            self.buffer.clear();
            self.pos = 0;
        }
        lines
    }

    fn push_payload(
        partial: &mut Vec<(LogStreamKind, Vec<u8>)>,
        kind: LogStreamKind,
        payload: &[u8],
        lines: &mut Vec<LogLine>,
    ) {
        let mut rest = payload;
        loop {
            match rest.iter().position(|b| *b == b'\n') {
                Some(pos) => {
                    let text = match Self::take_partial(partial, kind) {
                        // Common case: the whole line is in this
                        // payload — one allocation, straight to
                        // String (was Vec copy + lossy copy).
                        None => {
                            let line = &rest[..pos];
                            let line = line.strip_suffix(b"\r").unwrap_or(line);
                            String::from_utf8_lossy(line).into_owned()
                        }
                        Some(mut line) => {
                            line.extend_from_slice(&rest[..pos]);
                            if line.last() == Some(&b'\r') {
                                line.pop();
                            }
                            String::from_utf8_lossy(&line).into_owned()
                        }
                    };
                    lines.push(LogLine { stream: kind, text });
                    rest = &rest[pos + 1..];
                }
                None => {
                    if !rest.is_empty() {
                        let mut line = Self::take_partial(partial, kind).unwrap_or_default();
                        line.extend_from_slice(rest);
                        // Cap a never-terminated line (#60): emit
                        // it in bounded pieces instead of buffering
                        // a hostile stream forever.
                        if line.len() > 1024 * 1024 {
                            lines.push(LogLine {
                                stream: kind,
                                text: String::from_utf8_lossy(&line).into_owned(),
                            });
                        } else {
                            partial.push((kind, line));
                        }
                    }
                    break;
                }
            }
        }
    }

    fn take_partial(
        partial: &mut Vec<(LogStreamKind, Vec<u8>)>,
        kind: LogStreamKind,
    ) -> Option<Vec<u8>> {
        partial
            .iter()
            .position(|(k, _)| *k == kind)
            .map(|pos| partial.remove(pos).1)
    }

    /// Flush a trailing partial line at end of stream.
    pub fn finish(&mut self) -> Vec<LogLine> {
        let mut lines = Vec::new();
        // A short raw stream (< 8 bytes total) never decided its
        // mode; it is raw text.
        if self.mode.is_none() && self.pos < self.buffer.len() {
            let start = self.pos;
            Self::push_payload(
                &mut self.partial,
                LogStreamKind::Raw,
                &self.buffer[start..],
                &mut lines,
            );
            self.buffer.clear();
            self.pos = 0;
        }
        for (kind, bytes) in std::mem::take(&mut self.partial) {
            if !bytes.is_empty() {
                lines.push(LogLine {
                    stream: kind,
                    text: String::from_utf8_lossy(&bytes).into_owned(),
                });
            }
        }
        lines
    }
}

/// Log stream reader over one daemon connection.
pub struct LogReader {
    stream: BufferedStream,
    chunked: Option<ChunkedDecoder>,
    demuxer: LogDemuxer,
    queued: std::collections::VecDeque<LogLine>,
    /// Reused read buffer (was a fresh zeroed 8 KiB stack array
    /// per read, and the non-chunked path copied it to a Vec).
    read_buf: Box<[u8]>,
    eof: bool,
}

impl LogReader {
    pub(crate) fn new(response: HttpResponse) -> Self {
        let chunked = response.is_chunked().then(ChunkedDecoder::default);
        Self {
            stream: BufferedStream::new(response.stream, response.rest),
            chunked,
            demuxer: LogDemuxer::default(),
            queued: std::collections::VecDeque::new(),
            read_buf: vec![0u8; 32 * 1024].into_boxed_slice(),
            eof: false,
        }
    }

    /// Next log line, or `None` at end of stream (container
    /// stopped, follow ended, channel closed).
    pub async fn next_line(&mut self) -> Option<LogLine> {
        loop {
            if let Some(line) = self.queued.pop_front() {
                return Some(line);
            }
            if self.eof {
                return None;
            }
            match self.stream.read(&mut self.read_buf).await {
                Ok(0) | Err(_) => {
                    self.eof = true;
                    self.queued.extend(self.demuxer.finish());
                }
                Ok(n) => {
                    match &mut self.chunked {
                        Some(decoder) => match decoder.feed(&self.read_buf[..n]) {
                            Ok(decoded) => {
                                if decoder.done {
                                    self.eof = true;
                                }
                                self.queued.extend(self.demuxer.feed(&decoded));
                            }
                            Err(_) => self.eof = true,
                        },
                        None => {
                            // Disjoint fields: feed the read slice
                            // straight to the demuxer, no copy.
                            let (demuxer, queued, read_buf) =
                                (&mut self.demuxer, &mut self.queued, &self.read_buf);
                            queued.extend(demuxer.feed(&read_buf[..n]));
                        }
                    }
                    if self.eof {
                        self.queued.extend(self.demuxer.finish());
                    }
                }
            }
        }
    }
}

/// Daemon events reader (newline-delimited JSON, maybe chunked).
pub struct EventReader {
    stream: BufferedStream,
    chunked: Option<ChunkedDecoder>,
    buffer: LineBuffer,
    read_buf: Box<[u8]>,
    eof: bool,
}

impl EventReader {
    pub(crate) fn new(response: HttpResponse) -> Self {
        let chunked = response.is_chunked().then(ChunkedDecoder::default);
        Self {
            stream: BufferedStream::new(response.stream, response.rest),
            chunked,
            buffer: LineBuffer::default(),
            read_buf: vec![0u8; 8192].into_boxed_slice(),
            eof: false,
        }
    }

    pub async fn next_event(&mut self) -> Option<DaemonEvent> {
        loop {
            if let Some(end) = self.buffer.line_end() {
                let event = parse_event(&self.buffer.buf[self.buffer.pos..end]);
                self.buffer.consume(end);
                if let Some(event) = event {
                    return Some(event);
                }
                continue;
            }
            if self.eof {
                return None;
            }
            match self.stream.read(&mut self.read_buf).await {
                Ok(0) | Err(_) => self.eof = true,
                Ok(n) => match &mut self.chunked {
                    Some(decoder) => match decoder.feed(&self.read_buf[..n]) {
                        Ok(decoded) => {
                            self.buffer.extend(&decoded);
                            if decoder.done {
                                self.eof = true;
                            }
                        }
                        Err(_) => self.eof = true,
                    },
                    None => {
                        let (buffer, read_buf) = (&mut self.buffer, &self.read_buf);
                        buffer.extend(&read_buf[..n]);
                    }
                },
            }
            if self.buffer.pending_len() > MAX_BODY_BYTES {
                self.eof = true;
            }
        }
    }
}

fn parse_event(line: &[u8]) -> Option<DaemonEvent> {
    let value: Value = serde_json::from_slice(line).ok()?;
    let actor = value.get("Actor");
    Some(DaemonEvent {
        kind: value
            .get("Type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        action: value
            .get("Action")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        actor_name: actor
            .and_then(|a| a.get("Attributes"))
            .and_then(|a| a.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        actor_id: actor
            .and_then(|a| a.get("ID"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
    })
}
