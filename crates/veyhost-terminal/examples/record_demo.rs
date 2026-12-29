//! Live check: spawn the local shell in a PTY, record its output
//! as an asciinema cast, write the `.cast` file and parse it back.
//!
//! Usage: `cargo run -p veyhost-terminal --example record_demo -- <out.cast>`
//! Throwaway verification aid (Stage 4); the app records through
//! the same `CastRecorder` from its session events.

use std::io::{Read as _, Write as _};
use std::time::{Duration, Instant};

use veyhost_terminal::cast::{Cast, CastHeader, CastPlayer, CastRecorder};
use veyhost_terminal::local::spawn_local_shell;

fn main() {
    let out = std::env::args()
        .nth(1)
        .expect("usage: record_demo <out.cast>");
    let mut pty = spawn_local_shell(80, 24).expect("spawn local shell");
    let mut header = CastHeader::new(80, 24);
    header.title = Some(format!("Local terminal — {}", pty.shell_name));
    header.timestamp = Some(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
    );
    let mut recorder = CastRecorder::new(header);
    let started = Instant::now();
    // Drive the shell like a user: two commands, then exit. Input
    // is deliberately not recorded (output-only recording).
    let commands: &[&[u8]] = if cfg!(windows) {
        &[b"echo cast-demo-42\r\n", b"exit\r\n"]
    } else {
        &[
            b"echo cast-demo-$((6*7))\n",
            b"uname -s\n",
            b"stty size\n",
            b"exit\n",
        ]
    };
    // Reader thread + channel so each command can pace the cast
    // like a human typing (a 5ms cast replays as a flash).
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let mut reader = std::mem::replace(
        &mut pty.reader,
        Box::new(std::io::empty()) as Box<dyn std::io::Read + Send>,
    );
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    for command in commands {
        pty.writer.write_all(command).expect("write command");
        let deadline = Instant::now() + Duration::from_millis(700);
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            match rx.recv_timeout(remaining) {
                Ok(bytes) => {
                    recorder.record_output(started.elapsed().as_secs_f64(), &bytes);
                }
                Err(_) => break,
            }
        }
    }
    while let Ok(bytes) = rx.recv_timeout(Duration::from_millis(300)) {
        recorder.record_output(started.elapsed().as_secs_f64(), &bytes);
    }
    pty.kill();
    let cast = recorder.finish();
    let text = cast.to_cast_string();
    std::fs::write(&out, &text).expect("write cast");
    let parsed = Cast::parse(&text).expect("parse cast back");
    assert_eq!(parsed.events.len(), cast.events.len());
    let mut player = CastPlayer::new(parsed);
    player.seek(player.duration());
    let screen: String = player
        .term()
        .snapshot()
        .rows
        .iter()
        .map(|row| row.iter().map(|c| c.ch).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        screen.contains("cast-demo-42"),
        "replayed screen must show the command output:\n{screen}"
    );
    println!(
        "recorded {} events ({:.2}s) to {out}; replay verified",
        cast.events.len(),
        cast.duration()
    );
}
