//! Telnet, Serial and Mosh terminal transports (issue #104).
//!
//! These are plain terminal sessions: they reuse the session
//! event/command surface, so tabs, splits, search, recording and
//! read-only refusal work unchanged, but they carry no SSH
//! connection — Monitor/Files/Docker/ops stay SSH-only and say
//! so. Telnet and Serial are unencrypted by definition; the UI
//! labels them as such. Mosh runs the system `mosh` client in a
//! local PTY (SSH bootstrap + UDP state sync are the client's
//! job; reimplementing SSP is out of scope and the tab says
//! which binary is missing when it is).

use std::io::{Read, Write};

use futures::channel::mpsc;
use uuid::Uuid;

use crate::session::{SessionCmd, SessionEvent, SessionKind, TermSession, runtime};

#[allow(clippy::too_many_arguments)]
fn new_session(
    kind: SessionKind,
    id: u64,
    host_id: Uuid,
    host_name: String,
    address_label: String,
    cols: u32,
    rows: u32,
) -> (TermSession, mpsc::UnboundedReceiver<SessionCmd>) {
    let (cmd_tx, cmd_rx) = mpsc::unbounded::<SessionCmd>();
    let mut session = TermSession::new(
        kind,
        id,
        host_id,
        host_name,
        address_label.clone(),
        cols,
        rows,
        cmd_tx,
    );
    session.push_connect_log(&format!("Connecting to {address_label}..."));
    (session, cmd_rx)
}

/// Telnet over plain TCP with IAC negotiation + NAWS.
#[allow(clippy::too_many_arguments)]
pub fn spawn_telnet_session(
    id: u64,
    host_id: Uuid,
    host_name: String,
    hostname: String,
    port: u16,
    cols: u32,
    rows: u32,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) -> TermSession {
    let address_label = format!("telnet://{hostname}:{port} (unencrypted)");
    let (session, mut cmd_rx) = new_session(
        SessionKind::Telnet,
        id,
        host_id,
        host_name,
        address_label,
        cols,
        rows,
    );
    runtime().spawn(async move {
        use futures::StreamExt as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let stream = match tokio::time::timeout(
            std::time::Duration::from_secs(15),
            tokio::net::TcpStream::connect((hostname.as_str(), port)),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                let _ = event_tx.unbounded_send(SessionEvent::Failed {
                    id,
                    message: format!("Telnet connect to {hostname}:{port} failed: {e}"),
                });
                return;
            }
            Err(_) => {
                let _ = event_tx.unbounded_send(SessionEvent::Failed {
                    id,
                    message: format!("Telnet connect to {hostname}:{port} timed out."),
                });
                return;
            }
        };
        let _ = stream.set_nodelay(true);
        let (mut reader, mut writer) = stream.into_split();
        let mut filter = veyhost_terminal::telnet::TelnetFilter::new();
        filter.set_window_size(cols, rows);
        let _ = event_tx.unbounded_send(SessionEvent::Connected { id });
        let mut buf = vec![0u8; 64 * 1024];
        let reason = loop {
            tokio::select! {
                read = reader.read(&mut buf) => match read {
                    Ok(0) => break Some("Telnet server closed the connection.".to_string()),
                    Ok(n) => {
                        let out = filter.feed(&buf[..n]);
                        if !out.replies.is_empty()
                            && writer.write_all(&out.replies).await.is_err()
                        {
                            break Some("Telnet connection lost.".to_string());
                        }
                        if !out.data.is_empty()
                            && event_tx
                                .unbounded_send(SessionEvent::Output { id, bytes: out.data })
                                .is_err()
                        {
                            break None;
                        }
                    }
                    Err(e) => break Some(format!("Telnet connection lost: {e}")),
                },
                cmd = cmd_rx.next() => match cmd {
                    Some(SessionCmd::Input(bytes)) => {
                        // No IAC byte (the overwhelmingly common
                        // case): write the input as-is instead of
                        // allocating an escaped copy per keystroke.
                        let write_failed = if bytes.contains(&0xff) {
                            let escaped = veyhost_terminal::telnet::telnet_escape(&bytes);
                            writer.write_all(&escaped).await.is_err()
                        } else {
                            writer.write_all(&bytes).await.is_err()
                        };
                        if write_failed {
                            break Some("Telnet connection lost.".to_string());
                        }
                    }
                    Some(SessionCmd::Resize(cols, rows)) => {
                        if let Some(naws) = filter.set_window_size(cols, rows) {
                            let _ = writer.write_all(&naws).await;
                        }
                    }
                    Some(SessionCmd::Close) | None => break None,
                    Some(_) => {}
                },
            }
        };
        if let Some(reason) = reason {
            let _ = event_tx.unbounded_send(SessionEvent::Closed {
                id,
                reason: Some(reason),
            });
        }
    });
    session
}

/// Serial console: device opened 8N1 at the configured baud.
#[allow(clippy::too_many_arguments)]
pub fn spawn_serial_session(
    id: u64,
    host_id: Uuid,
    host_name: String,
    device: String,
    baud: u32,
    cols: u32,
    rows: u32,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) -> TermSession {
    let address_label = format!("serial {device} · {baud} 8N1");
    let (session, mut cmd_rx) = new_session(
        SessionKind::Serial,
        id,
        host_id,
        host_name,
        address_label,
        cols,
        rows,
    );
    runtime().spawn(async move {
        use futures::StreamExt as _;

        let (mut reader, mut writer) = match veyhost_terminal::serial::open_serial(&device, baud) {
            Ok(pair) => pair,
            Err(message) => {
                let _ = event_tx.unbounded_send(SessionEvent::Failed { id, message });
                return;
            }
        };
        let _ = event_tx.unbounded_send(SessionEvent::Connected { id });
        let (output_tx, mut output_rx) = mpsc::unbounded::<Vec<u8>>();
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if output_tx.unbounded_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let reason = loop {
            tokio::select! {
                output = output_rx.next() => match output {
                    Some(bytes) => {
                        if event_tx
                            .unbounded_send(SessionEvent::Output { id, bytes })
                            .is_err()
                        {
                            break None;
                        }
                    }
                    None => break Some("Serial device closed.".to_string()),
                },
                cmd = cmd_rx.next() => match cmd {
                    Some(SessionCmd::Input(bytes)) => {
                        if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
                            break Some("Serial device closed.".to_string());
                        }
                    }
                    Some(SessionCmd::Close) | None => break None,
                    Some(_) => {}
                },
            }
        };
        if let Some(reason) = reason {
            let _ = event_tx.unbounded_send(SessionEvent::Closed {
                id,
                reason: Some(reason),
            });
        }
    });
    session
}

/// Mosh via the system `mosh` client in a local PTY. The client
/// does its own SSH bootstrap (system ssh config/agent; vault
/// identities are not passed) and UDP state sync/roaming.
#[allow(clippy::too_many_arguments)]
pub fn spawn_mosh_session(
    id: u64,
    host_id: Uuid,
    host_name: String,
    username: String,
    hostname: String,
    port: u16,
    cols: u32,
    rows: u32,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) -> TermSession {
    let target = if username.trim().is_empty() {
        hostname.clone()
    } else {
        format!("{username}@{hostname}")
    };
    let address_label = format!("mosh {target}");
    let (session, mut cmd_rx) = new_session(
        SessionKind::Mosh,
        id,
        host_id,
        host_name,
        address_label,
        cols,
        rows,
    );
    runtime().spawn(async move {
        use futures::StreamExt as _;

        let program = if cfg!(windows) { "mosh.exe" } else { "mosh" };
        let ssh = format!("ssh -p {port}");
        let mut pty = match veyhost_terminal::local::spawn_local_command(
            program,
            &["--ssh", &ssh, &target],
            "Mosh",
            cols,
            rows,
        ) {
            Ok(pty) => pty,
            Err(_) => {
                let _ = event_tx.unbounded_send(SessionEvent::Failed {
                    id,
                    message: format!(
                        "Mosh needs the `mosh` client installed and on PATH \
                         (and mosh-server on {hostname}). Install Mosh, or \
                         switch this host back to SSH."
                    ),
                });
                return;
            }
        };
        let _ = event_tx.unbounded_send(SessionEvent::Connected { id });
        let (output_tx, mut output_rx) = mpsc::unbounded::<Vec<u8>>();
        let mut reader = std::mem::replace(
            &mut pty.reader,
            Box::new(std::io::empty()) as Box<dyn Read + Send>,
        );
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if output_tx.unbounded_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let mut writer = std::mem::replace(
            &mut pty.writer,
            Box::new(std::io::sink()) as Box<dyn Write + Send>,
        );
        let reason = loop {
            tokio::select! {
                output = output_rx.next() => match output {
                    Some(bytes) => {
                        if event_tx
                            .unbounded_send(SessionEvent::Output { id, bytes })
                            .is_err()
                        {
                            break None;
                        }
                    }
                    None => break Some("Mosh session ended.".to_string()),
                },
                cmd = cmd_rx.next() => match cmd {
                    Some(SessionCmd::Input(bytes)) => {
                        if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
                            break Some("Mosh session ended.".to_string());
                        }
                    }
                    Some(SessionCmd::Resize(cols, rows)) => pty.resize(cols, rows),
                    Some(SessionCmd::Close) | None => break None,
                    Some(_) => {}
                },
            }
        };
        pty.kill();
        if let Some(reason) = reason {
            let _ = event_tx.unbounded_send(SessionEvent::Closed {
                id,
                reason: Some(reason),
            });
        }
    });
    session
}

/// Ad-hoc Telnet quick-connect (issue #31 dialog): no vault host
/// record, so the session carries the nil host id.
pub fn spawn_telnet_session_adhoc(
    id: u64,
    host: String,
    port: u16,
    cols: u32,
    rows: u32,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) -> TermSession {
    let name = format!("Telnet {host}");
    spawn_telnet_session(id, Uuid::nil(), name, host, port, cols, rows, event_tx)
}

/// Ad-hoc serial quick-connect (issue #31 dialog).
pub fn spawn_serial_session_adhoc(
    id: u64,
    device: String,
    baud: u32,
    cols: u32,
    rows: u32,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) -> TermSession {
    let name = format!("Serial {device}");
    spawn_serial_session(id, Uuid::nil(), name, device, baud, cols, rows, event_tx)
}

/// Ad-hoc Mosh quick-connect (issue #31): `target` may be
/// `user@host` or a bare host.
pub fn spawn_mosh_session_adhoc(
    id: u64,
    target: String,
    ssh_port: u16,
    cols: u32,
    rows: u32,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) -> TermSession {
    let (username, hostname) = match target.rsplit_once('@') {
        Some((user, host)) if !user.is_empty() && !host.is_empty() => {
            (user.to_string(), host.to_string())
        }
        _ => (String::new(), target.clone()),
    };
    let name = format!("Mosh {target}");
    spawn_mosh_session(
        id,
        Uuid::nil(),
        name,
        username,
        hostname,
        ssh_port,
        cols,
        rows,
        event_tx,
    )
}
