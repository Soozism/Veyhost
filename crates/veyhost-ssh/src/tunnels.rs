//! Port-forwarding engine (audit section 3 parity item 1): local,
//! remote and dynamic (SOCKS5) tunnels over an existing
//! authenticated [`SshConnection`], with live traffic counters.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use veyhost_core::{TunnelKind, TunnelRule};

use crate::{Result, SshConnection, SshError};

#[derive(Debug, Default)]
pub struct TunnelStats {
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub connections: AtomicU64,
    pub active: AtomicU64,
}

impl TunnelStats {
    pub fn snapshot(&self) -> (u64, u64, u64, u64) {
        (
            self.bytes_up.load(Ordering::Relaxed),
            self.bytes_down.load(Ordering::Relaxed),
            self.connections.load(Ordering::Relaxed),
            self.active.load(Ordering::Relaxed),
        )
    }
}

/// A running tunnel. Dropping or [`TunnelHandle::stop`] ends it.
pub struct TunnelHandle {
    pub rule_id: veyhost_core::Id,
    pub kind: TunnelKind,
    pub listen: String,
    pub stats: Arc<TunnelStats>,
    task: tokio::task::JoinHandle<()>,
    remote_cleanup: Option<(Arc<SshConnection>, String, u16)>,
}

impl TunnelHandle {
    pub async fn stop(mut self) {
        self.task.abort();
        if let Some((connection, address, port)) = self.remote_cleanup.take() {
            connection.cancel_remote_forward(&address, port).await;
        }
    }
}

impl Drop for TunnelHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn start_tunnel(
    connection: Arc<SshConnection>,
    rule: &TunnelRule,
) -> Result<TunnelHandle> {
    rule.validate()
        .map_err(|e| SshError::Transport(format!("invalid tunnel rule: {e}")))?;
    let stats = Arc::new(TunnelStats::default());
    match rule.kind {
        TunnelKind::Local | TunnelKind::Dynamic => {
            let listener =
                tokio::net::TcpListener::bind((rule.listen_host.as_str(), rule.listen_port))
                    .await
                    .map_err(|e| {
                        SshError::Transport(format!(
                            "cannot listen on {}:{}: {e}",
                            rule.listen_host, rule.listen_port
                        ))
                    })?;
            let listen = listener
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| format!("{}:{}", rule.listen_host, rule.listen_port));
            let kind = rule.kind;
            let destination = (rule.destination_host.clone(), rule.destination_port);
            let task_stats = stats.clone();
            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut local, _peer)) = listener.accept().await else {
                        break;
                    };
                    let connection = connection.clone();
                    let stats = task_stats.clone();
                    let destination = destination.clone();
                    tokio::spawn(async move {
                        stats.connections.fetch_add(1, Ordering::Relaxed);
                        stats.active.fetch_add(1, Ordering::Relaxed);
                        let target = if kind == TunnelKind::Dynamic {
                            // A client that connects and then stalls
                            // must not pin this task forever.
                            tokio::time::timeout(HANDSHAKE_TIMEOUT, socks5_handshake(&mut local))
                                .await
                                .ok()
                                .and_then(|r| r.ok())
                        } else {
                            Some(destination)
                        };
                        let remote = match target {
                            Some((host, port)) => {
                                connection.open_direct_tcpip(&host, port).await.ok()
                            }
                            None => None,
                        };
                        match remote {
                            Some(remote) => {
                                if kind == TunnelKind::Dynamic {
                                    let _ = local
                                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                        .await;
                                }
                                relay(local, remote, &stats).await;
                            }
                            None => {
                                if kind == TunnelKind::Dynamic {
                                    let _ = local
                                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                        .await;
                                }
                            }
                        }
                        stats.active.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            });
            Ok(TunnelHandle {
                rule_id: rule.id,
                kind,
                listen,
                stats,
                task,
                remote_cleanup: None,
            })
        }
        TunnelKind::Remote => {
            let (bound_port, mut channels) = connection
                .request_remote_forward(&rule.listen_host, rule.listen_port)
                .await?;
            let listen = format!("{}:{}", rule.listen_host, bound_port);
            let destination = (rule.destination_host.clone(), rule.destination_port);
            let task_stats = stats.clone();
            let cleanup = (connection.clone(), rule.listen_host.clone(), bound_port);
            let task = tokio::spawn(async move {
                while let Some(channel) = channels.recv().await {
                    let stats = task_stats.clone();
                    let destination = destination.clone();
                    tokio::spawn(async move {
                        stats.connections.fetch_add(1, Ordering::Relaxed);
                        stats.active.fetch_add(1, Ordering::Relaxed);
                        if let Ok(Ok(local)) = tokio::time::timeout(
                            HANDSHAKE_TIMEOUT,
                            tokio::net::TcpStream::connect((destination.0.as_str(), destination.1)),
                        )
                        .await
                        {
                            relay(local, channel.into_stream(), &stats).await;
                        }
                        stats.active.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            });
            Ok(TunnelHandle {
                rule_id: rule.id,
                kind: TunnelKind::Remote,
                listen,
                stats,
                task,
                remote_cleanup: Some(cleanup),
            })
        }
    }
}

async fn relay<A, B>(a: A, b: B, stats: &TunnelStats)
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    let up = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match a_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    stats.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                    if b_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = b_write.shutdown().await;
    };
    let down = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match b_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    stats.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                    if a_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = a_write.shutdown().await;
    };
    tokio::join!(up, down);
}

/// SOCKS5 server handshake (no-auth only; this listener is local).
/// Only CONNECT is supported.
pub async fn socks5_handshake<S>(stream: &mut S) -> std::io::Result<(String, u16)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 {
        return Err(invalid("not SOCKS5"));
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        stream.write_all(&[0x05, 0xFF]).await?;
        return Err(invalid("no acceptable SOCKS5 auth method"));
    }
    stream.write_all(&[0x05, 0x00]).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(invalid("not SOCKS5"));
    }
    if head[1] != 0x01 {
        // BIND / UDP ASSOCIATE: answer with the SOCKS5
        // "command not supported" reply instead of dropping the
        // connection silently, so clients report the real reason.
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(invalid("only SOCKS5 CONNECT is supported"));
    }
    let host = match head[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| invalid("SOCKS5 hostname is not UTF-8"))?
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(invalid("unknown SOCKS5 address type"));
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    let port = u16::from_be_bytes(port);
    if host.is_empty() || port == 0 {
        let _ = stream
            .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(invalid("SOCKS5 target host/port is empty"));
    }
    Ok((host, port))
}

/// Bound on the SOCKS5 handshake and on connecting a remote
/// forward's local destination: long enough for a slow client,
/// short enough that stalled peers cannot accumulate tasks.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn invalid(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn socks5_handshake_parses_domain_target() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move { socks5_handshake(&mut server).await });
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [0x05, 0x00]);
        let mut request = vec![0x05, 0x01, 0x00, 0x03, 11];
        request.extend_from_slice(b"example.com");
        request.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&request).await.unwrap();
        let (host, port) = task.await.unwrap().unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 443);
    }

    #[tokio::test]
    async fn socks5_unsupported_command_gets_error_reply() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move { socks5_handshake(&mut server).await });
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        // UDP ASSOCIATE (0x03) to 127.0.0.1:53.
        client
            .write_all(&[0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1, 0, 53])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x07, "command not supported");
        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn socks5_unknown_address_type_gets_error_reply() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move { socks5_handshake(&mut server).await });
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00, 0x02]).await.unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x08, "address type not supported");
        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn relay_counts_bytes_both_ways() {
        let (a, b) = tokio::io::duplex(1024);
        let (mut a_client, a_tunnel) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let (mut read, mut write) = tokio::io::split(b);
            let _ = tokio::io::copy(&mut read, &mut write).await;
        });
        let stats = Arc::new(TunnelStats::default());
        let relay_stats = stats.clone();
        tokio::spawn(async move { relay(a_tunnel, a, &relay_stats).await });
        a_client.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        a_client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        let (up, down, _, _) = stats.snapshot();
        assert_eq!(up, 5);
        assert_eq!(down, 5);
    }
}
