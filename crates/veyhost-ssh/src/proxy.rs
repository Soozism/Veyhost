//! SOCKS5 and HTTP CONNECT proxy handshakes (issue #80).
//!
//! A host record's proxy used to be modelled, preserved through
//! edits and sync — and then silently ignored at connect time, so
//! a user who configured a proxy connected *directly* without any
//! warning. That is the worst failure mode for a proxy (the whole
//! point is usually that direct traffic must not happen), so this
//! module is fail-closed by construction: [`connect_via_proxy`]
//! either returns a stream tunnelled through the configured proxy
//! or an error. There is no direct-connection fallback anywhere.
//!
//! The target hostname is sent to the proxy unresolved (SOCKS5
//! domain form / CONNECT authority), so local DNS never leaks the
//! destination either. Credentials come from the encrypted vault
//! record and are only ever sent to the proxy itself.

use std::net::IpAddr;
use std::time::Duration;

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use veyhost_core::Proxy;

/// Cap on HTTP CONNECT response headers. A proxy that streams
/// more than this before the blank line is broken or hostile;
/// reading unbounded headers would let it OOM the client.
const MAX_CONNECT_HEADERS: usize = 16 * 1024;

/// Dial `proxy`, perform its handshake for `target_host:target_port`,
/// and return the tunnelled stream. Every failure is an error
/// string naming the stage — never a silent direct connection.
pub async fn connect_via_proxy(
    proxy: &Proxy,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    proxy.validate().map_err(|e| e.to_string())?;
    let (proxy_host, proxy_port, _, _) = proxy.endpoint();
    let mut stream = dial(proxy_host, proxy_port, timeout).await.map_err(|e| {
        format!(
            "could not reach {} proxy {proxy_host}:{proxy_port}: {e}",
            proxy.kind_label()
        )
    })?;
    proxy_handshake(&mut stream, proxy, target_host, target_port, timeout).await?;
    Ok(stream)
}

/// Run the proxy handshake over an already-connected stream
/// (issue #4): the stream may be a direct TCP socket or a
/// `direct-tcpip` channel through a jump host, which is how a
/// host that sets both a jump host and a proxy connects —
/// jump tunnel to the proxy, proxy tunnel to the target, SSH
/// over both. Fail-closed exactly like [`connect_via_proxy`]:
/// any failure is an error, never a bypass.
pub async fn proxy_handshake<S>(
    stream: &mut S,
    proxy: &Proxy,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    proxy.validate().map_err(|e| e.to_string())?;
    let (proxy_host, proxy_port, _, _) = proxy.endpoint();
    let handshake = async {
        match proxy {
            Proxy::Socks5 { .. } => socks5_handshake(stream, proxy, target_host, target_port).await,
            Proxy::HttpConnect { .. } => {
                http_connect_handshake(stream, proxy, target_host, target_port).await
            }
        }
    };
    match tokio::time::timeout(timeout, handshake).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(format!(
            "{} proxy {proxy_host}:{proxy_port} refused the tunnel to {target_host}:{target_port}: {e}",
            proxy.kind_label()
        )),
        Err(_) => Err(format!(
            "{} proxy {proxy_host}:{proxy_port} timed out during the handshake",
            proxy.kind_label()
        )),
    }
}

async fn dial(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("could not resolve proxy host {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("could not resolve proxy host {host}: no addresses"));
    }
    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(e.to_string()),
            Err(_) => return Err("connection timed out".into()),
        }
    }
    Err(last_err.unwrap_or_else(|| "no address to connect to".into()))
}

async fn socks5_handshake<S>(
    stream: &mut S,
    proxy: &Proxy,
    target_host: &str,
    target_port: u16,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (_, _, username, password) = proxy.endpoint();
    // Greeting: version 5, offer no-auth and (when credentials are
    // configured) username/password. Offering only no-auth when we
    // have credentials would let a proxy strip authentication.
    let mut greeting = vec![0x05];
    if username.is_some() {
        greeting.extend_from_slice(&[2, 0x00, 0x02]);
    } else {
        greeting.extend_from_slice(&[1, 0x00]);
    }
    stream
        .write_all(&greeting)
        .await
        .map_err(|e| format!("sending SOCKS5 greeting: {e}"))?;
    let mut reply = [0u8; 2];
    stream
        .read_exact(&mut reply)
        .await
        .map_err(|e| format!("reading SOCKS5 greeting reply: {e}"))?;
    if reply[0] != 0x05 {
        return Err(format!("not a SOCKS5 proxy (version byte {})", reply[0]));
    }
    match reply[1] {
        0x00 => {}
        0x02 => {
            let (Some(user), Some(pass)) = (username, password) else {
                return Err(
                    "proxy requires username/password authentication but none is configured".into(),
                );
            };
            // RFC 1929 sub-negotiation.
            let mut auth = vec![0x01, user.len() as u8];
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            stream
                .write_all(&auth)
                .await
                .map_err(|e| format!("sending SOCKS5 credentials: {e}"))?;
            let mut auth_reply = [0u8; 2];
            stream
                .read_exact(&mut auth_reply)
                .await
                .map_err(|e| format!("reading SOCKS5 auth reply: {e}"))?;
            if auth_reply[1] != 0x00 {
                return Err("proxy rejected the configured username/password".into());
            }
        }
        0xff => return Err("proxy accepted none of the offered authentication methods".into()),
        other => {
            return Err(format!(
                "proxy selected unsupported auth method {other:#04x}"
            ));
        }
    }

    // CONNECT request. IP literals go in binary form; hostnames go
    // as a domain so the proxy resolves them (no local DNS leak).
    let mut request = vec![0x05, 0x01, 0x00];
    match target_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(0x01);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(0x04);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            if target_host.len() > 255 {
                return Err("target hostname is too long for SOCKS5".into());
            }
            request.push(0x03);
            request.push(target_host.len() as u8);
            request.extend_from_slice(target_host.as_bytes());
        }
    }
    request.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&request)
        .await
        .map_err(|e| format!("sending SOCKS5 CONNECT: {e}"))?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| format!("reading SOCKS5 CONNECT reply: {e}"))?;
    if head[0] != 0x05 {
        return Err(format!("malformed SOCKS5 reply (version byte {})", head[0]));
    }
    if head[1] != 0x00 {
        return Err(format!(
            "SOCKS5 CONNECT failed: {}",
            socks5_reply_meaning(head[1])
        ));
    }
    // Consume the bound address exactly; leaving bytes unread would
    // corrupt the SSH banner that follows.
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| format!("reading SOCKS5 bound address: {e}"))?;
            len[0] as usize
        }
        other => {
            return Err(format!(
                "SOCKS5 reply has unknown address type {other:#04x}"
            ));
        }
    };
    let mut bound = vec![0u8; addr_len + 2];
    stream
        .read_exact(&mut bound)
        .await
        .map_err(|e| format!("reading SOCKS5 bound address: {e}"))?;
    Ok(())
}

fn socks5_reply_meaning(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused by the target",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown SOCKS5 error",
    }
}

async fn http_connect_handshake<S>(
    stream: &mut S,
    proxy: &Proxy,
    target_host: &str,
    target_port: u16,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (_, _, username, password) = proxy.endpoint();
    // Authority form: bracket IPv6 literals.
    let authority = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let (Some(user), Some(pass)) = (username, password) {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("sending HTTP CONNECT: {e}"))?;

    // Read byte-by-byte up to the header terminator: buffering a
    // chunk could swallow the first SSH banner bytes, which cannot
    // be pushed back into a TcpStream.
    let mut headers = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        stream
            .read_exact(&mut byte)
            .await
            .map_err(|e| format!("reading HTTP CONNECT response: {e}"))?;
        headers.push(byte[0]);
        if headers.len() > MAX_CONNECT_HEADERS {
            return Err("proxy sent oversized CONNECT response headers".into());
        }
        if headers.ends_with(b"\r\n\r\n") || headers.ends_with(b"\n\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&headers);
    let status_line = text.lines().next().unwrap_or_default();
    let status: Option<u16> = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok());
    match status {
        Some(200) => Ok(()),
        Some(407) => Err(
            "proxy requires authentication (407); check the configured proxy username/password"
                .into(),
        ),
        Some(code) => Err(format!("HTTP CONNECT failed with status {code}")),
        None => Err(format!("malformed HTTP CONNECT response: {status_line:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn socks5(user: Option<&str>, pass: Option<&str>, port: u16) -> Proxy {
        Proxy::Socks5 {
            host: "127.0.0.1".into(),
            port,
            username: user.map(str::to_string),
            password: pass.map(str::to_string),
        }
    }

    fn http(user: Option<&str>, pass: Option<&str>, port: u16) -> Proxy {
        Proxy::HttpConnect {
            host: "127.0.0.1".into(),
            port,
            username: user.map(str::to_string),
            password: pass.map(str::to_string),
        }
    }

    /// Spawn a one-connection fake proxy running `script` on the
    /// accepted socket; returns its port.
    async fn fake_proxy<F, Fut>(script: F) -> u16
    where
        F: FnOnce(TcpStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            script(stream).await;
        });
        port
    }

    #[tokio::test]
    async fn socks5_no_auth_domain_connect_and_banner_preserved() {
        let port = fake_proxy(|mut s| async move {
            let mut greeting = [0u8; 3];
            s.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 1, 0x00]);
            s.write_all(&[0x05, 0x00]).await.unwrap();
            // CONNECT example.com:22 in domain form.
            let mut head = [0u8; 5];
            s.read_exact(&mut head).await.unwrap();
            assert_eq!(head, [0x05, 0x01, 0x00, 0x03, 11]);
            let mut rest = [0u8; 13];
            s.read_exact(&mut rest).await.unwrap();
            assert_eq!(&rest[..11], b"example.com");
            assert_eq!(&rest[11..], &22u16.to_be_bytes());
            // Bound address 127.0.0.1:1080, then the SSH banner.
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38])
                .await
                .unwrap();
            s.write_all(b"SSH-2.0-fake\r\n").await.unwrap();
        })
        .await;
        let mut stream = connect_via_proxy(
            &socks5(None, None, port),
            "example.com",
            22,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let mut banner = [0u8; 14];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-fake\r\n");
    }

    #[tokio::test]
    async fn socks5_userpass_accepted_and_rejected() {
        for (status, should_pass) in [(0x00u8, true), (0x01, false)] {
            let port = fake_proxy(move |mut s| async move {
                let mut greeting = [0u8; 4];
                s.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [0x05, 2, 0x00, 0x02]);
                s.write_all(&[0x05, 0x02]).await.unwrap();
                let mut auth = [0u8; 9];
                s.read_exact(&mut auth).await.unwrap();
                assert_eq!(&auth, b"\x01\x04user\x02pw");
                s.write_all(&[0x01, status]).await.unwrap();
                if status == 0 {
                    let mut req = [0u8; 10];
                    s.read_exact(&mut req).await.unwrap();
                    s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 22])
                        .await
                        .unwrap();
                }
            })
            .await;
            let result = connect_via_proxy(
                &socks5(Some("user"), Some("pw"), port),
                "10.0.0.9",
                22,
                Duration::from_secs(5),
            )
            .await;
            assert_eq!(result.is_ok(), should_pass, "{result:?}");
            if !should_pass {
                assert!(result.unwrap_err().contains("rejected"));
            }
        }
    }

    #[tokio::test]
    async fn socks5_refusal_and_truncation_fail_closed() {
        // CONNECT reply: host unreachable.
        let port = fake_proxy(|mut s| async move {
            let mut greeting = [0u8; 3];
            s.read_exact(&mut greeting).await.unwrap();
            s.write_all(&[0x05, 0x00]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            s.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        })
        .await;
        let err = connect_via_proxy(
            &socks5(None, None, port),
            "10.0.0.9",
            22,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(err.contains("host unreachable"), "{err}");

        // Proxy hangs up mid-greeting: error, never a direct dial.
        let port = fake_proxy(|mut s| async move {
            let mut greeting = [0u8; 3];
            let _ = s.read_exact(&mut greeting).await;
            s.write_all(&[0x05]).await.unwrap();
        })
        .await;
        assert!(
            connect_via_proxy(
                &socks5(None, None, port),
                "example.com",
                22,
                Duration::from_secs(5)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn http_connect_with_basic_auth_and_banner_preserved() {
        let port = fake_proxy(|mut s| async move {
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            let request = String::from_utf8(request).unwrap();
            assert!(
                request.starts_with("CONNECT example.com:2222 HTTP/1.1\r\n"),
                "{request}"
            );
            // base64("user:pw")
            assert!(
                request.contains("Proxy-Authorization: Basic dXNlcjpwdw==\r\n"),
                "{request}"
            );
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nSSH-2.0-fake\r\n")
                .await
                .unwrap();
        })
        .await;
        let mut stream = connect_via_proxy(
            &http(Some("user"), Some("pw"), port),
            "example.com",
            2222,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let mut banner = [0u8; 14];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-fake\r\n");
    }

    #[tokio::test]
    async fn http_connect_407_and_oversized_headers_fail_closed() {
        let port = fake_proxy(|mut s| async move {
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            s.write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n",
            )
            .await
            .unwrap();
        })
        .await;
        let err = connect_via_proxy(
            &http(None, None, port),
            "example.com",
            22,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(err.contains("407"), "{err}");

        let port = fake_proxy(|mut s| async move {
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            let huge = format!(
                "HTTP/1.1 200 OK\r\nX-Pad: {}\r\n\r\n",
                "a".repeat(64 * 1024)
            );
            let _ = s.write_all(huge.as_bytes()).await;
        })
        .await;
        let err = connect_via_proxy(
            &http(None, None, port),
            "example.com",
            22,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(err.contains("oversized"), "{err}");
    }

    #[tokio::test]
    async fn handshake_runs_over_a_non_tcp_stream() {
        // Issue #4: inside a jump tunnel the proxy stream is an
        // SSH channel, not a TcpStream. A duplex pair stands in
        // for that channel: the handshake must work unchanged
        // and leave the following banner bytes untouched.
        let (mut client, mut server) = tokio::io::duplex(4096);
        let proxy_side = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            server.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 1, 0x00]);
            server.write_all(&[0x05, 0x00]).await.unwrap();
            let mut req = [0u8; 10];
            server.read_exact(&mut req).await.unwrap();
            server
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 22])
                .await
                .unwrap();
            server.write_all(b"SSH-2.0-fake\r\n").await.unwrap();
            server
        });
        proxy_handshake(
            &mut client,
            &socks5(None, None, 1080),
            "10.0.0.9",
            22,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let mut banner = [0u8; 14];
        client.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-fake\r\n");
        let _ = proxy_side.await.unwrap();
    }

    #[tokio::test]
    async fn unreachable_proxy_is_an_error_not_a_direct_connection() {
        // Port 1 on loopback refuses; the target would be reachable
        // in principle, but the proxy path must fail closed.
        let err = connect_via_proxy(
            &socks5(None, None, 1),
            "example.com",
            22,
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert!(err.contains("could not reach SOCKS5 proxy"), "{err}");
    }
}
