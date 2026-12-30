//! Live SSH integration tests against a real (in-process russh) SSH
//! server on loopback. No external network: the server binds 127.0.0.1:0
//! and implements password + public-key auth, PTY shell with echo,
//! exec, window-change and direct-tcpip (for the jump-host test).
//!
//! These prove the client layer end to end: handshake, TOFU decisions,
//! auth (password, key, passphrase-protected key), PTY data flow and
//! resize, error classification, and ProxyJump-style tunnelling. The
//! app is additionally verified against OpenSSH sshd manually
//! (docs/design.md, Stage B).

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::RngCore as _;
use russh::server::{Auth, Config as ServerConfig, Handler as ServerHandler, Msg, Session};
use russh::{Channel, ChannelId, Pty};
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{HashAlg, LineEnding, PrivateKey};
use veyhost_ssh::{
    ConnectParams, ExecEvent, HostKeyPrompt, HostKeyVerifier, PinnedFingerprint, PtyEvent, SshAuth,
    SshConnection, SshError, TrustAllKeys,
};
use zeroize::Zeroizing;

const USER: &str = "deploy";
const PASSWORD: &str = "correct-horse-battery";

struct WorkspaceRng;
impl rand_core::TryRng for WorkspaceRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(rand::rng().next_u32())
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(rand::rng().next_u64())
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        rand::rng().fill_bytes(dst);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for WorkspaceRng {}

fn key_from_seed(seed_byte: u8, comment: &str) -> PrivateKey {
    let keypair = Ed25519Keypair::from_seed(&[seed_byte; 32]);
    PrivateKey::new(KeypairData::Ed25519(keypair), comment).unwrap()
}

fn fingerprint(key: &PrivateKey) -> String {
    key.public_key().fingerprint(HashAlg::Sha256).to_string()
}

/// Shared observations from the test server.
#[derive(Default)]
struct Observed {
    window_changes: Vec<(u32, u32)>,
    pty_terms: Vec<String>,
    env_requests: Vec<(String, String)>,
    agent_requests: usize,
}

struct TestServer {
    authorized_fingerprint: String,
    observed: Arc<Mutex<Observed>>,
    line: Vec<u8>,
    /// Channels with a shell; tunnel (direct-tcpip) channel data must
    /// not be echoed by the line discipline.
    shell_channels: std::collections::HashSet<ChannelId>,
    /// Channels running the streaming exec test double (`stream` /
    /// `collector`): stdin is echoed / samples are streamed until EOF.
    stream_channels: std::collections::HashSet<ChannelId>,
}

impl ServerHandler for TestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == USER && password == PASSWORD {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let fp = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        if user == USER && fp == self.authorized_fingerprint {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Real forwarding, like a jump host: dial the target and splice.
        let target = format!("{host_to_connect}:{port_to_connect}");
        match tokio::net::TcpStream::connect(&target).await {
            Ok(mut tcp) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
                });
            }
            Err(_) => {
                reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            }
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.observed
            .lock()
            .unwrap()
            .pty_terms
            .push(term.to_string());
        session.channel_success(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.observed
            .lock()
            .unwrap()
            .env_requests
            .push((variable_name.to_string(), variable_value.to_string()));
        // Like OpenSSH AcceptEnv: only VEYHOST_TEST_* is allowed.
        if variable_name.starts_with("VEYHOST_TEST_") {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn agent_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.observed.lock().unwrap().agent_requests += 1;
        session.channel_success(channel)?;
        Ok(true)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shell_channels.insert(channel);
        session.channel_success(channel)?;
        session.data(
            channel,
            "veyhost-test-server ready\r\ndeploy@test:~$ "
                .as_bytes()
                .to_vec(),
        )?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let command = String::from_utf8_lossy(data).to_string();
        if command == "stream" || command == "collector" {
            // Streaming exec double: stays open, echoes stdin (stream)
            // or emits collector JSON lines (collector) until the
            // client half-closes with EOF.
            self.stream_channels.insert(channel);
            if command == "collector" {
                for line in [COLLECTOR_LINE_A, COLLECTOR_LINE_B] {
                    session.data(channel, format!("{line}\n").into_bytes())?;
                }
            }
            return Ok(());
        }
        session.data(channel, format!("exec:{command}\n").into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.stream_channels.remove(&channel) {
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.observed
            .lock()
            .unwrap()
            .window_changes
            .push((col_width, row_height));
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.stream_channels.contains(&channel) {
            let text = String::from_utf8_lossy(data);
            session.data(channel, format!("stream:{text}").into_bytes())?;
            return Ok(());
        }
        if !self.shell_channels.contains(&channel) {
            return Ok(());
        }
        // Minimal line discipline: echo input; on Enter, answer.
        for &byte in data {
            if byte == b'\r' || byte == b'\n' {
                let line = String::from_utf8_lossy(&self.line).trim().to_string();
                self.line.clear();
                let reply = if line == "uname -a" {
                    "\r\nLinux veyhost-test 6.8.0 x86_64 GNU/Linux\r\ndeploy@test:~$ ".to_string()
                } else if line == "exit" {
                    session.data(channel, "\r\nlogout\r\n".as_bytes().to_vec())?;
                    session.exit_status_request(channel, 0)?;
                    session.eof(channel)?;
                    session.close(channel)?;
                    return Ok(());
                } else {
                    format!("\r\nyou typed: {line}\r\ndeploy@test:~$ ")
                };
                session.data(channel, reply.into_bytes())?;
            } else {
                self.line.push(byte);
                session.data(channel, vec![byte])?;
            }
        }
        Ok(())
    }
}

/// Start a test server; returns (port, host-key fingerprint, observed).
async fn start_server(
    host_seed: u8,
    authorized: &PrivateKey,
) -> (u16, String, Arc<Mutex<Observed>>) {
    let host_key = key_from_seed(host_seed, "host");
    let host_fp = fingerprint(&host_key);
    let mut config = ServerConfig::default();
    config.keys.push(host_key);
    config.auth_rejection_time = Duration::from_millis(10);
    config.auth_rejection_time_initial = Some(Duration::from_millis(10));
    let config = Arc::new(config);
    let observed = Arc::new(Mutex::new(Observed::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let authorized_fingerprint = fingerprint(authorized);
    let observed_task = observed.clone();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let config = config.clone();
            let handler = TestServer {
                authorized_fingerprint: authorized_fingerprint.clone(),
                observed: observed_task.clone(),
                line: Vec::new(),
                shell_channels: std::collections::HashSet::new(),
                stream_channels: std::collections::HashSet::new(),
            };
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    (port, host_fp, observed)
}

fn params(port: u16, auth: SshAuth) -> ConnectParams {
    let mut params = ConnectParams::new("127.0.0.1", port, USER, auth);
    params.keepalive_secs = Some(30);
    params.connect_timeout = Duration::from_secs(5);
    params.auth_timeout = Duration::from_secs(10);
    params
}

fn password_auth() -> SshAuth {
    SshAuth::Password(Zeroizing::new(PASSWORD.to_string()))
}

async fn read_until(pty: &mut veyhost_ssh::PtySession, needle: &str) -> String {
    let mut buf = String::new();
    let deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            event = pty.next_event() => match event {
                Some(PtyEvent::Data(data)) => {
                    buf.push_str(&String::from_utf8_lossy(&data));
                    if buf.contains(needle) {
                        return buf;
                    }
                }
                Some(PtyEvent::ExitStatus(code)) => {
                    buf.push_str(&format!("[exit {code}]"));
                    return buf;
                }
                Some(PtyEvent::Closed) | None => return buf,
            },
            _ = &mut deadline => panic!("timed out waiting for {needle:?}; got {buf:?}"),
        }
    }
}

#[tokio::test]
async fn password_auth_pty_echo_resize_and_exit() {
    let client_key = key_from_seed(7, "client");
    let (port, host_fp, observed) = start_server(1, &client_key).await;

    let conn = SshConnection::connect(
        params(port, password_auth()),
        Arc::new(PinnedFingerprint(host_fp)),
    )
    .await
    .expect("password connect");

    let mut pty = conn.open_pty(100, 30).await.expect("open pty");
    let banner = read_until(&mut pty, "deploy@test:~$ ").await;
    assert!(banner.contains("veyhost-test-server ready"));

    pty.write(b"uname -a\r").await.unwrap();
    let out = read_until(&mut pty, "Linux veyhost-test").await;
    assert!(out.contains("x86_64"));

    pty.resize(132, 43).await.unwrap();
    pty.write(b"hello\r").await.unwrap();
    let out = read_until(&mut pty, "you typed: hello").await;
    assert!(out.contains("you typed: hello"));

    // Resize reached the server; PTY term was xterm-256color.
    tokio::time::sleep(Duration::from_millis(100)).await;
    {
        let observed = observed.lock().unwrap();
        assert_eq!(observed.pty_terms, vec!["xterm-256color".to_string()]);
        assert!(observed.window_changes.contains(&(132, 43)));
    }

    pty.write(b"exit\r").await.unwrap();
    let out = read_until(&mut pty, "logout").await;
    assert!(out.contains("logout"));
    conn.disconnect().await.unwrap();
}

#[tokio::test]
async fn startup_command_environment_and_agent_forwarding_are_applied() {
    // Issue #80: host-record startup command, environment and
    // agent forwarding used to be silently ignored.
    let client_key = key_from_seed(7, "client");
    let (port, host_fp, observed) = start_server(11, &client_key).await;
    let mut connect_params = params(port, password_auth());
    connect_params.startup_command = Some(Zeroizing::new("uname -a".into()));
    connect_params.environment = vec![(
        "VEYHOST_TEST_MODE".into(),
        Zeroizing::new("adversarial".into()),
    )];
    connect_params.agent_forwarding = true;
    let conn = SshConnection::connect(connect_params, Arc::new(PinnedFingerprint(host_fp.clone())))
        .await
        .expect("connect");
    let mut pty = conn.open_pty(80, 24).await.expect("open pty");
    // The startup command ran in the shell without any typing.
    let out = read_until(&mut pty, "Linux veyhost-test").await;
    assert!(out.contains("x86_64"), "{out}");
    {
        let observed = observed.lock().unwrap();
        assert_eq!(
            observed.env_requests,
            vec![("VEYHOST_TEST_MODE".to_string(), "adversarial".to_string())]
        );
        assert_eq!(observed.agent_requests, 1);
    }
    conn.disconnect().await.unwrap();

    // An environment variable the server refuses (AcceptEnv) is
    // an honest error naming the variable, not a silent drop.
    let mut connect_params = params(port, password_auth());
    connect_params.environment = vec![("LD_PRELOAD".into(), Zeroizing::new("/tmp/evil.so".into()))];
    let conn = SshConnection::connect(connect_params, Arc::new(PinnedFingerprint(host_fp)))
        .await
        .expect("connect");
    let err = match conn.open_pty(80, 24).await {
        Ok(_) => panic!("refused env var must fail the shell open"),
        Err(e) => e,
    };
    assert!(err.user_message().contains("LD_PRELOAD"), "{err}");
    conn.disconnect().await.unwrap();
}

#[tokio::test]
async fn key_auth_and_passphrase_key_auth() {
    let client_key = key_from_seed(7, "client");
    let (port, _host_fp, _observed) = start_server(2, &client_key).await;

    // Plain key.
    let pem = client_key.to_openssh(LineEnding::LF).unwrap().to_string();
    let conn = SshConnection::connect(
        params(
            port,
            SshAuth::PrivateKey {
                key_pem: Zeroizing::new(pem),
                passphrase: None,
            },
        ),
        Arc::new(TrustAllKeys),
    )
    .await
    .expect("key connect");
    let out = conn.exec("whoami").await.unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "exec:whoami\n");
    assert_eq!(out.exit_status, 0);
    // Issue #60: output beyond the cap is an error, never an
    // unbounded collect.
    let err = match conn
        .exec_with_limits("whoami", 4, std::time::Duration::from_secs(10))
        .await
    {
        Ok(_) => panic!("oversized exec output must be refused"),
        Err(e) => e,
    };
    assert!(
        matches!(err, veyhost_ssh::SshError::ExecOutputTooLarge { limit: 4 }),
        "{err:?}"
    );
    conn.disconnect().await.unwrap();

    // Passphrase-protected key, passphrase from the vault.
    let encrypted = key_from_seed(7, "client")
        .encrypt(&mut WorkspaceRng, "key-passphrase")
        .unwrap();
    let pem = encrypted.to_openssh(LineEnding::LF).unwrap().to_string();
    let conn = SshConnection::connect(
        params(
            port,
            SshAuth::PrivateKey {
                key_pem: Zeroizing::new(pem.clone()),
                passphrase: Some(Zeroizing::new("key-passphrase".to_string())),
            },
        ),
        Arc::new(TrustAllKeys),
    )
    .await
    .expect("passphrase key connect");
    conn.disconnect().await.unwrap();

    // Wrong passphrase: invalid key, classified before auth.
    let err = SshConnection::connect(
        params(
            port,
            SshAuth::PrivateKey {
                key_pem: Zeroizing::new(pem),
                passphrase: Some(Zeroizing::new("wrong".to_string())),
            },
        ),
        Arc::new(TrustAllKeys),
    )
    .await
    .err()
    .expect("wrong passphrase must fail");
    assert!(matches!(err, SshError::InvalidKey(_)), "got {err:?}");
}

#[tokio::test]
async fn wrong_password_is_auth_failed() {
    let client_key = key_from_seed(7, "client");
    let (port, _fp, _obs) = start_server(3, &client_key).await;
    let err = SshConnection::connect(
        params(
            port,
            SshAuth::Password(Zeroizing::new("not-the-password".to_string())),
        ),
        Arc::new(TrustAllKeys),
    )
    .await
    .err()
    .expect("wrong password must fail");
    assert!(matches!(err, SshError::AuthFailed { .. }), "got {err:?}");
    assert!(err.user_message().contains("Authentication failed"));
}

/// Verifier that records the prompt and answers with a fixed decision,
/// after a delay longer than the handshake budget would allow if the
/// timeout did not pause for the user.
struct SlowDecider {
    accept: bool,
    seen: Arc<Mutex<Option<HostKeyPrompt>>>,
}

impl HostKeyVerifier for SlowDecider {
    fn verify(&self, prompt: HostKeyPrompt) -> Pin<Box<dyn Future<Output = bool> + Send>> {
        *self.seen.lock().unwrap() = Some(prompt);
        let accept = self.accept;
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            accept
        })
    }
}

#[tokio::test]
async fn tofu_prompt_accept_reject_and_changed_key() {
    let client_key = key_from_seed(7, "client");
    let (port, host_fp, _obs) = start_server(4, &client_key).await;

    // Accept after a slow decision (timeout must pause for the prompt).
    let seen = Arc::new(Mutex::new(None));
    let mut p = params(port, password_auth());
    p.connect_timeout = Duration::from_millis(400);
    let conn = SshConnection::connect(
        p,
        Arc::new(SlowDecider {
            accept: true,
            seen: seen.clone(),
        }),
    )
    .await
    .expect("slow TOFU accept");
    conn.disconnect().await.unwrap();
    let prompt = seen.lock().unwrap().clone().expect("prompt shown");
    assert_eq!(prompt.fingerprint_sha256, host_fp);
    assert_eq!(prompt.key_type, "ssh-ed25519");
    assert!(!prompt.is_changed());

    // Reject: classified as rejected, carrying the prompt.
    let err = SshConnection::connect(
        params(port, password_auth()),
        Arc::new(SlowDecider {
            accept: false,
            seen: Arc::new(Mutex::new(None)),
        }),
    )
    .await
    .err()
    .expect("reject must fail");
    assert!(matches!(err, SshError::HostKeyRejected(_)), "got {err:?}");

    // Changed key: pinned fingerprint differs from the presented one.
    let mut p = params(port, password_auth());
    p.previously_trusted = Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
    let err = SshConnection::connect(
        p,
        Arc::new(SlowDecider {
            accept: false,
            seen: Arc::new(Mutex::new(None)),
        }),
    )
    .await
    .err()
    .expect("changed key must fail");
    match err {
        SshError::HostKeyChanged {
            prompt,
            expected_fingerprint,
        } => {
            assert_eq!(prompt.fingerprint_sha256, host_fp);
            assert!(expected_fingerprint.starts_with("SHA256:AAAA"));
        }
        other => panic!("expected HostKeyChanged, got {other:?}"),
    }
}

#[tokio::test]
async fn connection_refused_and_silent_server_timeout() {
    // Refused: bind then drop to get a closed loopback port.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = listener.local_addr().unwrap().port();
    drop(listener);
    let err = SshConnection::connect(params(closed_port, password_auth()), Arc::new(TrustAllKeys))
        .await
        .err()
        .expect("refused must fail");
    assert!(
        matches!(err, SshError::ConnectionRefused { .. }),
        "got {err:?}"
    );

    // Silent server: accepts TCP, never speaks SSH -> handshake timeout.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    let mut p = params(silent_port, password_auth());
    p.connect_timeout = Duration::from_millis(500);
    let err = SshConnection::connect(p, Arc::new(TrustAllKeys))
        .await
        .err()
        .expect("silent server must time out");
    assert!(matches!(err, SshError::Timeout { .. }), "got {err:?}");
}

#[tokio::test]
async fn jump_host_tunnels_to_target() {
    let client_key = key_from_seed(7, "client");
    let (jump_port, _jfp, _jobs) = start_server(5, &client_key).await;
    let (target_port, target_fp, _tobs) = start_server(6, &client_key).await;

    let jump = SshConnection::connect(params(jump_port, password_auth()), Arc::new(TrustAllKeys))
        .await
        .expect("jump connect");
    let conn = SshConnection::connect_via_jump(
        jump,
        params(target_port, password_auth()),
        Arc::new(PinnedFingerprint(target_fp)),
    )
    .await
    .expect("target via jump");
    let mut pty = conn.open_pty(80, 24).await.expect("pty via jump");
    let banner = read_until(&mut pty, "veyhost-test-server ready").await;
    assert!(banner.contains("ready"));
    pty.write(b"uname -a\r").await.unwrap();
    let out = read_until(&mut pty, "Linux veyhost-test").await;
    assert!(out.contains("Linux"));
    conn.disconnect().await.unwrap();
}

/// Two valid collector v1 samples (second has hotter counters), as the
/// real script would stream them. Parsed with veyhost-monitor below.
const COLLECTOR_LINE_A: &str = r#"{"v":1,"hz":100,"uptime":1000.0,"load":[0.5,0.4,0.3,1,100],"cpu":[[100,0,100,800,0,0,0,0],[50,0,50,400,0,0,0,0]],"mem":[8192000,1024000,4096000,0,1024000,0,0],"net":[["eth0",1000000,100,0,500000,50,0]],"disk":[["sda",10,1000,5,500,100]],"fs":[["/dev/sda1",104857600,52428800,52428800,"/"]],"temp":[],"freq_khz":null,"host":["test","6.8.0","Test Linux","Test CPU"],"procs":[[1,0,0,"root","S",10,10,1,8000,"/sbin/init"]]}"#;
const COLLECTOR_LINE_B: &str = r#"{"v":1,"hz":100,"uptime":1002.0,"load":[0.6,0.4,0.3,2,101],"cpu":[[150,0,100,950,0,0,0,0],[75,0,50,475,0,0,0,0]],"mem":[8192000,1024000,4096000,0,1024000,0,0],"net":[["eth0",3000000,200,0,1500000,100,0]],"disk":[["sda",20,3000,10,1500,300]],"fs":[["/dev/sda1",104857600,52428800,52428800,"/"]],"temp":[],"freq_khz":null,"host":["test","6.8.0","Test Linux","Test CPU"],"procs":[[1,0,0,"root","S",30,10,1,8000,"/sbin/init"]]}"#;

async fn read_exec_until(exec: &mut veyhost_ssh::ExecSession, needle: &str) -> String {
    let mut buf = String::new();
    let deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            event = exec.next_event() => match event {
                Some(ExecEvent::Data(data)) => {
                    buf.push_str(&String::from_utf8_lossy(&data));
                    if buf.contains(needle) {
                        return buf;
                    }
                }
                Some(ExecEvent::ExitStatus(code)) => {
                    buf.push_str(&format!("[exit {code}]"));
                    return buf;
                }
                Some(ExecEvent::Closed) | None => return buf,
                Some(ExecEvent::Stderr(_)) | Some(ExecEvent::Eof) => {}
            },
            _ = &mut deadline => panic!("timed out waiting for {needle:?}; got {buf:?}"),
        }
    }
}

/// Stage C core: the monitoring collector runs on a separate exec
/// channel over the *same* connection as the terminal. PTY and exec
/// must multiplex without disturbing each other, stdin delivery +
/// EOF must work, and streamed collector lines must parse and derive.
#[tokio::test]
async fn exec_channel_streams_alongside_pty_on_one_connection() {
    let client_key = key_from_seed(7, "client");
    let (port, host_fp, _observed) = start_server(1, &client_key).await;
    let verifier = Arc::new(PinnedFingerprint(host_fp));
    let conn = SshConnection::connect(params(port, password_auth()), verifier)
        .await
        .unwrap();

    let mut pty = conn.open_pty(80, 24).await.unwrap();
    read_until(&mut pty, "ready").await;

    // Streaming exec with stdin, beside the live PTY.
    let mut exec = conn.open_exec("stream").await.unwrap();
    exec.write(b"hello collector\n").await.unwrap();
    let echoed = read_exec_until(&mut exec, "stream:hello collector").await;
    assert!(echoed.contains("stream:hello collector"), "got {echoed:?}");

    // The terminal still works while the exec channel is open.
    pty.write(b"uname -a\r").await.unwrap();
    let out = read_until(&mut pty, "Linux veyhost-test").await;
    assert!(out.contains("Linux veyhost-test"), "got {out:?}");

    // Half-close: server sees EOF, reports exit status, closes.
    exec.eof().await.unwrap();
    let tail = read_exec_until(&mut exec, "[exit 0]").await;
    assert!(tail.contains("[exit 0]"), "got {tail:?}");
    exec.close().await.unwrap();

    // Collector stream: JSON lines parse and derive real rates.
    let mut collector = conn.open_exec("collector").await.unwrap();
    collector
        .write(b"# script bytes would go here\n")
        .await
        .unwrap();
    collector.eof().await.unwrap();
    let mut buf = String::new();
    loop {
        match collector.next_event().await {
            Some(ExecEvent::Data(data)) => buf.push_str(&String::from_utf8_lossy(&data)),
            Some(ExecEvent::Closed) | None => break,
            _ => {}
        }
    }
    let lines: Vec<&str> = buf.lines().filter(|l| l.starts_with('{')).collect();
    assert_eq!(lines.len(), 2, "collector lines in {buf:?}");
    let first = veyhost_monitor::parse_sample_line(lines[0]).unwrap();
    let second = veyhost_monitor::parse_sample_line(lines[1]).unwrap();
    let snap = veyhost_monitor::derive(Some(&first), &second, Duration::from_secs(2));
    // +50 busy of +200 ticks = 25% CPU; eth0 rx +2 MB over 2 s.
    assert!((snap.cpu_percent.unwrap() - 25.0).abs() < 0.001);
    assert!((snap.net_rx_bytes_per_s.unwrap() - 1_000_000.0).abs() < 0.001);
    assert_eq!(snap.processes.len(), 1);

    // Terminal survives exec channel teardown too.
    pty.write(b"exit\r").await.unwrap();
    read_until(&mut pty, "logout").await;
    conn.disconnect().await.unwrap();
}
