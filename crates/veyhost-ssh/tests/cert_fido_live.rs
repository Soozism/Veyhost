//! Issue #3 live proofs: OpenSSH certificate auth, FIDO2 security-key
//! signing, and ssh-agent auth.
//!
//! - Certificate: a real OpenSSH `sshd` (when present) trusting only a
//!   test CA (`TrustedUserCAKeys`, `AuthorizedKeysFile none`) — the
//!   plain key is refused, the CA-signed certificate logs in and runs
//!   a command; expired / wrong-principal certificates are refused
//!   locally with the specific reason before any auth attempt.
//! - FIDO2: no authenticator exists on this machine, so a fake
//!   ssh-agent signs the exact PROTOCOL.u2f payload an authenticator
//!   would (`SHA256(application) || flags || counter ||
//!   SHA256(auth-data)`) and the in-process russh server verifies the
//!   `sk-ssh-ed25519@openssh.com` signature. Everything except the
//!   physical device + touch is exercised; the UI labels it
//!   hardware-pending until a real key is used.
//! - Agent: a real `ssh-agent` + `ssh-add` (when present) signs for
//!   `SshAuth::Agent` against the in-process server.

// Unix-only: fake ssh-agent over a Unix socket, real sshd/ssh-agent.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use russh::server::{Auth, Config as ServerConfig, Handler as ServerHandler, Msg, Session};
use russh::{Channel, ChannelId};
use sha2::{Digest, Sha256};
use ssh_key::private::{Ed25519Keypair, KeypairData, SkEd25519};
use ssh_key::public::{Ed25519PublicKey, SkEd25519 as SkEd25519Public};
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use veyhost_ssh::{ConnectParams, SshAuth, SshConnection, SshError, TrustAllKeys};
use zeroize::Zeroizing;

fn params(port: u16, username: &str, auth: SshAuth) -> ConnectParams {
    ConnectParams {
        hostname: "127.0.0.1".into(),
        port,
        username: username.into(),
        auth,
        previously_trusted: None,
        keepalive_secs: None,
        connect_timeout: Duration::from_secs(5),
        auth_timeout: Duration::from_secs(15),
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "veyhost-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// ---------- in-process russh server accepting one public key ----------

struct KeyServer {
    authorized_fingerprint: String,
}

impl ServerHandler for KeyServer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if key.public_key.fingerprint(HashAlg::Sha256).to_string() == self.authorized_fingerprint {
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

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(
            channel,
            format!("exec:{}\n", String::from_utf8_lossy(data)).into_bytes(),
        )?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

async fn start_key_server(authorized: &PublicKey) -> u16 {
    let host_key = PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[3u8; 32])),
        "host",
    )
    .unwrap();
    let mut config = ServerConfig::default();
    config.keys.push(host_key);
    config.auth_rejection_time = Duration::from_millis(10);
    config.auth_rejection_time_initial = Some(Duration::from_millis(10));
    let config = Arc::new(config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let authorized_fingerprint = authorized.fingerprint(HashAlg::Sha256).to_string();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let config = config.clone();
            let handler = KeyServer {
                authorized_fingerprint: authorized_fingerprint.clone(),
            };
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    port
}

// ---------- FIDO2: fake agent signing the PROTOCOL.u2f payload ----------

fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
}

fn read_ssh_string(buf: &[u8], offset: &mut usize) -> Vec<u8> {
    let len = u32::from_be_bytes(buf[*offset..*offset + 4].try_into().unwrap()) as usize;
    *offset += 4;
    let bytes = buf[*offset..*offset + len].to_vec();
    *offset += len;
    bytes
}

/// Serve one fake-agent connection: answer sign requests for the sk
/// key by producing the authenticator signature blob. Returns the
/// socket path; the task ends when the client disconnects.
fn start_fake_fido_agent(dir: &Path, signing_seed: [u8; 32]) -> PathBuf {
    let path = dir.join("fake-agent.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::UnixListener::from_std(listener).unwrap();
    tokio::spawn(async move {
        let signing = ed25519_dalek::SigningKey::from_bytes(&signing_seed);
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let signing = signing.clone();
            tokio::spawn(async move {
                loop {
                    let mut len_buf = [0u8; 4];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut frame = vec![0u8; len];
                    if stream.read_exact(&mut frame).await.is_err() {
                        return;
                    }
                    let reply: Vec<u8> = match frame.first() {
                        // SSH_AGENTC_REQUEST_IDENTITIES → answer with none.
                        Some(11) => {
                            let mut r = vec![12u8];
                            r.extend(0u32.to_be_bytes());
                            r
                        }
                        // SSH_AGENTC_SIGN_REQUEST: string key, string data, u32 flags.
                        Some(13) => {
                            let mut offset = 1;
                            let _key_blob = read_ssh_string(&frame, &mut offset);
                            let data = read_ssh_string(&frame, &mut offset);
                            // PROTOCOL.u2f signed payload.
                            let flags = 0x01u8; // user presence (touch)
                            let counter = 7u32;
                            let mut payload = Vec::new();
                            payload.extend(Sha256::digest(b"ssh:"));
                            payload.push(flags);
                            payload.extend(counter.to_be_bytes());
                            payload.extend(Sha256::digest(&data));
                            use ed25519_dalek::Signer as _;
                            let signature = signing.sign(&payload).to_bytes();
                            let mut blob = Vec::new();
                            ssh_string(&mut blob, b"sk-ssh-ed25519@openssh.com");
                            ssh_string(&mut blob, &signature);
                            blob.push(flags);
                            blob.extend(counter.to_be_bytes());
                            let mut r = vec![14u8]; // SSH_AGENT_SIGN_RESPONSE
                            ssh_string(&mut r, &blob);
                            r
                        }
                        _ => vec![5u8], // SSH_AGENT_FAILURE
                    };
                    let mut out = (reply.len() as u32).to_be_bytes().to_vec();
                    out.extend(reply);
                    if stream.write_all(&out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    path
}

#[tokio::test]
async fn security_key_signs_through_agent_and_missing_agent_is_honest() {
    let seed = [11u8; 32];
    let keypair = Ed25519Keypair::from_seed(&seed);
    let sk_public = SkEd25519Public::new(Ed25519PublicKey(*keypair.public.as_ref()), "ssh:");
    let sk = SkEd25519::new(sk_public, 0x01, vec![9u8; 32]).unwrap();
    let sk_key = PrivateKey::new(KeypairData::SkEd25519(sk), "fixture-sk").unwrap();
    let sk_pem = sk_key.to_openssh(LineEnding::LF).unwrap().to_string();
    let authorized = sk_key.public_key().clone();
    assert_eq!(
        authorized.algorithm().to_string(),
        "sk-ssh-ed25519@openssh.com"
    );
    let port = start_key_server(&authorized).await;
    let dir = temp_dir("fido");
    let socket = start_fake_fido_agent(&dir, seed);

    // Full path: handle file in the identity → agent sign request →
    // sk signature verified by the server → exec works.
    let conn = SshConnection::connect(
        params(
            port,
            "deploy",
            SshAuth::SecurityKey {
                key_pem: Zeroizing::new(sk_pem.clone()),
                passphrase: None,
                certificate: None,
                agent_socket: Some(socket.to_string_lossy().into_owned()),
            },
        ),
        Arc::new(TrustAllKeys),
    )
    .await
    .expect("security-key auth through fake agent");
    let out = conn.exec("whoami").await.unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "exec:whoami\n");
    conn.disconnect().await.ok();

    // No agent reachable: specific error, never a generic auth failure.
    let err = SshConnection::connect(
        params(
            port,
            "deploy",
            SshAuth::SecurityKey {
                key_pem: Zeroizing::new(sk_pem),
                passphrase: None,
                certificate: None,
                agent_socket: Some(dir.join("nope.sock").to_string_lossy().into_owned()),
            },
        ),
        Arc::new(TrustAllKeys),
    )
    .await
    .err()
    .expect("missing agent must fail");
    assert!(
        matches!(err, SshError::SecurityKeyUnavailable(_)),
        "expected SecurityKeyUnavailable, got {err:?}"
    );
    assert!(err.user_message().contains("ssh-add"));
    std::fs::remove_dir_all(&dir).ok();
}

// ---------- real ssh-agent ----------

#[tokio::test]
async fn agent_auth_with_real_ssh_agent() {
    if Command::new("ssh-agent").arg("-h").output().is_err() {
        eprintln!("skipping: ssh-agent not present");
        return;
    }
    let dir = temp_dir("agent");
    let key = PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[21u8; 32])),
        "agent-fixture",
    )
    .unwrap();
    let key_path = dir.join("id_ed25519");
    std::fs::write(&key_path, key.to_openssh(LineEnding::LF).unwrap().as_str()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let socket = dir.join("agent.sock");
    let mut agent: Child = Command::new("ssh-agent")
        .args(["-D", "-a"])
        .arg(&socket)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Wait for the socket, then load the key.
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let added = Command::new("ssh-add")
        .arg(&key_path)
        .env("SSH_AUTH_SOCK", &socket)
        .output()
        .unwrap();
    assert!(added.status.success(), "ssh-add: {:?}", added);

    let port = start_key_server(key.public_key()).await;
    let conn = SshConnection::connect(
        params(
            port,
            "deploy",
            SshAuth::Agent {
                agent_socket: Some(socket.to_string_lossy().into_owned()),
                key_fingerprint: None,
            },
        ),
        Arc::new(TrustAllKeys),
    )
    .await
    .expect("agent auth");
    let out = conn.exec("id").await.unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "exec:id\n");
    conn.disconnect().await.ok();
    agent.kill().ok();
    agent.wait().ok();
    std::fs::remove_dir_all(&dir).ok();
}

// ---------- real OpenSSH sshd + CA certificate ----------

fn run(cmd: &mut Command) {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{cmd:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn openssh_certificate_auth_live() {
    let sshd = ["/usr/sbin/sshd", "/usr/bin/sshd"]
        .iter()
        .find(|p| Path::new(p).exists());
    let Some(sshd) = sshd else {
        eprintln!("skipping: sshd not present");
        return;
    };
    if Command::new("ssh-keygen").arg("--help").output().is_err() {
        eprintln!("skipping: ssh-keygen not present");
        return;
    }
    // sshd refuses to start without its privilege-separation dir
    // (root-owned, not group/world-writable).
    if std::fs::create_dir_all("/run/sshd").is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions("/run/sshd", std::fs::Permissions::from_mode(0o755));
        }
    }
    let user = String::from_utf8_lossy(&Command::new("id").arg("-un").output().unwrap().stdout)
        .trim()
        .to_string();
    let dir = temp_dir("cert-sshd");
    let keygen = |name: &str| {
        run(Command::new("ssh-keygen").args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            dir.join(name).to_str().unwrap(),
        ]));
    };
    keygen("ca");
    keygen("host");
    keygen("user");
    let sign = |cert_name: &str, principals: &str, validity: &str| {
        // ssh-keygen writes <key>-cert.pub next to the public key;
        // copy the key first so each certificate keeps its own file.
        std::fs::copy(dir.join("user.pub"), dir.join(format!("{cert_name}.pub"))).unwrap();
        run(Command::new("ssh-keygen").args([
            "-q",
            "-s",
            dir.join("ca").to_str().unwrap(),
            "-I",
            cert_name,
            "-n",
            principals,
            "-z",
            "7",
            "-V",
            validity,
            dir.join(format!("{cert_name}.pub")).to_str().unwrap(),
        ]));
        std::fs::read_to_string(dir.join(format!("{cert_name}-cert.pub"))).unwrap()
    };
    let cert = sign("good", &user, "-5m:+52w");
    let wrong_principal = sign("wrong", "someone-else", "-5m:+52w");
    let expired = sign("expired", &user, "20200101000000:20210101000000");
    let user_pem = std::fs::read_to_string(dir.join("user")).unwrap();

    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let config = format!(
        "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nTrustedUserCAKeys {}\n\
         AuthorizedKeysFile none\nPubkeyAuthentication yes\nPasswordAuthentication no\n\
         KbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n\
         UsePAM no\nStrictModes no\nPidFile {}\nLogLevel VERBOSE\n",
        dir.join("host").display(),
        dir.join("ca.pub").display(),
        dir.join("sshd.pid").display(),
    );
    std::fs::write(dir.join("sshd_config"), config).unwrap();
    let mut server = Command::new(sshd)
        .args(["-D", "-f"])
        .arg(dir.join("sshd_config"))
        .arg("-E")
        .arg(dir.join("sshd.log"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Wait until sshd accepts TCP.
    let mut up = false;
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        up,
        "sshd did not start: {}",
        std::fs::read_to_string(dir.join("sshd.log")).unwrap_or_default()
    );

    // CA-signed certificate logs in and runs a command.
    let conn = SshConnection::connect(
        params(
            port,
            &user,
            SshAuth::Certificate {
                key_pem: Zeroizing::new(user_pem.clone()),
                certificate: cert,
                passphrase: None,
            },
        ),
        Arc::new(TrustAllKeys),
    )
    .await
    .expect("certificate auth against OpenSSH");
    let out = conn.exec("echo cert-ok").await.unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "cert-ok");
    conn.disconnect().await.ok();

    // The same key without its certificate is refused: the server
    // trusts only the CA (AuthorizedKeysFile none).
    let err = SshConnection::connect(
        params(
            port,
            &user,
            SshAuth::PrivateKey {
                key_pem: Zeroizing::new(user_pem.clone()),
                passphrase: None,
            },
        ),
        Arc::new(TrustAllKeys),
    )
    .await
    .err()
    .expect("plain key must be refused");
    assert!(matches!(err, SshError::AuthFailed { .. }), "got {err:?}");

    // Wrong principal and expired certificates fail locally with the
    // specific reason.
    for (certificate, needle) in [(wrong_principal, "principals"), (expired, "expired")] {
        let err = SshConnection::connect(
            params(
                port,
                &user,
                SshAuth::Certificate {
                    key_pem: Zeroizing::new(user_pem.clone()),
                    certificate,
                    passphrase: None,
                },
            ),
            Arc::new(TrustAllKeys),
        )
        .await
        .err()
        .expect("bad certificate must fail");
        assert!(
            matches!(&err, SshError::Certificate(detail) if detail.contains(needle)),
            "expected Certificate(..{needle}..), got {err:?}"
        );
    }

    server.kill().ok();
    server.wait().ok();
    std::fs::remove_dir_all(&dir).ok();
}
