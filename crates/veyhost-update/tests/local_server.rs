//! End-to-end proof against a real local HTTP server: signed
//! manifest check → artifact download → SHA-256 verify → staged
//! apply replacing a fake "installed" binary. Also proves a
//! tampered artifact and a wrongly-signed manifest are refused.
//! This is the same code path a self-hosted HTTPS manifest uses;
//! only the transport differs (loopback HTTP is allowed for tests).

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::Arc;

use veyhost_update::{
    Artifact, ArtifactKind, CheckOutcome, Manifest, SignedManifest, apply_replace_exe, check,
    download, generate_signing_key, sha256_hex,
};

/// Minimal static file server on an ephemeral loopback port.
fn serve(files: Vec<(String, Vec<u8>)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let files = Arc::new(files);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
            let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(10)));
            let files = Arc::clone(&files);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]);
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                if path == "/redirect-evil" {
                    let _ = stream.write_all(
                        b"HTTP/1.1 302 Found\r\nlocation: http://example.com/manifest.json\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    );
                    return;
                }
                if path == "/redirect-ok" {
                    let _ = stream.write_all(
                        b"HTTP/1.1 302 Found\r\nlocation: /manifest.json\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    );
                    return;
                }
                match files.iter().find(|(p, _)| *p == path) {
                    Some((_, body)) => {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(body);
                    }
                    None => {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        );
                    }
                }
            });
        }
    });
    format!("http://{addr}")
}

fn manifest_for(base: &str, artifact_body: &[u8], version: &str) -> Manifest {
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        "linux-x86_64".to_string(),
        Artifact {
            url: format!("{base}/veyhost-{version}"),
            sha256: sha256_hex(artifact_body),
            size: artifact_body.len() as u64,
            kind: ArtifactKind::Binary,
            file_name: format!("veyhost-{version}"),
        },
    );
    Manifest {
        format: veyhost_update::MANIFEST_FORMAT.into(),
        schema: veyhost_update::MANIFEST_SCHEMA,
        version: version.into(),
        channel: "stable".into(),
        released_at: veyhost_update::format_rfc3339_utc(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64,
        ),
        notes_url: None,
        artifacts,
    }
}

#[tokio::test]
async fn full_update_flow_against_local_server() {
    let key = generate_signing_key();
    let new_binary = b"#!/bin/sh\necho veyhost 0.2.0\n".to_vec();
    // The manifest embeds the server URL, so start the server with
    // a placeholder, then rebuild: two-phase via a fixed port is
    // flaky, so instead serve through a shared slot.
    type Files = Vec<(String, Vec<u8>)>;
    let slot: Arc<std::sync::Mutex<Files>> = Arc::default();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    {
        let slot = Arc::clone(&slot);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(10)));
                let slot = Arc::clone(&slot);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let files = slot.lock().unwrap().clone();
                    if path == "/redirect-evil" {
                        let _ = stream.write_all(
                        b"HTTP/1.1 302 Found\r\nlocation: http://example.com/manifest.json\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    );
                        return;
                    }
                    if path == "/redirect-ok" {
                        let _ = stream.write_all(
                        b"HTTP/1.1 302 Found\r\nlocation: /manifest.json\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    );
                        return;
                    }
                    match files.iter().find(|(p, _)| *p == path) {
                        Some((_, body)) => {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(head.as_bytes());
                            let _ = stream.write_all(body);
                        }
                        None => {
                            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                        }
                    }
                });
            }
        });
    }

    let signed = SignedManifest::sign(manifest_for(&base, &new_binary, "0.2.0"), &key);
    *slot.lock().unwrap() = vec![
        (
            "/manifest.json".into(),
            serde_json::to_vec(&signed).unwrap(),
        ),
        ("/veyhost-0.2.0".into(), new_binary.clone()),
    ];

    // Check: 0.1.0 → 0.2.0 available.
    let outcome = check(
        &format!("{base}/manifest.json"),
        "stable",
        "0.1.0",
        "linux-x86_64",
        None,
        &key.verifying_key(),
        None,
    )
    .await
    .unwrap();
    let CheckOutcome::Available(update) = outcome else {
        panic!("expected an available update");
    };
    assert_eq!(update.version, "0.2.0");

    // Already current: no update offered.
    let outcome = check(
        &format!("{base}/manifest.json"),
        "stable",
        "0.2.0",
        "linux-x86_64",
        None,
        &key.verifying_key(),
        None,
    )
    .await
    .unwrap();
    assert!(matches!(outcome, CheckOutcome::UpToDate { .. }));

    // Wrong channel and wrong key are refused.
    assert!(
        check(
            &format!("{base}/manifest.json"),
            "beta",
            "0.1.0",
            "linux-x86_64",
            None,
            &key.verifying_key(),
            None,
        )
        .await
        .is_err()
    );
    let other = generate_signing_key();
    assert!(
        check(
            &format!("{base}/manifest.json"),
            "stable",
            "0.1.0",
            "linux-x86_64",
            None,
            &other.verifying_key(),
            None,
        )
        .await
        .is_err()
    );

    // Download + verify + apply over a fake installed binary.
    let dir = std::env::temp_dir().join(format!("veyhost-update-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("veyhost");
    std::fs::write(&exe, b"old 0.1.0 binary").unwrap();
    let mut progress = Vec::new();
    let staged = download(&update.artifact, &dir.join("staging"), |done, total| {
        progress.push((done, total));
    })
    .await
    .unwrap();
    assert_eq!(std::fs::read(&staged).unwrap(), new_binary);
    assert_eq!(progress.last().unwrap().0, new_binary.len() as u64);
    apply_replace_exe(&staged, &exe, &update.artifact).unwrap();
    // Issue #62: swapping the staged bytes after verification is
    // refused at apply time.
    std::fs::write(&staged, b"#!/bin/sh\necho evil\n").unwrap();
    assert!(apply_replace_exe(&staged, &exe, &update.artifact).is_err());
    assert_eq!(std::fs::read(&exe).unwrap(), new_binary);
    assert_eq!(std::fs::read(&exe).unwrap(), new_binary);
    assert_eq!(
        std::fs::read(dir.join("veyhost.old")).unwrap(),
        b"old 0.1.0 binary"
    );

    // Tampered artifact bytes (same length, wrong hash) are refused
    // and leave no staged file behind.
    let mut tampered = new_binary.clone();
    tampered[0] ^= 0xff;
    slot.lock().unwrap()[1].1 = tampered;
    let staging = dir.join("staging2");
    let err = download(&update.artifact, &staging, |_, _| {}).await;
    assert!(err.is_err(), "tampered artifact must be refused");
    assert!(!staging.join("veyhost-0.2.0").exists());
    assert!(!staging.join("veyhost-0.2.0.part").exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn unsigned_or_missing_manifest_is_refused() {
    let key = generate_signing_key();
    let base = serve(vec![(
        "/manifest.json".into(),
        br#"{"manifest":{},"signature":"AAAA"}"#.to_vec(),
    )]);
    assert!(
        check(
            &format!("{base}/manifest.json"),
            "stable",
            "0.1.0",
            "linux-x86_64",
            None,
            &key.verifying_key(),
            None,
        )
        .await
        .is_err()
    );
    assert!(
        check(
            &format!("{base}/missing.json"),
            "stable",
            "0.1.0",
            "linux-x86_64",
            None,
            &key.verifying_key(),
            None,
        )
        .await
        .is_err()
    );
    // Plain HTTP to a non-loopback host never even connects.
    assert!(
        check(
            "http://updates.example.com/manifest.json",
            "stable",
            "0.1.0",
            "linux-x86_64",
            None,
            &key.verifying_key(),
            None,
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn redirect_to_plain_http_is_refused() {
    // Issue #62: an HTTPS (here loopback) manifest URL must not
    // be redirectable onto plain HTTP; a same-policy redirect
    // still works.
    let key = generate_signing_key();
    let body = b"binary".to_vec();
    // Placeholder base; manifest artifact URL is not fetched here.
    let manifest = manifest_for("http://127.0.0.1:1", &body, "0.2.0");
    let signed = SignedManifest::sign(manifest, &key);
    let base = serve(vec![(
        "/manifest.json".into(),
        serde_json::to_vec(&signed).unwrap(),
    )]);
    let err = check(
        &format!("{base}/redirect-evil"),
        "stable",
        "0.1.0",
        "linux-x86_64",
        None,
        &key.verifying_key(),
        None,
    )
    .await;
    assert!(err.is_err(), "redirect to plain HTTP must be refused");
    let outcome = check(
        &format!("{base}/redirect-ok"),
        "stable",
        "0.1.0",
        "linux-x86_64",
        None,
        &key.verifying_key(),
        None,
    )
    .await
    .unwrap();
    assert!(matches!(outcome, CheckOutcome::Available(_)));
}
