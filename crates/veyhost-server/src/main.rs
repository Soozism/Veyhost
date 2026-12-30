//! Veyhost sync server binary.
//!
//! Configuration via environment:
//! - `VEYHOST_BIND` — listen address, default `127.0.0.1:8787`
//! - `VEYHOST_DATABASE_URL` — database selection (issue #84):
//!   `postgres://user:password@host:5432/dbname` (add
//!   `?sslmode=require` for TLS to a hosted PostgreSQL, or
//!   `?sslmode=disable` on a private network such as the compose
//!   stack), `sqlite:///path/to/server.db`, or a libpq-style
//!   `host=… dbname=… user=…` string. `DATABASE_URL` is accepted
//!   as a fallback spelling. Unset means SQLite at `VEYHOST_DB`.
//! - `VEYHOST_DB` — SQLite path when no database URL is set,
//!   default `veyhost-server.db`.
//! - `VEYHOST_DB_POOL_SIZE` — PostgreSQL pool size, default 4
//!   (1–16); SQLite always uses one connection.
//! - `VEYHOST_TLS_CERT` + `VEYHOST_TLS_KEY` — PEM certificate chain
//!   and private key; when both are set the server terminates TLS
//!   itself (rustls). Setting only one is a startup error, never a
//!   silent downgrade to plain HTTP. Without them, put a reverse
//!   proxy (Caddy/nginx) in front for anything beyond localhost:
//!   records are end-to-end encrypted either way, but account
//!   passwords and bearer tokens need TLS on untrusted networks.
//! - `VEYHOST_ALLOW_REGISTRATION` — `0`/`false` closes registration
//!   (private self-hosted installs); default open.
//! - `VEYHOST_RP_ID` + `VEYHOST_RP_ORIGIN` — WebAuthn relying party
//!   for passkey login (issue #3), e.g. `sync.example.com` and
//!   `https://sync.example.com`. Unset derives both from the Host
//!   header (fine behind a Host-preserving proxy and on localhost).
//!   Passkeys need HTTPS (or localhost); password login always works.
//!
//! The server is zero-knowledge (see `lib.rs`): it stores ciphertext
//! envelopes and the Argon2id-wrapped vault key only, and logs no
//! credentials, tokens or record contents. The database URL is
//! never logged (it embeds the PostgreSQL password).

use std::net::SocketAddr;
use std::path::PathBuf;

use veyhost_server::{DatabaseConfig, open_database, router};

#[tokio::main]
async fn main() {
    let bind = std::env::var("VEYHOST_BIND").unwrap_or_else(|_| "127.0.0.1:8787".to_string());
    let allow_registration = !matches!(
        std::env::var("VEYHOST_ALLOW_REGISTRATION").as_deref(),
        Ok("0") | Ok("false") | Ok("no")
    );
    let tls_cert = std::env::var("VEYHOST_TLS_CERT")
        .ok()
        .filter(|s| !s.is_empty());
    let tls_key = std::env::var("VEYHOST_TLS_KEY")
        .ok()
        .filter(|s| !s.is_empty());
    if tls_cert.is_some() != tls_key.is_some() {
        eprintln!("veyhost-server: VEYHOST_TLS_CERT and VEYHOST_TLS_KEY must be set together");
        std::process::exit(2);
    }
    let config = match DatabaseConfig::from_env() {
        Ok(config) => config,
        Err(e) => {
            eprintln!("veyhost-server: {e}");
            std::process::exit(2);
        }
    };
    let database = config.describe();
    let state = match open_database(&config, allow_registration) {
        Ok(state) => state.with_passkey_rp(
            std::env::var("VEYHOST_RP_ID").ok(),
            std::env::var("VEYHOST_RP_ORIGIN").ok(),
        ),
        Err(e) => {
            eprintln!("veyhost-server: cannot open database ({database}): {e}");
            std::process::exit(1);
        }
    };
    let app = router(state);
    let addr: SocketAddr = bind
        .parse()
        .unwrap_or_else(|e| panic!("VEYHOST_BIND {bind} is not a socket address: {e}"));
    match (tls_cert, tls_key) {
        (Some(cert), Some(key)) => {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(
                PathBuf::from(&cert),
                PathBuf::from(&key),
            )
            .await
            .unwrap_or_else(|e| panic!("load TLS cert {cert} / key {key}: {e}"));
            println!("veyhost-server listening on https://{bind}, database {database}");
            let handle = axum_server::Handle::new();
            let shutdown_handle = handle.clone();
            tokio::spawn(async move {
                shutdown_signal().await;
                shutdown_handle.graceful_shutdown(Some(std::time::Duration::from_secs(10)));
            });
            axum_server::bind_rustls(addr, config)
                .handle(handle)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .expect("serve tls");
        }
        _ => {
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .unwrap_or_else(|e| panic!("bind {bind}: {e}"));
            println!("veyhost-server listening on http://{bind}, database {database}");
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await
            .expect("serve");
        }
    }
}

/// Ctrl-C / SIGTERM (docker stop, systemd): stop accepting, let
/// in-flight requests finish, then exit. Without this a container
/// stop kills the process mid-request; a database transaction in
/// flight would roll back, but the client would see a dropped
/// connection instead of an answer.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("install Ctrl-C handler");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
    println!("veyhost-server shutting down");
}
