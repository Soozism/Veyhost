//! Veyhost sync server binary.
//!
//! Configuration via environment:
//! - `VEYHOST_BIND` — listen address, default `127.0.0.1:8787`
//! - `VEYHOST_DB` — SQLite path, default `veyhost-server.db`

use veyhost_server::{open_db, router};

#[tokio::main]
async fn main() {
    let bind = std::env::var("VEYHOST_BIND").unwrap_or_else(|_| "127.0.0.1:8787".to_string());
    let db_path = std::env::var("VEYHOST_DB").unwrap_or_else(|_| "veyhost-server.db".to_string());
    let state = open_db(&db_path).expect("open database");
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .unwrap_or_else(|e| panic!("bind {bind}: {e}"));
    println!("veyhost-server listening on {bind}, db {db_path}");
    axum::serve(listener, router(state)).await.expect("serve");
}
