//! Veyhost sync server.
//!
//! Zero-knowledge by construction: the server stores accounts, devices and
//! opaque encrypted record envelopes (see `veyhost-sync`). It never
//! receives master passwords, vault keys or plaintext connection data, and
//! it never connects to users' servers — SSH always happens from the
//! client device.
//!
//! Storage is SQLite (bundled). The hosted deployment and self-hosted
//! installs run this same binary.

use std::sync::{Arc, Mutex};

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use veyhost_sync::{
    PullRequest, PullResponse, PushOutcome, PushRequest, PushResponse, RecordEnvelope, RecordKind,
    is_conflict,
};

#[derive(Clone)]
pub struct AppState {
    db: Arc<Mutex<Connection>>,
}

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("password hashing failed")]
    Hashing,
}

pub fn open_db(path: &str) -> Result<AppState, ServerError> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;
        CREATE TABLE IF NOT EXISTS accounts (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS devices (
            id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES accounts(id),
            name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES accounts(id),
            device_id TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS vaults (
            id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES accounts(id),
            revision INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS records (
            vault_id TEXT NOT NULL REFERENCES vaults(id),
            id TEXT NOT NULL,
            kind TEXT NOT NULL,
            revision INTEGER NOT NULL,
            deleted INTEGER NOT NULL DEFAULT 0,
            nonce_b64 TEXT NOT NULL,
            ciphertext_b64 TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            updated_by_device TEXT NOT NULL,
            PRIMARY KEY (vault_id, id)
        );
        CREATE INDEX IF NOT EXISTS idx_records_revision
            ON records (vault_id, revision);
        ",
    )?;
    Ok(AppState {
        db: Arc::new(Mutex::new(conn)),
    })
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/accounts/register", post(register))
        .route("/v1/accounts/login", post(login))
        .route("/v1/devices", post(register_device))
        .route("/v1/vaults", post(create_vault))
        .route("/v1/sync/push", post(push))
        .route("/v1/sync/pull", post(pull))
        .with_state(state)
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok", "service": "veyhost-server" }))
}

#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: String,
}

#[derive(Serialize)]
struct AuthResponse {
    account_id: Uuid,
    token: String,
}

fn hash_password(password: &str) -> Result<String, ServerError> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|_| ServerError::Hashing)
}

fn verify_password(password: &str, hash: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

fn new_session(db: &Connection, account_id: Uuid) -> Result<String, ServerError> {
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    let token = BASE64.encode(raw);
    let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
    db.execute(
        "INSERT INTO sessions (token_hash, account_id, device_id, created_at)
         VALUES (?1, ?2, NULL, ?3)",
        params![
            token_hash,
            account_id.to_string(),
            chrono::Utc::now().to_rfc3339()
        ],
    )?;
    Ok(token)
}

// Minimal hex encoder to avoid another dependency for one call site.
mod hex {
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }
}

type ApiResult<T> = Result<Json<T>, (StatusCode, Json<serde_json::Value>)>;

fn error(status: StatusCode, message: &str) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(serde_json::json!({ "error": message })))
}

fn internal(e: ServerError) -> (StatusCode, Json<serde_json::Value>) {
    eprintln!("veyhost-server internal error: {e}");
    error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

async fn register(
    State(state): State<AppState>,
    Json(creds): Json<Credentials>,
) -> ApiResult<AuthResponse> {
    if !creds.email.contains('@') || creds.password.len() < 10 {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "email must be valid and password at least 10 characters",
        ));
    }
    let password_hash = hash_password(&creds.password).map_err(internal)?;
    let account_id = Uuid::new_v4();
    let db = state.db.lock().expect("db mutex poisoned");
    let inserted = db.execute(
        "INSERT INTO accounts (id, email, password_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![
            account_id.to_string(),
            creds.email.to_lowercase(),
            password_hash,
            chrono::Utc::now().to_rfc3339()
        ],
    );
    match inserted {
        Ok(_) => {}
        Err(rusqlite::Error::SqliteFailure(f, _))
            if f.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            return Err(error(StatusCode::CONFLICT, "email already registered"));
        }
        Err(e) => return Err(internal(ServerError::Db(e))),
    }
    let token = new_session(&db, account_id).map_err(internal)?;
    Ok(Json(AuthResponse { account_id, token }))
}

async fn login(
    State(state): State<AppState>,
    Json(creds): Json<Credentials>,
) -> ApiResult<AuthResponse> {
    let db = state.db.lock().expect("db mutex poisoned");
    let row: Option<(String, String)> = db
        .query_row(
            "SELECT id, password_hash FROM accounts WHERE email = ?1",
            params![creds.email.to_lowercase()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| internal(ServerError::Db(e)))?;
    let Some((account_id, password_hash)) = row else {
        return Err(error(StatusCode::UNAUTHORIZED, "invalid credentials"));
    };
    if !verify_password(&creds.password, &password_hash) {
        return Err(error(StatusCode::UNAUTHORIZED, "invalid credentials"));
    }
    let account_id = Uuid::parse_str(&account_id).expect("stored uuid");
    let token = new_session(&db, account_id).map_err(internal)?;
    Ok(Json(AuthResponse { account_id, token }))
}

/// Resolve the bearer token to an account id.
fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Uuid, (StatusCode, Json<serde_json::Value>)> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
    let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
    let db = state.db.lock().expect("db mutex poisoned");
    let account_id: Option<String> = db
        .query_row(
            "SELECT account_id FROM sessions WHERE token_hash = ?1",
            params![token_hash],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| internal(ServerError::Db(e)))?;
    account_id
        .map(|id| Uuid::parse_str(&id).expect("stored uuid"))
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "invalid token"))
}

#[derive(Deserialize)]
struct DeviceRequest {
    name: String,
}

#[derive(Serialize)]
struct DeviceResponse {
    device_id: Uuid,
}

async fn register_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DeviceRequest>,
) -> ApiResult<DeviceResponse> {
    let account_id = authenticate(&state, &headers)?;
    let device_id = Uuid::new_v4();
    let db = state.db.lock().expect("db mutex poisoned");
    db.execute(
        "INSERT INTO devices (id, account_id, name, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![
            device_id.to_string(),
            account_id.to_string(),
            req.name,
            chrono::Utc::now().to_rfc3339()
        ],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    Ok(Json(DeviceResponse { device_id }))
}

#[derive(Deserialize)]
struct VaultRequest {
    vault_id: Uuid,
}

async fn create_vault(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<VaultRequest>,
) -> ApiResult<serde_json::Value> {
    let account_id = authenticate(&state, &headers)?;
    let db = state.db.lock().expect("db mutex poisoned");
    db.execute(
        "INSERT INTO vaults (id, account_id) VALUES (?1, ?2)
         ON CONFLICT(id) DO NOTHING",
        params![req.vault_id.to_string(), account_id.to_string()],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    // If the vault already existed under another account, refuse.
    let owner: String = db
        .query_row(
            "SELECT account_id FROM vaults WHERE id = ?1",
            params![req.vault_id.to_string()],
            |r| r.get(0),
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    if owner != account_id.to_string() {
        return Err(error(
            StatusCode::FORBIDDEN,
            "vault belongs to another account",
        ));
    }
    Ok(Json(serde_json::json!({ "vault_id": req.vault_id })))
}

fn check_vault_access(
    db: &Connection,
    account_id: Uuid,
    vault_id: Uuid,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let owner: Option<String> = db
        .query_row(
            "SELECT account_id FROM vaults WHERE id = ?1",
            params![vault_id.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| internal(ServerError::Db(e)))?;
    match owner {
        Some(owner) if owner == account_id.to_string() => Ok(()),
        _ => Err(error(StatusCode::FORBIDDEN, "vault not accessible")),
    }
}

fn load_record(
    db: &Connection,
    vault_id: Uuid,
    id: Uuid,
) -> Result<Option<RecordEnvelope>, ServerError> {
    let row = db
        .query_row(
            "SELECT kind, revision, deleted, nonce_b64, ciphertext_b64,
                    updated_at, updated_by_device
             FROM records WHERE vault_id = ?1 AND id = ?2",
            params![vault_id.to_string(), id.to_string()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            },
        )
        .optional()?;
    Ok(row.map(
        |(kind, revision, deleted, nonce, ciphertext, updated_at, device)| RecordEnvelope {
            id,
            vault_id,
            kind: serde_json::from_value(serde_json::Value::String(kind))
                .unwrap_or(RecordKind::Settings),
            revision: revision as u64,
            base_revision: revision as u64,
            deleted: deleted != 0,
            nonce_b64: nonce,
            ciphertext_b64: ciphertext,
            updated_at: chrono::DateTime::parse_from_rfc3339(&updated_at)
                .map(|t| t.with_timezone(&chrono::Utc))
                .unwrap_or_else(|_| chrono::Utc::now()),
            updated_by_device: Uuid::parse_str(&device).unwrap_or_default(),
        },
    ))
}

async fn push(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PushRequest>,
) -> ApiResult<PushResponse> {
    let account_id = authenticate(&state, &headers)?;
    let mut db = state.db.lock().expect("db mutex poisoned");
    check_vault_access(&db, account_id, req.vault_id)?;
    let tx = db.transaction().map_err(|e| internal(ServerError::Db(e)))?;
    let mut vault_revision: i64 = tx
        .query_row(
            "SELECT revision FROM vaults WHERE id = ?1",
            params![req.vault_id.to_string()],
            |r| r.get(0),
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    let mut outcomes = Vec::new();
    for record in &req.records {
        let stored = load_record(&tx, req.vault_id, record.id).map_err(internal)?;
        if is_conflict(stored.as_ref(), record) {
            outcomes.push(PushOutcome::Conflict {
                id: record.id,
                server: Box::new(stored.expect("conflict implies stored record")),
            });
            continue;
        }
        vault_revision += 1;
        let kind = serde_json::to_value(record.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| "settings".to_string());
        tx.execute(
            "INSERT INTO records (vault_id, id, kind, revision, deleted,
                                  nonce_b64, ciphertext_b64, updated_at,
                                  updated_by_device)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(vault_id, id) DO UPDATE SET
                kind = excluded.kind, revision = excluded.revision,
                deleted = excluded.deleted, nonce_b64 = excluded.nonce_b64,
                ciphertext_b64 = excluded.ciphertext_b64,
                updated_at = excluded.updated_at,
                updated_by_device = excluded.updated_by_device",
            params![
                req.vault_id.to_string(),
                record.id.to_string(),
                kind,
                vault_revision,
                record.deleted as i64,
                record.nonce_b64,
                record.ciphertext_b64,
                record.updated_at.to_rfc3339(),
                record.updated_by_device.to_string(),
            ],
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
        outcomes.push(PushOutcome::Accepted {
            id: record.id,
            revision: vault_revision as u64,
        });
    }
    tx.execute(
        "UPDATE vaults SET revision = ?1 WHERE id = ?2",
        params![vault_revision, req.vault_id.to_string()],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    tx.commit().map_err(|e| internal(ServerError::Db(e)))?;
    Ok(Json(PushResponse {
        outcomes,
        vault_revision: vault_revision as u64,
    }))
}

async fn pull(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PullRequest>,
) -> ApiResult<PullResponse> {
    let account_id = authenticate(&state, &headers)?;
    let db = state.db.lock().expect("db mutex poisoned");
    check_vault_access(&db, account_id, req.vault_id)?;
    let vault_revision: i64 = db
        .query_row(
            "SELECT revision FROM vaults WHERE id = ?1",
            params![req.vault_id.to_string()],
            |r| r.get(0),
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    let mut stmt = db
        .prepare(
            "SELECT id FROM records WHERE vault_id = ?1 AND revision > ?2
             ORDER BY revision ASC",
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    let ids: Vec<String> = stmt
        .query_map(
            params![req.vault_id.to_string(), req.since_revision as i64],
            |r| r.get(0),
        )
        .map_err(|e| internal(ServerError::Db(e)))?
        .collect::<Result<_, _>>()
        .map_err(|e| internal(ServerError::Db(e)))?;
    drop(stmt);
    let mut records = Vec::new();
    for id in ids {
        let id = Uuid::parse_str(&id).expect("stored uuid");
        if let Some(record) = load_record(&db, req.vault_id, id).map_err(internal)? {
            records.push(record);
        }
    }
    Ok(Json(PullResponse {
        records,
        vault_revision: vault_revision as u64,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn call(
        app: &Router,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json");
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let response = app
            .clone()
            .oneshot(builder.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    #[tokio::test]
    async fn full_sync_flow() {
        let app = router(open_db(":memory:").unwrap());

        let (status, health) = call(&app, "GET", "/health", None, serde_json::json!({})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(health["status"], "ok");

        // Register, duplicate register, wrong login, right login.
        let creds = serde_json::json!({"email": "a@example.com", "password": "long-password-1"});
        let (status, auth) = call(&app, "POST", "/v1/accounts/register", None, creds.clone()).await;
        assert_eq!(status, StatusCode::OK);
        let token = auth["token"].as_str().unwrap().to_string();
        let (status, _) = call(&app, "POST", "/v1/accounts/register", None, creds.clone()).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _) = call(
            &app,
            "POST",
            "/v1/accounts/login",
            None,
            serde_json::json!({"email": "a@example.com", "password": "wrong-password"}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Device + vault.
        let (status, device) = call(
            &app,
            "POST",
            "/v1/devices",
            Some(&token),
            serde_json::json!({"name": "laptop"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let device_id = device["device_id"].as_str().unwrap().to_string();
        let vault_id = Uuid::new_v4();
        let (status, _) = call(
            &app,
            "POST",
            "/v1/vaults",
            Some(&token),
            serde_json::json!({"vault_id": vault_id}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // Push an opaque encrypted record, pull it back.
        let record_id = Uuid::new_v4();
        let record = serde_json::json!({
            "id": record_id,
            "vault_id": vault_id,
            "kind": "host",
            "revision": 0,
            "base_revision": 0,
            "deleted": false,
            "nonce_b64": "bm9uY2U=",
            "ciphertext_b64": "Y2lwaGVydGV4dA==",
            "updated_at": chrono::Utc::now().to_rfc3339(),
            "updated_by_device": device_id,
        });
        let (status, pushed) = call(
            &app,
            "POST",
            "/v1/sync/push",
            Some(&token),
            serde_json::json!({"vault_id": vault_id, "records": [record]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(pushed["outcomes"][0]["status"], "accepted");
        assert_eq!(pushed["vault_revision"], 1);

        let (status, pulled) = call(
            &app,
            "POST",
            "/v1/sync/pull",
            Some(&token),
            serde_json::json!({"vault_id": vault_id, "since_revision": 0}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(pulled["records"].as_array().unwrap().len(), 1);
        assert_eq!(pulled["records"][0]["ciphertext_b64"], "Y2lwaGVydGV4dA==");

        // Stale base_revision conflicts instead of overwriting.
        let stale = serde_json::json!({
            "id": record_id,
            "vault_id": vault_id,
            "kind": "host",
            "revision": 0,
            "base_revision": 0,
            "deleted": false,
            "nonce_b64": "bm9uY2U=",
            "ciphertext_b64": "b3RoZXI=",
            "updated_at": chrono::Utc::now().to_rfc3339(),
            "updated_by_device": device_id,
        });
        let (status, conflicted) = call(
            &app,
            "POST",
            "/v1/sync/push",
            Some(&token),
            serde_json::json!({"vault_id": vault_id, "records": [stale]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(conflicted["outcomes"][0]["status"], "conflict");

        // Unauthenticated access is refused.
        let (status, _) = call(
            &app,
            "POST",
            "/v1/sync/pull",
            None,
            serde_json::json!({"vault_id": vault_id, "since_revision": 0}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
