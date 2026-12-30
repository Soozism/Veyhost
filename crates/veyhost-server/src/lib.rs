//! Veyhost sync server (issues #9/#10, team vaults #24).
//!
//! Zero-knowledge by construction: the server stores accounts, devices
//! and opaque encrypted record envelopes (see `veyhost-sync`), plus the
//! Argon2id-wrapped vault key (ciphertext). It never receives master
//! passwords, vault keys or plaintext connection data, and it never
//! connects to users' servers — SSH always happens from the client.
//!
//! Hardening:
//! - Account passwords are Argon2id-hashed; session tokens are random
//!   256-bit values stored only as SHA-256 hashes, expire after 30
//!   days, and are bound to a device once it registers, so revoking a
//!   device kills exactly its sessions.
//! - Login is rate-limited per email+IP (failed attempts), register
//!   per IP; unknown-email logins verify against a dummy hash so the
//!   timing does not enumerate accounts.
//! - Request bodies and record sizes/counts are capped; responses
//!   carry `Cache-Control: no-store` and `X-Content-Type-Options`.
//! - Nothing secret is logged: internal errors log the error only,
//!   never credentials, tokens or ciphertext.
//! - Team vaults (#24) stay zero-knowledge: the server stores member
//!   roles/status, sharing *public* keys and per-member wrapped team
//!   keys (ciphertext), and enforces roles on push/pull. It never
//!   sees the team vault name (inside the encrypted meta record),
//!   the team key, or record plaintext. Removing an active member
//!   is one atomic transaction: re-encrypted records under a fresh
//!   key, new wrapped keys for the remaining members, epoch bump,//!   membership deleted — or nothing changes.
//!
//! Storage is SQLite (bundled, one binary plus one file) by
//! default, or PostgreSQL when `VEYHOST_DATABASE_URL` points at
//! one (issue #84; see `db.rs` and `docs/sync.md`). The schema is
//! plain relational SQL and rows are identical on both backends.
//! The hosted deployment and self-hosted installs run this same
//! binary; TLS is terminated either natively
//! (`VEYHOST_TLS_CERT`/`VEYHOST_TLS_KEY`, see `main.rs`) or by a
//! reverse proxy in front.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    routing::{delete, get, post, put},
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use db::{Db, DbPool, OptionalExtension};
use rand::Rng as _;

mod db;
pub use db::{Backend, DatabaseConfig, DbError};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use veyhost_sync::{
    AuthResponse, ChangeRoleRequest, ChangeRoleResponse, CreateTeamVaultRequest,
    CreateVaultRequest, Credentials, DeviceInfo, DeviceListResponse, DeviceResponse,
    InviteMemberRequest, MemberInfo, MemberStatus, PublishSharingKeyRequest, PullRequest,
    PullResponse, PushOutcome, PushRequest, PushResponse, RecordEnvelope, RecordKind,
    RecordRevision, RegisterDeviceRequest, RemoveMemberRequest, RemoveMemberResponse,
    RewrapMemberKeyRequest, Role, SharingKeyResponse, SyncNotice, TeamVaultInfo,
    TeamVaultListResponse, TotpCodeRequest, TotpEnrollResponse, TotpStatusResponse, VaultInfo,
    VaultListResponse, is_conflict,
};

const SESSION_TTL_DAYS: i64 = 30;
const LOGIN_MAX_FAILURES: usize = 10;
const LOGIN_WINDOW: Duration = Duration::from_secs(15 * 60);
const REGISTER_MAX: usize = 20;
const REGISTER_WINDOW: Duration = Duration::from_secs(60 * 60);
const MAX_RECORDS_PER_PUSH: usize = 1000;
const MAX_CIPHERTEXT_B64: usize = 1024 * 1024;
const MAX_RECORDS_PER_PULL: usize = 1000;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_TEAM_VAULTS_PER_ACCOUNT: i64 = 50;
const MAX_MEMBERS_PER_VAULT: i64 = 100;
const MAX_ROTATION_RECORDS: usize = 10_000;
// DoS quotas (issue #55): every unbounded per-account/per-vault
// collection gets a ceiling well above legitimate use.
const MAX_PERSONAL_VAULTS_PER_ACCOUNT: i64 = 50;
const MAX_DEVICES_PER_ACCOUNT: i64 = 128;
const MAX_SESSIONS_PER_ACCOUNT: i64 = 64;
const MAX_RECORDS_PER_VAULT: i64 = 50_000;
const MAX_VAULT_CIPHERTEXT_B64_BYTES: i64 = 256 * 1024 * 1024;
const MAX_PULL_RESPONSE_B64_BYTES: usize = 16 * 1024 * 1024;
const MAX_RATE_LIMIT_KEYS: usize = 8192;
const MAX_ACCOUNT_PASSWORD_BYTES: usize = 1024;
pub(crate) const MAX_PASSKEYS_PER_ACCOUNT: i64 = 32;
/// Concurrent Argon2 computations. Each is deliberately expensive
/// (CPU + ~19 MiB); unbounded concurrency is a memory/CPU DoS.
const MAX_CONCURRENT_ARGON2: usize = 4;

/// Lock, recovering from poisoning. A panic in one request must
/// not wedge every later request behind `expect("mutex poisoned")`
/// (issue #55): the guarded data (database handle, rate-limit
/// maps) is still usable — an interrupted transaction rolls back
/// on drop during unwinding.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Clone)]
pub struct AppState {
    db: DbPool,
    login_failures: Arc<Mutex<HashMap<String, Vec<Instant>>>>,
    register_attempts: Arc<Mutex<HashMap<String, Vec<Instant>>>>,
    argon2_permits: Arc<tokio::sync::Semaphore>,
    allow_registration: bool,
    dummy_hash: Arc<String>,
    /// WebAuthn relying-party id/origin for passkeys (issue #3).
    /// `None` derives them per-request from the Host/Origin headers
    /// (correct behind a Host-preserving reverse proxy and on
    /// localhost); set them explicitly (`VEYHOST_RP_ID` /
    /// `VEYHOST_RP_ORIGIN`) for a canonical public deployment.
    rp_id: Option<String>,
    rp_origin: Option<String>,
    /// Realtime change notices (issue #10): every accepted push
    /// broadcasts (pusher account, notice); WebSocket subscribers
    /// get the notices for their account's vaults and team vaults
    /// they belong to. Notices carry no record data.
    notices: tokio::sync::broadcast::Sender<(Uuid, SyncNotice)>,
}

impl AppState {
    pub fn with_passkey_rp(mut self, rp_id: Option<String>, rp_origin: Option<String>) -> Self {
        self.rp_id = rp_id.filter(|s| !s.trim().is_empty());
        self.rp_origin = rp_origin.filter(|s| !s.trim().is_empty());
        self
    }
}

mod passkey;
mod totp;

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("password hashing failed")]
    Hashing,
}

/// Open the SQLite database at `path` (`:memory:` works, for
/// tests). Kept as the simple entry point; PostgreSQL goes
/// through [`open_database`].
pub fn open_db(path: &str) -> Result<AppState, ServerError> {
    open_db_with(path, true)
}

pub fn open_db_with(path: &str, allow_registration: bool) -> Result<AppState, ServerError> {
    open_database(
        &DatabaseConfig::Sqlite(path.to_string()),
        allow_registration,
    )
}

/// Open either backend, creating/migrating the schema in place.
/// PostgreSQL connections retry for ~30s at startup (see `db.rs`)
/// so the server can start alongside its database.
pub fn open_database(
    config: &DatabaseConfig,
    allow_registration: bool,
) -> Result<AppState, ServerError> {
    let pool = DbPool::open(config)?;
    {
        let mut db = pool.checkout();
        init_schema(&mut db, config.backend())?;
    }
    let dummy_hash = hash_password(&BASE64.encode(random_bytes()))?;
    Ok(AppState {
        db: pool,
        login_failures: Arc::new(Mutex::new(HashMap::new())),
        register_attempts: Arc::new(Mutex::new(HashMap::new())),
        argon2_permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_ARGON2)),
        allow_registration,
        dummy_hash: Arc::new(dummy_hash),
        rp_id: None,
        rp_origin: None,
        notices: tokio::sync::broadcast::channel(256).0,
    })
}

fn init_schema(db: &mut Db, backend: Backend) -> Result<(), ServerError> {
    // One schema for both engines; only the integer width differs
    // (SQLite INTEGER is 64-bit, PostgreSQL INTEGER is 32-bit, and
    // revisions/byte counts must not wrap).
    let int = match backend {
        Backend::Sqlite => "INTEGER",
        Backend::Postgres => "BIGINT",
    };
    let ddl = format!(
        "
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
            revoked {int} NOT NULL DEFAULT 0,
            last_seen_at TEXT
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES accounts(id),
            device_id TEXT,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            last_used_at TEXT
        );
        CREATE TABLE IF NOT EXISTS vaults (
            id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES accounts(id),
            revision {int} NOT NULL DEFAULT 0,
            wrapped_key TEXT,
            recovery_wrapped TEXT
        );
        CREATE TABLE IF NOT EXISTS records (
            vault_id TEXT NOT NULL REFERENCES vaults(id),
            id TEXT NOT NULL,
            kind TEXT NOT NULL,
            revision {int} NOT NULL,
            deleted {int} NOT NULL DEFAULT 0,
            nonce_b64 TEXT NOT NULL,
            ciphertext_b64 TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            updated_by_device TEXT NOT NULL,
            format_version {int} NOT NULL DEFAULT 1,
            base_revision {int} NOT NULL DEFAULT 0,
            PRIMARY KEY (vault_id, id)
        );
        CREATE INDEX IF NOT EXISTS idx_records_revision
            ON records (vault_id, revision);
        CREATE TABLE IF NOT EXISTS vault_members (
            vault_id TEXT NOT NULL REFERENCES vaults(id),
            account_id TEXT NOT NULL REFERENCES accounts(id),
            role TEXT NOT NULL,
            status TEXT NOT NULL,
            wrapped_key TEXT NOT NULL,
            invited_by TEXT,
            created_at TEXT NOT NULL,
            PRIMARY KEY (vault_id, account_id)
        );
        CREATE TABLE IF NOT EXISTS passkey_credentials (
            id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES accounts(id),
            public_key_cose TEXT NOT NULL,
            sign_count {int} NOT NULL DEFAULT 0,
            label TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            last_used_at TEXT
        );
        CREATE TABLE IF NOT EXISTS passkey_tickets (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            account_id TEXT,
            challenge TEXT NOT NULL,
            poll_secret_hash TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            label TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        "
    );
    db.execute_batch(&ddl)?;
    add_column_if_missing(db, backend, "devices", "last_seen_at", "TEXT")?;
    add_column_if_missing(db, backend, "sessions", "expires_at", "TEXT")?;
    add_column_if_missing(db, backend, "sessions", "last_used_at", "TEXT")?;
    add_column_if_missing(db, backend, "vaults", "wrapped_key", "TEXT")?;
    add_column_if_missing(db, backend, "vaults", "recovery_wrapped", "TEXT")?;
    add_column_if_missing(db, backend, "accounts", "sharing_public_key", "TEXT")?;
    // TOTP two-factor (issue #9): confirmed secret, pending
    // enrollment secret, and the last accepted time step
    // (replay refusal). Secrets are base64 raw bytes.
    add_column_if_missing(db, backend, "accounts", "totp_secret", "TEXT")?;
    add_column_if_missing(db, backend, "accounts", "totp_pending_secret", "TEXT")?;
    add_column_if_missing(db, backend, "accounts", "totp_last_step", &format!("{int}"))?;
    // Passkey confirmation code (issue #54): hash only, plus the
    // wrong-code attempt count that burns the ticket.
    add_column_if_missing(db, backend, "passkey_tickets", "confirm_code_hash", "TEXT")?;
    add_column_if_missing(
        db,
        backend,
        "passkey_tickets",
        "code_attempts",
        &format!("{int} NOT NULL DEFAULT 0"),
    )?;
    add_column_if_missing(
        db,
        backend,
        "vaults",
        "kind",
        "TEXT NOT NULL DEFAULT 'personal'",
    )?;
    add_column_if_missing(
        db,
        backend,
        "vaults",
        "key_epoch",
        &format!("{int} NOT NULL DEFAULT 1"),
    )?;
    // Record format v2 (issue #45): rows written before this are
    // legacy v1 (default 1, base unknown) and clients migrate them
    // by re-pushing v2; the server stores and returns both fields
    // so the authenticated base_revision link survives the round
    // trip (a server that alters them only breaks AEAD, which the
    // client refuses).
    add_column_if_missing(
        db,
        backend,
        "records",
        "format_version",
        &format!("{int} NOT NULL DEFAULT 1"),
    )?;
    add_column_if_missing(
        db,
        backend,
        "records",
        "base_revision",
        &format!("{int} NOT NULL DEFAULT 0"),
    )?;
    // Lookup indexes for the per-account/per-vault queries every
    // request makes; harmless on SQLite, essential once
    // PostgreSQL serves more than one account's worth of rows.
    db.execute_batch(
        "
        CREATE INDEX IF NOT EXISTS idx_devices_account ON devices (account_id);
        CREATE INDEX IF NOT EXISTS idx_sessions_account ON sessions (account_id);
        CREATE INDEX IF NOT EXISTS idx_sessions_device ON sessions (device_id);
        CREATE INDEX IF NOT EXISTS idx_vaults_account ON vaults (account_id, kind);
        CREATE INDEX IF NOT EXISTS idx_vault_members_account
            ON vault_members (account_id);
        CREATE INDEX IF NOT EXISTS idx_passkey_credentials_account
            ON passkey_credentials (account_id);
        CREATE INDEX IF NOT EXISTS idx_passkey_tickets_expires
            ON passkey_tickets (expires_at);
        ",
    )?;
    Ok(())
}

fn add_column_if_missing(
    db: &mut Db,
    backend: Backend,
    table: &str,
    column: &str,
    decl: &str,
) -> Result<(), ServerError> {
    // Identifiers are internal constants, never user input; the
    // assert keeps that true if a future caller gets creative.
    assert!(
        table.chars().all(|c| c.is_ascii_lowercase() || c == '_')
            && column.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
        "schema identifiers must be plain lowercase"
    );
    let columns: Vec<String> = match backend {
        Backend::Sqlite => {
            db.query_all(&format!("PRAGMA table_info({table})"), params![], |r| {
                r.get::<String>(1)
            })?
        }
        Backend::Postgres => db.query_all(
            "SELECT column_name FROM information_schema.columns
             WHERE table_name = ?1 AND table_schema = current_schema()",
            params![table],
            |r| r.get::<String>(0),
        )?,
    };
    if !columns.iter().any(|c| c == column) {
        db.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
    }
    Ok(())
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/accounts/register", post(register))
        .route("/v1/accounts/login", post(login))
        .route("/v1/accounts/logout", post(logout))
        .route("/v1/accounts/session/rotate", post(rotate_session))
        .route("/v1/accounts/totp", get(totp_status))
        .route("/v1/accounts/totp/enroll", post(totp_enroll))
        .route("/v1/accounts/totp/confirm", post(totp_confirm))
        .route("/v1/accounts/totp/disable", post(totp_disable))
        .route("/v1/devices", post(register_device).get(list_devices))
        .route("/v1/devices/{device_id}", delete(revoke_device))
        .route("/v1/vaults", post(create_vault).get(list_vaults))
        .route(
            "/v1/accounts/sharing-key",
            put(publish_sharing_key).get(sharing_key_for_email),
        )
        .route(
            "/v1/team-vaults",
            post(create_team_vault).get(list_team_vaults),
        )
        .route("/v1/team-vaults/{vault_id}", get(get_team_vault))
        .route("/v1/team-vaults/{vault_id}/members", post(invite_member))
        .route("/v1/team-vaults/{vault_id}/accept", post(accept_invite))
        .route("/v1/team-vaults/{vault_id}/decline", post(decline_invite))
        .route(
            "/v1/team-vaults/{vault_id}/members/{account_id}/role",
            put(change_member_role),
        )
        .route(
            "/v1/team-vaults/{vault_id}/members/{account_id}",
            delete(cancel_invite),
        )
        .route(
            "/v1/team-vaults/{vault_id}/members/{account_id}/remove",
            post(remove_member),
        )
        .route(
            "/v1/team-vaults/{vault_id}/members/{account_id}/wrapped-key",
            put(rewrap_member_key),
        )
        .route("/v1/sync/push", post(push))
        .route("/v1/sync/pull", post(pull))
        .route("/v1/sync/events", get(sync_events))
        // Passkey login (issue #3): browser ceremony page + ticket API.
        .route("/passkey", get(passkey::page))
        .route("/v1/passkeys/login-ticket", post(passkey::login_ticket))
        .route("/v1/passkeys/enroll-ticket", post(passkey::enroll_ticket))
        .route(
            "/v1/passkeys/ticket/{ticket_id}/options",
            get(passkey::ticket_options),
        )
        .route(
            "/v1/passkeys/ticket/{ticket_id}/verify",
            post(passkey::ticket_verify),
        )
        .route(
            "/v1/passkeys/ticket/{ticket_id}/poll",
            post(passkey::ticket_poll),
        )
        .route("/v1/passkeys", get(passkey::list_passkeys))
        .route(
            "/v1/passkeys/{credential_id}",
            delete(passkey::delete_passkey),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn security_headers(req: axum::extract::Request, next: Next) -> axum::response::Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// Liveness + database reachability, for container/systemd
/// healthchecks (issue #85): a server whose database is gone is
/// not healthy, however happily the process itself is running.
async fn health(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    let mut db = state.db.checkout();
    match db.ping() {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ok",
                "service": "veyhost-server",
                "version": env!("CARGO_PKG_VERSION"),
                "database": db.backend().name(),
                "pool_size": state.db.size(),
            })),
        ),
        Err(e) => {
            eprintln!("veyhost-server health check failed: {e}");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "status": "error",
                    "service": "veyhost-server",
                    "version": env!("CARGO_PKG_VERSION"),
                    "database": db.backend().name(),
                })),
            )
        }
    }
}

fn random_bytes() -> [u8; 32] {
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    raw
}

fn hash_password(password: &str) -> Result<String, ServerError> {
    // Explicit parameters (issue #59), not crate defaults: the
    // PHC string records them (m/t/p + salt) and verification
    // reads them back from the stored hash, so a future default
    // change cannot break existing accounts and new hashes can
    // be strengthened deliberately. OWASP: m=19 MiB, t=2, p=1.
    let params = argon2::Params::new(19_456, 2, 1, None).map_err(|_| ServerError::Hashing)?;
    Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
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

fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn new_session(db: &mut Db, account_id: Uuid) -> Result<String, ServerError> {
    let token = BASE64.encode(random_bytes());
    let now = chrono::Utc::now();
    // Prune expired/corrupt sessions and cap live ones per account
    // (issue #55), so login loops cannot grow the table forever.
    let _ = db.execute(
        "DELETE FROM sessions WHERE account_id = ?1 AND (expires_at IS NULL OR expires_at <= ?2)",
        params![account_id.to_string(), now.to_rfc3339()],
    );
    let _ = db.execute(
        "DELETE FROM sessions WHERE account_id = ?1 AND token_hash NOT IN \
         (SELECT token_hash FROM sessions WHERE account_id = ?1 \
          ORDER BY created_at DESC LIMIT ?2)",
        params![account_id.to_string(), MAX_SESSIONS_PER_ACCOUNT - 1],
    );
    db.execute(
        "INSERT INTO sessions (token_hash, account_id, device_id, created_at, expires_at)
         VALUES (?1, ?2, NULL, ?3, ?4)",
        params![
            token_hash(&token),
            account_id.to_string(),
            now.to_rfc3339(),
            (now + chrono::Duration::days(SESSION_TTL_DAYS)).to_rfc3339()
        ],
    )?;
    Ok(token)
}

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

fn rate_limited(
    map: &Mutex<HashMap<String, Vec<Instant>>>,
    key: &str,
    max: usize,
    window: Duration,
    record: bool,
) -> bool {
    let now = Instant::now();
    let mut guard = lock(map);
    if !guard.contains_key(key) && guard.len() >= 1024 {
        // Opportunistic sweep (issue #55): without it, one entry
        // per attacker-chosen email/IP accumulates forever.
        guard.retain(|_, entries| {
            entries.retain(|t| now.duration_since(*t) < window);
            !entries.is_empty()
        });
    }
    if !guard.contains_key(key) && guard.len() >= MAX_RATE_LIMIT_KEYS {
        // Map is full of live keys: fail closed for new keys
        // rather than grow memory without bound.
        return true;
    }
    let entries = guard.entry(key.to_string()).or_default();
    entries.retain(|t| now.duration_since(*t) < window);
    if entries.len() >= max {
        return true;
    }
    if record {
        entries.push(now);
    }
    false
}

/// Peer address when the server is run with connect-info (the real
/// binary always is); absent in in-process tests, where rate limiting
/// falls back to the email key alone.
struct OptionalConnectInfo(Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for OptionalConnectInfo {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|info| info.0),
        ))
    }
}

fn client_ip(connect: &OptionalConnectInfo) -> String {
    connect
        .0
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn valid_email(email: &str) -> bool {
    let email = email.trim();
    email.len() <= 254
        && email.matches('@').count() == 1
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
        && !email.chars().any(char::is_whitespace)
}

async fn register(
    State(state): State<AppState>,
    connect: OptionalConnectInfo,
    Json(creds): Json<Credentials>,
) -> ApiResult<AuthResponse> {
    if !state.allow_registration {
        return Err(error(
            StatusCode::FORBIDDEN,
            "registration is disabled on this server",
        ));
    }
    if rate_limited(
        &state.register_attempts,
        &client_ip(&connect),
        REGISTER_MAX,
        REGISTER_WINDOW,
        true,
    ) {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many registrations; try again later",
        ));
    }
    if !valid_email(&creds.email)
        || creds.password.chars().count() < 12
        || creds.password.len() > MAX_ACCOUNT_PASSWORD_BYTES
    {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "email must be valid and account password 12-1024 characters",
        ));
    }
    // Argon2 runs on the blocking pool under a concurrency cap,
    // never on an async worker and never under the DB lock (#55).
    let permit = state
        .argon2_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| internal(ServerError::Hashing))?;
    let password = creds.password.clone();
    let password_hash = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        hash_password(&password)
    })
    .await
    .map_err(|_| internal(ServerError::Hashing))?
    .map_err(internal)?;
    let account_id = Uuid::new_v4();
    let mut db = state.db.checkout();
    let inserted = db.execute(
        "INSERT INTO accounts (id, email, password_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![
            account_id.to_string(),
            creds.email.trim().to_lowercase(),
            password_hash,
            chrono::Utc::now().to_rfc3339()
        ],
    );
    match inserted {
        Ok(_) => {}
        Err(e) if e.is_constraint_violation() => {
            return Err(error(StatusCode::CONFLICT, "email already registered"));
        }
        Err(e) => return Err(internal(ServerError::Db(e))),
    }
    let token = new_session(&mut db, account_id).map_err(internal)?;
    Ok(Json(AuthResponse { account_id, token }))
}

async fn login(
    State(state): State<AppState>,
    connect: OptionalConnectInfo,
    Json(creds): Json<Credentials>,
) -> ApiResult<AuthResponse> {
    let email = creds.email.trim().to_lowercase();
    if email.len() > 254 || creds.password.len() > MAX_ACCOUNT_PASSWORD_BYTES {
        // Bound rate-limit key size and Argon2 input (issue #55);
        // same generic error as bad credentials.
        return Err(error(StatusCode::UNAUTHORIZED, "invalid credentials"));
    }
    let key = format!("{email}|{}", client_ip(&connect));
    if rate_limited(
        &state.login_failures,
        &key,
        LOGIN_MAX_FAILURES,
        LOGIN_WINDOW,
        false,
    ) {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed logins; try again later",
        ));
    }
    // Fetch the hash, then release the DB lock before Argon2:
    // holding the global lock across verification serialized the
    // whole server behind every login attempt (issue #55).
    let row: Option<(String, String, Option<String>, Option<i64>)> = {
        let mut db = state.db.checkout();
        db.query_row(
            "SELECT id, password_hash, totp_secret, totp_last_step \
             FROM accounts WHERE email = ?1",
            params![email],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| internal(ServerError::Db(e)))?
    };
    let (account_id, password_hash, totp_secret, totp_last_step) = match row {
        Some((id, hash, secret, last)) => (Some(id), hash, secret, last),
        None => (None, state.dummy_hash.as_ref().clone(), None, None),
    };
    let permit = state
        .argon2_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| internal(ServerError::Hashing))?;
    let password = creds.password.clone();
    let verified = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verify_password(&password, &password_hash)
    })
    .await
    .unwrap_or(false);
    // TOTP second factor (issue #9): checked only after the
    // password verifies, and a missing/wrong/replayed code gets
    // the same generic error + rate-limit record as a bad
    // password, so the response never reveals which factor
    // failed or whether 2FA is enabled.
    let totp_step = match (&totp_secret, verified) {
        (Some(secret_b64), true) => {
            let secret = BASE64.decode(secret_b64).unwrap_or_default();
            creds.totp_code.as_deref().and_then(|code| {
                totp::verify(
                    &secret,
                    code,
                    chrono::Utc::now().timestamp(),
                    totp_last_step,
                )
            })
        }
        _ => None,
    };
    if !verified || account_id.is_none() || (totp_secret.is_some() && totp_step.is_none()) {
        rate_limited(
            &state.login_failures,
            &key,
            LOGIN_MAX_FAILURES,
            LOGIN_WINDOW,
            true,
        );
        return Err(error(StatusCode::UNAUTHORIZED, "invalid credentials"));
    }
    let account_id = account_id
        .and_then(|id| Uuid::parse_str(&id).ok())
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "invalid credentials"))?;
    lock(&state.login_failures).remove(&key);
    let mut db = state.db.checkout();
    if let Some(step) = totp_step {
        // Record the accepted step: the same code can never be
        // replayed inside its validity window.
        db.execute(
            "UPDATE accounts SET totp_last_step = ?1 WHERE id = ?2",
            params![step, account_id.to_string()],
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    }
    let token = new_session(&mut db, account_id).map_err(internal)?;
    Ok(Json(AuthResponse { account_id, token }))
}

/// Rotate the caller's session token (issue #9): mint a fresh
/// token bound to the same device/account and delete the old
/// one in the same lock, so the old token stops working the
/// moment the new one exists.
async fn rotate_session(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<AuthResponse> {
    let session = authenticate(&state, &headers)?;
    let old_token = bearer_token(&headers).expect("authenticated");
    let mut db = state.db.checkout();
    let token = new_session(&mut db, session.account_id).map_err(internal)?;
    if let Some(device_id) = session.device_id {
        db.execute(
            "UPDATE sessions SET device_id = ?1 WHERE token_hash = ?2",
            params![device_id.to_string(), token_hash(&token)],
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    }
    db.execute(
        "DELETE FROM sessions WHERE token_hash = ?1",
        params![token_hash(old_token)],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    Ok(Json(AuthResponse {
        account_id: session.account_id,
        token,
    }))
}

fn totp_state(
    db: &mut Db,
    account_id: Uuid,
) -> Result<(Option<String>, Option<String>, Option<i64>), (StatusCode, Json<serde_json::Value>)> {
    db.query_row(
        "SELECT totp_secret, totp_pending_secret, totp_last_step \
         FROM accounts WHERE id = ?1",
        params![account_id.to_string()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .map_err(|e| internal(ServerError::Db(e)))?
    .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "invalid token"))
}

async fn totp_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<TotpStatusResponse> {
    let session = authenticate(&state, &headers)?;
    let mut db = state.db.checkout();
    let (secret, pending, _) = totp_state(&mut db, session.account_id)?;
    Ok(Json(TotpStatusResponse {
        enabled: secret.is_some(),
        pending: pending.is_some(),
    }))
}

/// Issue a fresh enrollment secret. Re-enrolling replaces any
/// pending secret; an already-enabled secret stays active until
/// the new one is confirmed, so enrollment can never lock the
/// account out or silently drop the second factor.
async fn totp_enroll(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<TotpEnrollResponse> {
    let session = authenticate(&state, &headers)?;
    let mut secret = vec![0u8; totp::SECRET_BYTES];
    rand::rng().fill_bytes(&mut secret);
    let mut db = state.db.checkout();
    let email: Option<String> = db
        .query_row(
            "SELECT email FROM accounts WHERE id = ?1",
            params![session.account_id.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| internal(ServerError::Db(e)))?;
    db.execute(
        "UPDATE accounts SET totp_pending_secret = ?1 WHERE id = ?2",
        params![BASE64.encode(&secret), session.account_id.to_string()],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    let base32 = totp::base32_encode(&secret);
    let label = email.unwrap_or_else(|| "account".to_string());
    Ok(Json(TotpEnrollResponse {
        otpauth_url: format!(
            "otpauth://totp/Veyhost:{label}?secret={base32}&issuer=Veyhost&digits=6&period=30"
        ),
        secret: base32,
    }))
}

async fn totp_confirm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TotpCodeRequest>,
) -> ApiResult<TotpStatusResponse> {
    let session = authenticate(&state, &headers)?;
    let mut db = state.db.checkout();
    let (_, pending, _) = totp_state(&mut db, session.account_id)?;
    let Some(pending) = pending else {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "no TOTP enrollment in progress",
        ));
    };
    let secret = BASE64.decode(&pending).unwrap_or_default();
    let Some(step) = totp::verify(&secret, &req.code, chrono::Utc::now().timestamp(), None) else {
        return Err(error(StatusCode::UNAUTHORIZED, "invalid code"));
    };
    db.execute(
        "UPDATE accounts SET totp_secret = ?1, totp_pending_secret = NULL, \
         totp_last_step = ?2 WHERE id = ?3",
        params![pending, step, session.account_id.to_string()],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    Ok(Json(TotpStatusResponse {
        enabled: true,
        pending: false,
    }))
}

async fn totp_disable(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TotpCodeRequest>,
) -> ApiResult<TotpStatusResponse> {
    let session = authenticate(&state, &headers)?;
    let mut db = state.db.checkout();
    let (secret, _, last) = totp_state(&mut db, session.account_id)?;
    let Some(secret) = secret else {
        return Ok(Json(TotpStatusResponse {
            enabled: false,
            pending: false,
        }));
    };
    let secret = BASE64.decode(&secret).unwrap_or_default();
    if totp::verify(&secret, &req.code, chrono::Utc::now().timestamp(), last).is_none() {
        return Err(error(StatusCode::UNAUTHORIZED, "invalid code"));
    }
    db.execute(
        "UPDATE accounts SET totp_secret = NULL, totp_pending_secret = NULL, \
         totp_last_step = NULL WHERE id = ?1",
        params![session.account_id.to_string()],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    Ok(Json(TotpStatusResponse {
        enabled: false,
        pending: false,
    }))
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<serde_json::Value> {
    let _ = authenticate(&state, &headers)?;
    let token = bearer_token(&headers).expect("authenticated");
    let mut db = state.db.checkout();
    db.execute(
        "DELETE FROM sessions WHERE token_hash = ?1",
        params![token_hash(token)],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|t| !t.is_empty())
}

struct Session {
    account_id: Uuid,
    device_id: Option<Uuid>,
}

fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Session, (StatusCode, Json<serde_json::Value>)> {
    let token = bearer_token(headers)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
    let hash = token_hash(token);
    let mut db = state.db.checkout();
    let row: Option<(String, Option<String>, Option<String>)> = db
        .query_row(
            "SELECT account_id, device_id, expires_at FROM sessions WHERE token_hash = ?1",
            params![hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| internal(ServerError::Db(e)))?;
    let Some((account_id, device_id, expires_at)) = row else {
        return Err(error(StatusCode::UNAUTHORIZED, "invalid token"));
    };
    // Fail closed (issue #55): a NULL or unparseable expiry is an
    // expired session, never a session that lives forever.
    let expiry_ok = expires_at.as_deref().is_some_and(|expires_at| {
        chrono::DateTime::parse_from_rfc3339(expires_at)
            .is_ok_and(|t| t.with_timezone(&chrono::Utc) > chrono::Utc::now())
    });
    if !expiry_ok {
        let _ = db.execute("DELETE FROM sessions WHERE token_hash = ?1", params![hash]);
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "session expired; sign in again",
        ));
    }
    let device_id = device_id.and_then(|id| Uuid::parse_str(&id).ok());
    if let Some(device_id) = device_id {
        let revoked: Option<i64> = db
            .query_row(
                "SELECT revoked FROM devices WHERE id = ?1",
                params![device_id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| internal(ServerError::Db(e)))?;
        if revoked != Some(0) {
            return Err(error(StatusCode::UNAUTHORIZED, "device revoked"));
        }
        let _ = db.execute(
            "UPDATE devices SET last_seen_at = ?1 WHERE id = ?2",
            params![chrono::Utc::now().to_rfc3339(), device_id.to_string()],
        );
    }
    let _ = db.execute(
        "UPDATE sessions SET last_used_at = ?1 WHERE token_hash = ?2",
        params![chrono::Utc::now().to_rfc3339(), hash],
    );
    Ok(Session {
        account_id: Uuid::parse_str(&account_id)
            .map_err(|_| error(StatusCode::UNAUTHORIZED, "invalid token"))?,
        device_id,
    })
}

fn authenticate_device(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Uuid, Uuid), (StatusCode, Json<serde_json::Value>)> {
    let session = authenticate(state, headers)?;
    match session.device_id {
        Some(device_id) => Ok((session.account_id, device_id)),
        None => Err(error(
            StatusCode::FORBIDDEN,
            "register this device before syncing",
        )),
    }
}

async fn register_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterDeviceRequest>,
) -> ApiResult<DeviceResponse> {
    let session = authenticate(&state, &headers)?;
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "device name must be 1-80 characters",
        ));
    }
    let mut db = state.db.checkout();
    let now = chrono::Utc::now().to_rfc3339();
    let device_id = match req.device_id {
        Some(existing) => {
            let row: Option<(String, i64)> = db
                .query_row(
                    "SELECT account_id, revoked FROM devices WHERE id = ?1",
                    params![existing.to_string()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| internal(ServerError::Db(e)))?;
            match row {
                Some((owner, 0)) if owner == session.account_id.to_string() => {
                    db.execute(
                        "UPDATE devices SET name = ?1, last_seen_at = ?2 WHERE id = ?3",
                        params![name, now, existing.to_string()],
                    )
                    .map_err(|e| internal(ServerError::Db(e)))?;
                    existing
                }
                Some((_, revoked)) if revoked != 0 => {
                    return Err(error(StatusCode::FORBIDDEN, "device revoked"));
                }
                _ => {
                    return Err(error(
                        StatusCode::FORBIDDEN,
                        "device belongs to another account",
                    ));
                }
            }
        }
        None => {
            let devices: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM devices WHERE account_id = ?1",
                    params![session.account_id.to_string()],
                    |r| r.get(0),
                )
                .map_err(|e| internal(ServerError::Db(e)))?;
            if devices >= MAX_DEVICES_PER_ACCOUNT {
                return Err(error(
                    StatusCode::FORBIDDEN,
                    "device limit reached for this account",
                ));
            }
            let device_id = Uuid::new_v4();
            db.execute(
                "INSERT INTO devices (id, account_id, name, created_at, last_seen_at)
                 VALUES (?1, ?2, ?3, ?4, ?4)",
                params![
                    device_id.to_string(),
                    session.account_id.to_string(),
                    name,
                    now
                ],
            )
            .map_err(|e| internal(ServerError::Db(e)))?;
            device_id
        }
    };
    let token = bearer_token(&headers).expect("authenticated");
    db.execute(
        "UPDATE sessions SET device_id = ?1 WHERE token_hash = ?2",
        params![device_id.to_string(), token_hash(token)],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    Ok(Json(DeviceResponse { device_id }))
}

async fn list_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<DeviceListResponse> {
    let session = authenticate(&state, &headers)?;
    let mut db = state.db.checkout();
    let rows = db
        .query_all(
            "SELECT id, name, created_at, last_seen_at, revoked FROM devices
             WHERE account_id = ?1 ORDER BY created_at ASC",
            params![session.account_id.to_string()],
            |r| {
                Ok((
                    r.get::<String>(0)?,
                    r.get::<String>(1)?,
                    r.get::<String>(2)?,
                    r.get::<Option<String>>(3)?,
                    r.get::<i64>(4)?,
                ))
            },
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    let parse_ts = |s: &str| {
        chrono::DateTime::parse_from_rfc3339(s)
            .map(|t| t.with_timezone(&chrono::Utc))
            .unwrap_or_else(|_| chrono::Utc::now())
    };
    Ok(Json(DeviceListResponse {
        devices: rows
            .into_iter()
            .map(|(id, name, created_at, last_seen_at, revoked)| DeviceInfo {
                device_id: Uuid::parse_str(&id).unwrap_or_default(),
                name,
                created_at: parse_ts(&created_at),
                last_seen_at: last_seen_at.as_deref().map(parse_ts),
                revoked: revoked != 0,
            })
            .collect(),
    }))
}

async fn revoke_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(device_id): Path<Uuid>,
) -> ApiResult<serde_json::Value> {
    let session = authenticate(&state, &headers)?;
    let mut db = state.db.checkout();
    let updated = db
        .execute(
            "UPDATE devices SET revoked = 1 WHERE id = ?1 AND account_id = ?2",
            params![device_id.to_string(), session.account_id.to_string()],
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    if updated == 0 {
        return Err(error(StatusCode::NOT_FOUND, "device not found"));
    }
    db.execute(
        "DELETE FROM sessions WHERE device_id = ?1",
        params![device_id.to_string()],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

fn vault_info(db: &mut Db, vault_id: Uuid) -> Result<Option<VaultInfo>, ServerError> {
    let row: Option<(i64, Option<String>, Option<String>)> = db
        .query_row(
            "SELECT revision, wrapped_key, recovery_wrapped FROM vaults WHERE id = ?1",
            params![vault_id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(
        row.map(|(revision, wrapped_key, recovery_wrapped)| VaultInfo {
            vault_id,
            revision: revision as u64,
            wrapped_key: wrapped_key.and_then(|s| serde_json::from_str(&s).ok()),
            recovery_wrapped: recovery_wrapped.and_then(|s| serde_json::from_str(&s).ok()),
        }),
    )
}

async fn create_vault(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateVaultRequest>,
) -> ApiResult<VaultInfo> {
    let session = authenticate(&state, &headers)?;
    let mut db = state.db.checkout();
    // Ownership pre-check: never touch another account's vault row,
    // and never let the personal wrapped-key slots land on a team
    // vault (team keys are wrapped per member, not by password).
    let existing: Option<(String, String)> = db
        .query_row(
            "SELECT account_id, kind FROM vaults WHERE id = ?1",
            params![req.vault_id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| internal(ServerError::Db(e)))?;
    let is_new_vault = existing.is_none();
    if let Some((owner, kind)) = existing {
        if kind == "team" {
            return Err(error(
                StatusCode::FORBIDDEN,
                "team vault keys are wrapped per member, not by password",
            ));
        }
        if owner != session.account_id.to_string() {
            return Err(error(
                StatusCode::FORBIDDEN,
                "vault belongs to another account",
            ));
        }
    }
    if is_new_vault {
        let vaults: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM vaults WHERE account_id = ?1 AND kind = 'personal'",
                params![session.account_id.to_string()],
                |r| r.get(0),
            )
            .map_err(|e| internal(ServerError::Db(e)))?;
        if vaults >= MAX_PERSONAL_VAULTS_PER_ACCOUNT {
            return Err(error(
                StatusCode::FORBIDDEN,
                "vault limit reached for this account",
            ));
        }
    }
    let wrapped = req
        .wrapped_key
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| internal(ServerError::Hashing))?;
    let recovery = req
        .recovery_wrapped
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| internal(ServerError::Hashing))?;
    if wrapped.as_ref().is_some_and(|w| w.len() > 4096)
        || recovery.as_ref().is_some_and(|w| w.len() > 4096)
    {
        return Err(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "wrapped key too large",
        ));
    }
    db.execute(
        "INSERT INTO vaults (id, account_id, wrapped_key, recovery_wrapped)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET
            wrapped_key = COALESCE(excluded.wrapped_key, vaults.wrapped_key),
            recovery_wrapped = COALESCE(excluded.recovery_wrapped, vaults.recovery_wrapped)",
        params![
            req.vault_id.to_string(),
            session.account_id.to_string(),
            wrapped,
            recovery
        ],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    let info = vault_info(&mut db, req.vault_id)
        .map_err(internal)?
        .expect("just inserted");
    Ok(Json(info))
}

async fn list_vaults(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<VaultListResponse> {
    let session = authenticate(&state, &headers)?;
    let mut db = state.db.checkout();
    let ids: Vec<String> = db
        .query_all(
            "SELECT id FROM vaults WHERE account_id = ?1 AND kind = 'personal'
             ORDER BY id ASC",
            params![session.account_id.to_string()],
            |r| r.get(0),
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    let mut vaults = Vec::new();
    for id in ids {
        let id = Uuid::parse_str(&id).expect("stored uuid");
        if let Some(info) = vault_info(&mut db, id).map_err(internal)? {
            vaults.push(info);
        }
    }
    Ok(Json(VaultListResponse { vaults }))
}

/// What this account may do in a vault: personal vaults belong to
/// their owner; team vaults to active members with their role.
/// Invited (not yet accepted) members get nothing — no records, no
/// wrapped key — until they accept.
struct VaultAccess {
    team: bool,
    role: Role,
    key_epoch: u64,
}

fn vault_access(
    db: &mut Db,
    account_id: Uuid,
    vault_id: Uuid,
) -> Result<VaultAccess, (StatusCode, Json<serde_json::Value>)> {
    let row: Option<(String, String, i64)> = db
        .query_row(
            "SELECT account_id, kind, key_epoch FROM vaults WHERE id = ?1",
            params![vault_id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| internal(ServerError::Db(e)))?;
    let Some((owner, kind, key_epoch)) = row else {
        return Err(error(StatusCode::FORBIDDEN, "vault not accessible"));
    };
    if kind != "team" {
        if owner == account_id.to_string() {
            return Ok(VaultAccess {
                team: false,
                role: Role::Owner,
                key_epoch: key_epoch as u64,
            });
        }
        return Err(error(StatusCode::FORBIDDEN, "vault not accessible"));
    }
    let member: Option<(String, String)> = db
        .query_row(
            "SELECT role, status FROM vault_members
             WHERE vault_id = ?1 AND account_id = ?2",
            params![vault_id.to_string(), account_id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| internal(ServerError::Db(e)))?;
    match member {
        Some((role, status)) if status == "active" => Ok(VaultAccess {
            team: true,
            role: parse_role(&role),
            key_epoch: key_epoch as u64,
        }),
        _ => Err(error(StatusCode::FORBIDDEN, "vault not accessible")),
    }
}

fn parse_role(role: &str) -> Role {
    match role {
        "owner" => Role::Owner,
        "admin" => Role::Admin,
        "editor" => Role::Editor,
        _ => Role::Viewer,
    }
}

fn role_str(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Admin => "admin",
        Role::Editor => "editor",
        Role::Viewer => "viewer",
    }
}

/// A sharing public key is 32 bytes of base64 and not the all-zero
/// small-order point. (Full contributory check happens client-side
/// at wrap time; this keeps garbage out of the directory.)
fn valid_sharing_public_key(public_key_b64: &str) -> bool {
    BASE64
        .decode(public_key_b64)
        .is_ok_and(|bytes| bytes.len() == 32 && bytes.iter().any(|b| *b != 0))
}

/// A wrapped team key: 32-byte ephemeral public key, 24-byte nonce,
/// 48-byte ciphertext (32-byte key + 16-byte AEAD tag).
fn valid_member_wrapped_key(wrapped: &veyhost_vault::MemberWrappedKey) -> bool {
    valid_sharing_public_key(&wrapped.ephemeral_public_b64)
        && BASE64
            .decode(&wrapped.wrapped.nonce_b64)
            .is_ok_and(|bytes| bytes.len() == 24)
        && BASE64
            .decode(&wrapped.wrapped.ciphertext_b64)
            .is_ok_and(|bytes| bytes.len() == 48)
}

fn members_of(db: &mut Db, vault_id: Uuid) -> Result<Vec<MemberInfo>, ServerError> {
    let rows = db.query_all(
        "SELECT m.account_id, a.email, m.role, m.status, a.sharing_public_key
         FROM vault_members m JOIN accounts a ON a.id = m.account_id
         WHERE m.vault_id = ?1
         ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1
                  WHEN 'editor' THEN 2 ELSE 3 END, a.email ASC",
        params![vault_id.to_string()],
        |r| {
            Ok((
                r.get::<String>(0)?,
                r.get::<String>(1)?,
                r.get::<String>(2)?,
                r.get::<String>(3)?,
                r.get::<Option<String>>(4)?,
            ))
        },
    )?;
    Ok(rows
        .into_iter()
        .map(
            |(account_id, email, role, status, public_key_b64)| MemberInfo {
                account_id: Uuid::parse_str(&account_id).unwrap_or_default(),
                email,
                role: parse_role(&role),
                status: if status == "active" {
                    MemberStatus::Active
                } else {
                    MemberStatus::Invited
                },
                public_key_b64,
            },
        )
        .collect())
}

/// The team vault as this account may see it. Pending invites see
/// only the offer (inviter + role); the wrapped key and member list
/// are released on accept.
/// (role, status, wrapped_key, key_epoch, revision, inviter email,
/// inviter account id, inviter sharing public key)
type TeamVaultRow = (
    String,
    String,
    Option<String>,
    i64,
    i64,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn team_vault_info(
    db: &mut Db,
    account_id: Uuid,
    vault_id: Uuid,
) -> Result<Option<TeamVaultInfo>, ServerError> {
    let row: Option<TeamVaultRow> = db
        .query_row(
            "SELECT m.role, m.status, m.wrapped_key, v.key_epoch, v.revision,
                    (SELECT email FROM accounts WHERE id = m.invited_by),
                    m.invited_by,
                    (SELECT sharing_public_key FROM accounts WHERE id = m.invited_by)
             FROM vault_members m JOIN vaults v ON v.id = m.vault_id
             WHERE m.vault_id = ?1 AND m.account_id = ?2 AND v.kind = 'team'",
            params![vault_id.to_string(), account_id.to_string()],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()?;
    let Some((
        role,
        status,
        wrapped_key,
        key_epoch,
        revision,
        invited_by_email,
        invited_by,
        invited_by_key,
    )) = row
    else {
        return Ok(None);
    };
    let active = status == "active";
    Ok(Some(TeamVaultInfo {
        vault_id,
        role: parse_role(&role),
        status: if active {
            MemberStatus::Active
        } else {
            MemberStatus::Invited
        },
        key_epoch: key_epoch as u64,
        revision: revision as u64,
        wrapped_key: if active {
            wrapped_key.and_then(|s| serde_json::from_str(&s).ok())
        } else {
            None
        },
        members: if active {
            members_of(db, vault_id)?
        } else {
            Vec::new()
        },
        invited_by_email: if active { None } else { invited_by_email },
        // The invitee pins the inviter's key before accepting
        // (issue #44); active members see the member list instead.
        invited_by_account_id: if active {
            None
        } else {
            invited_by.and_then(|id| Uuid::parse_str(&id).ok())
        },
        invited_by_public_key_b64: if active { None } else { invited_by_key },
    }))
}

fn member_row(
    db: &mut Db,
    vault_id: Uuid,
    account_id: Uuid,
) -> Result<Option<(Role, MemberStatus)>, ServerError> {
    let row: Option<(String, String)> = db
        .query_row(
            "SELECT role, status FROM vault_members
             WHERE vault_id = ?1 AND account_id = ?2",
            params![vault_id.to_string(), account_id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(row.map(|(role, status)| {
        (
            parse_role(&role),
            if status == "active" {
                MemberStatus::Active
            } else {
                MemberStatus::Invited
            },
        )
    }))
}

/// The actor must be an active member; returns their role.
fn require_active_member(
    db: &mut Db,
    account_id: Uuid,
    vault_id: Uuid,
) -> Result<Role, (StatusCode, Json<serde_json::Value>)> {
    match member_row(db, vault_id, account_id).map_err(internal)? {
        Some((role, MemberStatus::Active)) => Ok(role),
        _ => Err(error(StatusCode::FORBIDDEN, "vault not accessible")),
    }
}

async fn publish_sharing_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PublishSharingKeyRequest>,
) -> ApiResult<SharingKeyResponse> {
    let session = authenticate(&state, &headers)?;
    if !valid_sharing_public_key(&req.public_key_b64) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "sharing public key must be 32 bytes, base64",
        ));
    }
    let mut db = state.db.checkout();
    let (email, existing): (String, Option<String>) = db
        .query_row(
            "SELECT email, sharing_public_key FROM accounts WHERE id = ?1",
            params![session.account_id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    let replaced = existing
        .as_deref()
        .is_some_and(|existing| existing != req.public_key_b64);
    if replaced && !req.replace_existing {
        // Replacing the key strands every wrapped team key
        // addressed to the old one. Refuse while memberships exist
        // unless this is the explicit recovery flow (issue #56):
        // a fresh device that has not pulled the synced sharing
        // identity yet must not clobber it by accident. The same
        // key re-published (another device) is always fine.
        let memberships: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM vault_members WHERE account_id = ?1",
                params![session.account_id.to_string()],
                |r| r.get(0),
            )
            .map_err(|e| internal(ServerError::Db(e)))?;
        if memberships > 0 {
            return Err(error(
                StatusCode::CONFLICT,
                "a different sharing key is already published for this account; \
                 replacing it would break team vault access. If the old sharing \
                 secret is lost, use sharing-key recovery, then ask an owner or \
                 admin of each team vault to re-wrap its key for the new key",
            ));
        }
    }
    db.execute(
        "UPDATE accounts SET sharing_public_key = ?1 WHERE id = ?2",
        params![req.public_key_b64, session.account_id.to_string()],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    Ok(Json(SharingKeyResponse {
        account_id: session.account_id,
        email,
        public_key_b64: req.public_key_b64,
        replaced,
    }))
}

#[derive(serde::Deserialize)]
struct SharingKeyQuery {
    email: String,
}

async fn sharing_key_for_email(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SharingKeyQuery>,
) -> ApiResult<SharingKeyResponse> {
    let _session = authenticate(&state, &headers)?;
    let email = query.email.trim().to_lowercase();
    let mut db = state.db.checkout();
    let row: Option<(String, Option<String>)> = db
        .query_row(
            "SELECT id, sharing_public_key FROM accounts WHERE email = ?1",
            params![email],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| internal(ServerError::Db(e)))?;
    match row {
        Some((account_id, Some(public_key_b64))) => Ok(Json(SharingKeyResponse {
            account_id: Uuid::parse_str(&account_id).unwrap_or_default(),
            email,
            public_key_b64,
            replaced: false,
        })),
        // Unknown email and no-key-yet look identical on purpose.
        _ => Err(error(
            StatusCode::NOT_FOUND,
            "no account with a sharing key for that email — they need to sign in              to sync once before they can be invited",
        )),
    }
}

async fn create_team_vault(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateTeamVaultRequest>,
) -> ApiResult<TeamVaultInfo> {
    let session = authenticate(&state, &headers)?;
    if !valid_member_wrapped_key(&req.wrapped_key) {
        return Err(error(StatusCode::BAD_REQUEST, "malformed wrapped key"));
    }
    let mut db = state.db.checkout();
    let mut tx = db.transaction().map_err(|e| internal(ServerError::Db(e)))?;
    let exists: Option<String> = tx
        .query_row(
            "SELECT kind FROM vaults WHERE id = ?1",
            params![req.vault_id.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| internal(ServerError::Db(e)))?;
    if exists.is_some() {
        return Err(error(StatusCode::CONFLICT, "vault id already exists"));
    }
    let owned: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM vault_members
             WHERE account_id = ?1 AND role = 'owner'",
            params![session.account_id.to_string()],
            |r| r.get(0),
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    if owned >= MAX_TEAM_VAULTS_PER_ACCOUNT {
        return Err(error(
            StatusCode::FORBIDDEN,
            "team vault limit reached for this account",
        ));
    }
    let wrapped =
        serde_json::to_string(&req.wrapped_key).map_err(|_| internal(ServerError::Hashing))?;
    // A second server process can win the race between the
    // existence check and this insert on PostgreSQL; that is the
    // same 409, not a 500.
    match tx.execute(
        "INSERT INTO vaults (id, account_id, kind, key_epoch) VALUES (?1, ?2, 'team', 1)",
        params![req.vault_id.to_string(), session.account_id.to_string()],
    ) {
        Ok(_) => {}
        Err(e) if e.is_constraint_violation() => {
            return Err(error(StatusCode::CONFLICT, "vault id already exists"));
        }
        Err(e) => return Err(internal(ServerError::Db(e))),
    }
    tx.execute(
        "INSERT INTO vault_members
             (vault_id, account_id, role, status, wrapped_key, invited_by, created_at)
         VALUES (?1, ?2, 'owner', 'active', ?3, NULL, ?4)",
        params![
            req.vault_id.to_string(),
            session.account_id.to_string(),
            wrapped,
            chrono::Utc::now().to_rfc3339()
        ],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    let info = team_vault_info(&mut tx, session.account_id, req.vault_id)
        .map_err(internal)?
        .expect("just created");
    tx.commit().map_err(|e| internal(ServerError::Db(e)))?;
    Ok(Json(info))
}

async fn list_team_vaults(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<TeamVaultListResponse> {
    let session = authenticate(&state, &headers)?;
    let mut db = state.db.checkout();
    let ids: Vec<String> = db
        .query_all(
            "SELECT m.vault_id FROM vault_members m
             JOIN vaults v ON v.id = m.vault_id
             WHERE m.account_id = ?1 AND v.kind = 'team'
             ORDER BY m.created_at ASC, m.vault_id ASC",
            params![session.account_id.to_string()],
            |r| r.get(0),
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    let mut vaults = Vec::new();
    for id in ids {
        let id = Uuid::parse_str(&id).expect("stored uuid");
        if let Some(info) = team_vault_info(&mut db, session.account_id, id).map_err(internal)? {
            vaults.push(info);
        }
    }
    Ok(Json(TeamVaultListResponse { vaults }))
}

async fn get_team_vault(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(vault_id): Path<Uuid>,
) -> ApiResult<TeamVaultInfo> {
    let session = authenticate(&state, &headers)?;
    let mut db = state.db.checkout();
    match team_vault_info(&mut db, session.account_id, vault_id).map_err(internal)? {
        Some(info) => Ok(Json(info)),
        None => Err(error(StatusCode::FORBIDDEN, "vault not accessible")),
    }
}

async fn invite_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(vault_id): Path<Uuid>,
    Json(req): Json<InviteMemberRequest>,
) -> ApiResult<TeamVaultInfo> {
    let session = authenticate(&state, &headers)?;
    if !valid_member_wrapped_key(&req.wrapped_key) {
        return Err(error(StatusCode::BAD_REQUEST, "malformed wrapped key"));
    }
    let email = req.email.trim().to_lowercase();
    if !valid_email(&email) {
        return Err(error(StatusCode::BAD_REQUEST, "invite email is not valid"));
    }
    let mut db = state.db.checkout();
    let actor_role = require_active_member(&mut db, session.account_id, vault_id)?;
    if !actor_role.can_assign(None, req.role) {
        return Err(error(
            StatusCode::FORBIDDEN,
            "your role cannot invite a member with that role",
        ));
    }
    let invitee: Option<(String, Option<String>)> = db
        .query_row(
            "SELECT id, sharing_public_key FROM accounts WHERE email = ?1",
            params![email],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| internal(ServerError::Db(e)))?;
    let Some((invitee_id, Some(_public_key))) = invitee else {
        return Err(error(
            StatusCode::NOT_FOUND,
            "no account with a sharing key for that email — they need to sign in              to sync once before they can be invited",
        ));
    };
    if invitee_id == session.account_id.to_string() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "you are already a member of this vault",
        ));
    }
    let invitee_id = Uuid::parse_str(&invitee_id).expect("stored uuid");
    if member_row(&mut db, vault_id, invitee_id)
        .map_err(internal)?
        .is_some()
    {
        return Err(error(
            StatusCode::CONFLICT,
            "that account is already a member or invited",
        ));
    }
    let members: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM vault_members WHERE vault_id = ?1",
            params![vault_id.to_string()],
            |r| r.get(0),
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    if members >= MAX_MEMBERS_PER_VAULT {
        return Err(error(StatusCode::FORBIDDEN, "member limit reached"));
    }
    let wrapped =
        serde_json::to_string(&req.wrapped_key).map_err(|_| internal(ServerError::Hashing))?;
    db.execute(
        "INSERT INTO vault_members
             (vault_id, account_id, role, status, wrapped_key, invited_by, created_at)
         VALUES (?1, ?2, ?3, 'invited', ?4, ?5, ?6)",
        params![
            vault_id.to_string(),
            invitee_id.to_string(),
            role_str(req.role),
            wrapped,
            session.account_id.to_string(),
            chrono::Utc::now().to_rfc3339()
        ],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    let info = team_vault_info(&mut db, session.account_id, vault_id)
        .map_err(internal)?
        .expect("actor is a member");
    Ok(Json(info))
}

async fn accept_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(vault_id): Path<Uuid>,
) -> ApiResult<TeamVaultInfo> {
    let session = authenticate(&state, &headers)?;
    let mut db = state.db.checkout();
    let updated = db
        .execute(
            "UPDATE vault_members SET status = 'active'
             WHERE vault_id = ?1 AND account_id = ?2 AND status = 'invited'",
            params![vault_id.to_string(), session.account_id.to_string()],
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    if updated == 0 {
        return Err(error(
            StatusCode::FORBIDDEN,
            "no pending invite for this account",
        ));
    }
    let info = team_vault_info(&mut db, session.account_id, vault_id)
        .map_err(internal)?
        .expect("just accepted");
    Ok(Json(info))
}

async fn decline_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(vault_id): Path<Uuid>,
) -> ApiResult<serde_json::Value> {
    let session = authenticate(&state, &headers)?;
    let mut db = state.db.checkout();
    // Declining deletes the invite row and its wrapped key. The
    // key was never released, so no rotation is needed.
    let deleted = db
        .execute(
            "DELETE FROM vault_members
             WHERE vault_id = ?1 AND account_id = ?2 AND status = 'invited'",
            params![vault_id.to_string(), session.account_id.to_string()],
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    if deleted == 0 {
        return Err(error(
            StatusCode::FORBIDDEN,
            "no pending invite for this account",
        ));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn change_member_role(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((vault_id, account_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<ChangeRoleRequest>,
) -> ApiResult<ChangeRoleResponse> {
    // A demotion rotation carries records from a device, so it
    // needs the device-bound session; plain role changes keep
    // working with any session.
    let (actor_id, device_id) = if req.rotation.is_some() {
        let (actor, device) = authenticate_device(&state, &headers)?;
        (actor, Some(device))
    } else {
        (authenticate(&state, &headers)?.account_id, None)
    };
    let mut db = state.db.checkout();
    let actor_role = require_active_member(&mut db, actor_id, vault_id)?;
    let Some((target_role, target_status)) =
        member_row(&mut db, vault_id, account_id).map_err(internal)?
    else {
        return Err(error(StatusCode::NOT_FOUND, "member not found"));
    };
    if !actor_role.can_assign(Some(target_role), req.role) {
        return Err(error(
            StatusCode::FORBIDDEN,
            "your role cannot change that member to that role",
        ));
    }
    // Demoting an active member without rotation would leave them
    // holding the current team key at their old privilege level
    // forever (issue #56). Rotation wraps for every member,
    // including the demoted one at their new role.
    let demotion = target_status == MemberStatus::Active && req.role < target_role;
    let rotation_response = match (&req.rotation, demotion) {
        (None, true) => {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "demoting an active member requires key rotation; \
                 update the client and retry",
            ));
        }
        (Some(_), false) => {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "key rotation is only for demoting an active member",
            ));
        }
        (Some(rotation), true) => {
            let device_id = device_id.expect("rotation implies device session");
            validate_rotation_payload(rotation, vault_id, device_id)?;
            let all_members: Vec<Uuid> = members_of(&mut db, vault_id)
                .map_err(internal)?
                .into_iter()
                .map(|m| m.account_id)
                .collect();
            Some(apply_rotation(
                &mut db,
                vault_id,
                rotation,
                &all_members,
                None,
                Some((account_id, req.role)),
            )?)
        }
        (None, false) => {
            db.execute(
                "UPDATE vault_members SET role = ?1 WHERE vault_id = ?2 AND account_id = ?3",
                params![
                    role_str(req.role),
                    vault_id.to_string(),
                    account_id.to_string()
                ],
            )
            .map_err(|e| internal(ServerError::Db(e)))?;
            None
        }
    };
    let info = team_vault_info(&mut db, actor_id, vault_id)
        .map_err(internal)?
        .ok_or_else(|| error(StatusCode::FORBIDDEN, "vault not accessible"))?;
    Ok(Json(ChangeRoleResponse {
        info,
        rotation: rotation_response,
    }))
}

/// Re-wrap the team key for a member who recovered their sharing
/// identity (issue #56). Owner/admin only; the blob is produced
/// client-side after fingerprint verification, the server cannot
/// tell a good wrap from a bad one — it only gates who may store
/// it. No rotation: this is for a lost secret, not a compromised
/// one (that is removal + rotation).
async fn rewrap_member_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((vault_id, account_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<RewrapMemberKeyRequest>,
) -> ApiResult<TeamVaultInfo> {
    let session = authenticate(&state, &headers)?;
    if !valid_member_wrapped_key(&req.wrapped_key) {
        return Err(error(StatusCode::BAD_REQUEST, "malformed wrapped key"));
    }
    if account_id == session.account_id {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "you cannot re-wrap the team key for yourself; ask another owner or admin",
        ));
    }
    let mut db = state.db.checkout();
    let actor_role = require_active_member(&mut db, session.account_id, vault_id)?;
    if !actor_role.can_manage_members() {
        return Err(error(
            StatusCode::FORBIDDEN,
            "only an owner or admin can re-wrap a member's team key",
        ));
    }
    if member_row(&mut db, vault_id, account_id)
        .map_err(internal)?
        .is_none()
    {
        return Err(error(StatusCode::NOT_FOUND, "member not found"));
    }
    let wrapped =
        serde_json::to_string(&req.wrapped_key).map_err(|_| internal(ServerError::Hashing))?;
    db.execute(
        "UPDATE vault_members SET wrapped_key = ?1 WHERE vault_id = ?2 AND account_id = ?3",
        params![wrapped, vault_id.to_string(), account_id.to_string()],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    let info = team_vault_info(&mut db, session.account_id, vault_id)
        .map_err(internal)?
        .ok_or_else(|| error(StatusCode::FORBIDDEN, "vault not accessible"))?;
    Ok(Json(info))
}

async fn cancel_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((vault_id, account_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<TeamVaultInfo> {
    let session = authenticate(&state, &headers)?;
    let mut db = state.db.checkout();
    let actor_role = require_active_member(&mut db, session.account_id, vault_id)?;
    let Some((target_role, target_status)) =
        member_row(&mut db, vault_id, account_id).map_err(internal)?
    else {
        return Err(error(StatusCode::NOT_FOUND, "member not found"));
    };
    if target_status != MemberStatus::Invited {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "active members are removed with key rotation, not cancelled",
        ));
    }
    if !actor_role.can_remove(target_role) {
        return Err(error(
            StatusCode::FORBIDDEN,
            "your role cannot cancel that invite",
        ));
    }
    db.execute(
        "DELETE FROM vault_members WHERE vault_id = ?1 AND account_id = ?2",
        params![vault_id.to_string(), account_id.to_string()],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    let info = team_vault_info(&mut db, session.account_id, vault_id)
        .map_err(internal)?
        .expect("actor is a member");
    Ok(Json(info))
}

/// Remove an active member with atomic key rotation. See
/// `RemoveMemberRequest` in veyhost-sync for the protocol; every
/// check runs before the transaction writes anything, and the
/// transaction makes record replacement + epoch bump + wrapped-key
/// replacement + membership deletion all-or-nothing.
async fn remove_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((vault_id, account_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<RemoveMemberRequest>,
) -> ApiResult<RemoveMemberResponse> {
    let (actor_id, device_id) = authenticate_device(&state, &headers)?;
    validate_rotation_payload(&req, vault_id, device_id)?;
    let mut db = state.db.checkout();
    let actor_role = require_active_member(&mut db, actor_id, vault_id)?;
    let Some((target_role, target_status)) =
        member_row(&mut db, vault_id, account_id).map_err(internal)?
    else {
        return Err(error(StatusCode::NOT_FOUND, "member not found"));
    };
    if target_status != MemberStatus::Active {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "pending invites are cancelled, not removed with rotation",
        ));
    }
    if !actor_role.can_remove(target_role) {
        return Err(error(
            StatusCode::FORBIDDEN,
            "your role cannot remove that member",
        ));
    }
    let remaining: Vec<Uuid> = members_of(&mut db, vault_id)
        .map_err(internal)?
        .into_iter()
        .map(|m| m.account_id)
        .filter(|id| *id != account_id)
        .collect();
    let response = apply_rotation(&mut db, vault_id, &req, &remaining, Some(account_id), None)?;
    Ok(Json(response))
}

/// Validate a rotation payload's shape (shared by member removal
/// and demotion, issue #56).
fn validate_rotation_payload(
    req: &RemoveMemberRequest,
    vault_id: Uuid,
    device_id: Uuid,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if req.records.len() > MAX_ROTATION_RECORDS {
        return Err(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too many records in one rotation",
        ));
    }
    for record in &req.records {
        if record.vault_id != vault_id
            || record.format_version != veyhost_sync::RECORD_FORMAT_CURRENT
            || record.updated_by_device != device_id
            || record.ciphertext_b64.len() > MAX_CIPHERTEXT_B64
            || record.ciphertext_b64.is_empty()
            || record.nonce_b64.len() > 128
        {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "rotation records must be records of this vault from this device",
            ));
        }
    }
    for wrap in &req.wrapped_keys {
        if !valid_member_wrapped_key(&wrap.wrapped_key) {
            return Err(error(StatusCode::BAD_REQUEST, "malformed wrapped key"));
        }
    }
    Ok(())
}

/// Apply a key rotation atomically: exact record set re-encrypted
/// under the new key, epoch bump, wraps for exactly
/// `wrap_targets`, plus the membership change (removal or
/// demotion) in the same transaction. Every check runs before the
/// transaction writes anything.
fn apply_rotation(
    db: &mut Db,
    vault_id: Uuid,
    req: &RemoveMemberRequest,
    wrap_targets: &[Uuid],
    remove_account: Option<Uuid>,
    role_change: Option<(Uuid, Role)>,
) -> Result<RemoveMemberResponse, (StatusCode, Json<serde_json::Value>)> {
    // Transaction first, then the vault row lock: on PostgreSQL
    // this serializes rotation against pushes/rotations from
    // other server processes, so the epoch and record-set checks
    // below read state nobody else can change underneath us.
    // (SQLite: BEGIN IMMEDIATE already holds the writer lock.)
    // Early returns drop the guard and roll back.
    let mut tx = db.transaction().map_err(|e| internal(ServerError::Db(e)))?;
    tx.lock_vault_row(&vault_id.to_string())
        .map_err(|e| internal(ServerError::Db(e)))?;
    let (key_epoch, mut vault_revision): (i64, i64) = tx
        .query_row(
            "SELECT key_epoch, revision FROM vaults WHERE id = ?1",
            params![vault_id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    if req.new_epoch != key_epoch as u64 + 1 {
        return Err(error(
            StatusCode::CONFLICT,
            "key epoch changed; refresh and retry",
        ));
    }
    // Wrapped keys must cover exactly the expected members.
    let remaining: Vec<Uuid> = wrap_targets.to_vec();
    let mut wrapped_for: Vec<Uuid> = req.wrapped_keys.iter().map(|w| w.account_id).collect();
    wrapped_for.sort();
    let mut remaining_sorted = remaining.clone();
    remaining_sorted.sort();
    if wrapped_for != remaining_sorted {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "wrapped keys must cover exactly the expected members",
        ));
    }
    // Records must be exactly the stored set — live records and
    // authenticated tombstones alike, so every record ends up
    // under the new key (issue #45) — each based on its current
    // revision (a concurrent edit aborts the rotation).
    let live: Vec<(String, String, i64, i64)> = tx
        .query_all(
            "SELECT id, kind, revision, deleted FROM records
             WHERE vault_id = ?1",
            params![vault_id.to_string()],
            |r| {
                Ok((
                    r.get::<String>(0)?,
                    r.get::<String>(1)?,
                    r.get::<i64>(2)?,
                    r.get::<i64>(3)?,
                ))
            },
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    if live.len() != req.records.len() {
        return Err(error(
            StatusCode::CONFLICT,
            "record set changed; refresh and retry",
        ));
    }
    for record in &req.records {
        let kind = serde_json::to_value(record.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        let matches = live.iter().any(|(id, live_kind, revision, deleted)| {
            *id == record.id.to_string()
                && *live_kind == kind
                && *revision == record.base_revision as i64
                && (*deleted != 0) == record.deleted
        });
        if !matches {
            return Err(error(
                StatusCode::CONFLICT,
                "a record changed during rotation; refresh and retry",
            ));
        }
    }
    let mut revisions = Vec::new();
    for record in &req.records {
        vault_revision += 1;
        tx.execute(
            "UPDATE records SET revision = ?1, nonce_b64 = ?2, ciphertext_b64 = ?3,
                    updated_at = ?4, updated_by_device = ?5,
                    format_version = ?6, base_revision = ?7
             WHERE vault_id = ?8 AND id = ?9",
            params![
                vault_revision,
                record.nonce_b64,
                record.ciphertext_b64,
                record.updated_at.to_rfc3339(),
                record.updated_by_device.to_string(),
                record.format_version as i64,
                record.base_revision as i64,
                vault_id.to_string(),
                record.id.to_string(),
            ],
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
        revisions.push(RecordRevision {
            id: record.id,
            revision: vault_revision as u64,
        });
    }
    tx.execute(
        "UPDATE vaults SET revision = ?1, key_epoch = ?2 WHERE id = ?3",
        params![vault_revision, req.new_epoch as i64, vault_id.to_string()],
    )
    .map_err(|e| internal(ServerError::Db(e)))?;
    for wrap in &req.wrapped_keys {
        let wrapped =
            serde_json::to_string(&wrap.wrapped_key).map_err(|_| internal(ServerError::Hashing))?;
        tx.execute(
            "UPDATE vault_members SET wrapped_key = ?1
             WHERE vault_id = ?2 AND account_id = ?3",
            params![wrapped, vault_id.to_string(), wrap.account_id.to_string()],
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    }
    // Membership change rides in the same transaction: removal
    // deletes the row, demotion updates its role — never one
    // without the rotation (issue #56).
    if let Some(remove_account) = remove_account {
        tx.execute(
            "DELETE FROM vault_members WHERE vault_id = ?1 AND account_id = ?2",
            params![vault_id.to_string(), remove_account.to_string()],
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    }
    if let Some((role_account, role)) = role_change {
        tx.execute(
            "UPDATE vault_members SET role = ?1 WHERE vault_id = ?2 AND account_id = ?3",
            params![
                role_str(role),
                vault_id.to_string(),
                role_account.to_string()
            ],
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    }
    tx.commit().map_err(|e| internal(ServerError::Db(e)))?;
    Ok(RemoveMemberResponse {
        key_epoch: req.new_epoch,
        vault_revision: vault_revision as u64,
        revisions,
    })
}

fn load_record(
    db: &mut Db,
    vault_id: Uuid,
    id: Uuid,
) -> Result<Option<RecordEnvelope>, ServerError> {
    let row = db
        .query_row(
            "SELECT kind, revision, deleted, nonce_b64, ciphertext_b64,
                    updated_at, updated_by_device, format_version, base_revision
             FROM records WHERE vault_id = ?1 AND id = ?2",
            params![vault_id.to_string(), id.to_string()],
            |r| {
                Ok((
                    r.get::<String>(0)?,
                    r.get::<i64>(1)?,
                    r.get::<i64>(2)?,
                    r.get::<String>(3)?,
                    r.get::<String>(4)?,
                    r.get::<String>(5)?,
                    r.get::<String>(6)?,
                    r.get::<i64>(7)?,
                    r.get::<i64>(8)?,
                ))
            },
        )
        .optional()?;
    Ok(row.map(
        |(
            kind,
            revision,
            deleted,
            nonce,
            ciphertext,
            updated_at,
            device,
            format_version,
            base_revision,
        )| RecordEnvelope {
            id,
            vault_id,
            kind: serde_json::from_value(serde_json::Value::String(kind))
                .unwrap_or(RecordKind::Settings),
            format_version: format_version.max(1) as u32,
            revision: revision as u64,
            // Legacy v1 rows never stored their base; report the
            // revision itself (clients refuse v1 changes anyway).
            base_revision: if format_version >= 2 {
                base_revision.max(0) as u64
            } else {
                revision as u64
            },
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
    let (account_id, device_id) = authenticate_device(&state, &headers)?;
    if req.records.len() > MAX_RECORDS_PER_PUSH {
        return Err(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too many records in one push",
        ));
    }
    for record in &req.records {
        if record.vault_id != req.vault_id {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "record vault_id does not match push vault_id",
            ));
        }
        if record.updated_by_device != device_id {
            return Err(error(
                StatusCode::FORBIDDEN,
                "record updated_by_device does not match this device",
            ));
        }
        if record.format_version != veyhost_sync::RECORD_FORMAT_CURRENT {
            // v1 tombstones/kind/deleted are unauthenticated
            // (issue #45); accepting new v1 writes would re-open
            // the forgery/rollback hole. Existing v1 rows stay
            // readable for client-side migration re-push.
            return Err(error(
                StatusCode::BAD_REQUEST,
                "record format v1 is no longer accepted; update the client",
            ));
        }
        if record.ciphertext_b64.len() > MAX_CIPHERTEXT_B64
            || record.nonce_b64.len() > 128
            || record.nonce_b64.is_empty()
            || record.ciphertext_b64.is_empty()
        {
            return Err(error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "record ciphertext too large or empty",
            ));
        }
    }
    let mut db = state.db.checkout();
    // Transaction + vault row lock before the access/epoch
    // checks: on PostgreSQL another server process cannot rotate
    // the key or allocate revisions between our checks and our
    // writes. Early returns roll back via the guard.
    let mut tx = db.transaction().map_err(|e| internal(ServerError::Db(e)))?;
    tx.lock_vault_row(&req.vault_id.to_string())
        .map_err(|e| internal(ServerError::Db(e)))?;
    let access = vault_access(&mut tx, account_id, req.vault_id)?;
    if !access.role.can_edit() {
        // Server-side role enforcement: a Viewer (read-only member)
        // cannot push, even with a raw client that skips the UI and
        // data-layer guards.
        return Err(error(
            StatusCode::FORBIDDEN,
            "your role in this vault is read-only and cannot push changes",
        ));
    }
    if access.team && req.key_epoch != Some(access.key_epoch) {
        return Err(error(
            StatusCode::CONFLICT,
            "vault key rotated; pull the latest records before pushing",
        ));
    }
    // Per-vault storage quota (issue #55): count/bytes ceilings so
    // one account cannot fill the server disk record by record.
    // Incoming bytes are counted in full (updates included), which
    // is conservative near the ceiling.
    let (record_count, stored_bytes): (i64, i64) = tx
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(ciphertext_b64)), 0) \
             FROM records WHERE vault_id = ?1",
            params![req.vault_id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    let incoming_bytes: i64 = req
        .records
        .iter()
        .map(|r| r.ciphertext_b64.len() as i64)
        .sum();
    let new_records = req
        .records
        .iter()
        .filter(|record| {
            tx.query_row(
                "SELECT 1 FROM records WHERE vault_id = ?1 AND id = ?2",
                params![req.vault_id.to_string(), record.id.to_string()],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_none()
        })
        .count() as i64;
    if record_count + new_records > MAX_RECORDS_PER_VAULT
        || stored_bytes + incoming_bytes > MAX_VAULT_CIPHERTEXT_B64_BYTES
    {
        return Err(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "vault storage quota exceeded",
        ));
    }
    let mut vault_revision: i64 = tx
        .query_row(
            "SELECT revision FROM vaults WHERE id = ?1",
            params![req.vault_id.to_string()],
            |r| r.get(0),
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    let mut outcomes = Vec::new();
    for record in &req.records {
        let stored = load_record(&mut tx, req.vault_id, record.id).map_err(internal)?;
        if is_conflict(stored.as_ref(), record) {
            let server = stored.unwrap_or_else(|| RecordEnvelope {
                id: record.id,
                vault_id: req.vault_id,
                kind: record.kind,
                format_version: veyhost_sync::RECORD_FORMAT_CURRENT,
                revision: 0,
                base_revision: 0,
                deleted: true,
                nonce_b64: String::new(),
                ciphertext_b64: String::new(),
                updated_at: chrono::Utc::now(),
                updated_by_device: device_id,
            });
            outcomes.push(PushOutcome::Conflict {
                id: record.id,
                server: Box::new(server),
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
                                  updated_by_device, format_version, base_revision)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(vault_id, id) DO UPDATE SET
                kind = excluded.kind, revision = excluded.revision,
                deleted = excluded.deleted, nonce_b64 = excluded.nonce_b64,
                ciphertext_b64 = excluded.ciphertext_b64,
                updated_at = excluded.updated_at,
                updated_by_device = excluded.updated_by_device,
                format_version = excluded.format_version,
                base_revision = excluded.base_revision",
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
                record.format_version as i64,
                record.base_revision as i64,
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
    // Realtime notice (issue #10): other devices of this account
    // (and team members) pull immediately instead of waiting for
    // their periodic sync. Best-effort: no subscribers is fine.
    let _ = state.notices.send((
        account_id,
        SyncNotice {
            vault_id: req.vault_id,
            revision: vault_revision as u64,
        },
    ));
    Ok(Json(PushResponse {
        outcomes,
        vault_revision: vault_revision as u64,
    }))
}

/// WebSocket change feed (issue #10). Authenticated with the
/// same bearer token as the REST API (the desktop client sets
/// the header; this is not a browser endpoint). Each message is
/// a JSON [`SyncNotice`]; the client answers by delta-pulling.
/// A subscriber only receives notices for its own account's
/// vaults and team vaults it is an active member of.
async fn sync_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> Result<axum::response::Response, (StatusCode, Json<serde_json::Value>)> {
    let session = authenticate(&state, &headers)?;
    let account_id = session.account_id;
    let mut rx = state.notices.subscribe();
    Ok(ws.on_upgrade(move |mut socket| async move {
        use axum::extract::ws::Message;
        loop {
            tokio::select! {
                notice = rx.recv() => {
                    let (pusher, notice) = match notice {
                        Ok(pair) => pair,
                        // Lagged: some notices were dropped; tell
                        // the client to pull anyway via a notice
                        // for its own account is impossible (vault
                        // unknown), so close — the client
                        // reconnects and syncs on reconnect.
                        Err(_) => break,
                    };
                    if pusher != account_id
                        && !is_active_member(&state, notice.vault_id, account_id)
                    {
                        continue;
                    }
                    let Ok(text) = serde_json::to_string(&notice) else {
                        continue;
                    };
                    if socket.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                incoming = socket.recv() => {
                    match incoming {
                        // Client pings/close: axum answers pings;
                        // anything else ends the feed.
                        Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {}
                        _ => break,
                    }
                }
            }
        }
    }))
}

fn is_active_member(state: &AppState, vault_id: Uuid, account_id: Uuid) -> bool {
    let mut db = state.db.checkout();
    db.query_row(
        "SELECT 1 FROM vault_members \
         WHERE vault_id = ?1 AND account_id = ?2 AND status = 'active'",
        params![vault_id.to_string(), account_id.to_string()],
        |_| Ok(()),
    )
    .optional()
    .map(|row| row.is_some())
    .unwrap_or(false)
}

async fn pull(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PullRequest>,
) -> ApiResult<PullResponse> {
    let (account_id, _device_id) = authenticate_device(&state, &headers)?;
    let mut db = state.db.checkout();
    let access = vault_access(&mut db, account_id, req.vault_id)?;
    let vault_revision: i64 = db
        .query_row(
            "SELECT revision FROM vaults WHERE id = ?1",
            params![req.vault_id.to_string()],
            |r| r.get(0),
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    let ids: Vec<String> = db
        .query_all(
            "SELECT id FROM records WHERE vault_id = ?1 AND revision > ?2
             ORDER BY revision ASC LIMIT ?3",
            params![
                req.vault_id.to_string(),
                req.since_revision as i64,
                (MAX_RECORDS_PER_PULL + 1) as i64
            ],
            |r| r.get(0),
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    let mut has_more = ids.len() > MAX_RECORDS_PER_PULL;
    let mut records = Vec::new();
    let mut response_bytes = 0usize;
    for id in ids.into_iter().take(MAX_RECORDS_PER_PULL) {
        let Ok(id) = Uuid::parse_str(&id) else {
            continue;
        };
        if let Some(record) = load_record(&mut db, req.vault_id, id).map_err(internal)? {
            response_bytes += record.ciphertext_b64.len();
            records.push(record);
            if response_bytes >= MAX_PULL_RESPONSE_B64_BYTES {
                // Byte-budget page (issue #55): client loops on
                // has_more, so a vault of large records cannot
                // force a gigantic single response.
                has_more = true;
                break;
            }
        }
    }
    Ok(Json(PullResponse {
        records,
        vault_revision: vault_revision as u64,
        has_more,
        key_epoch: if access.team {
            Some(access.key_epoch)
        } else {
            None
        },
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

    fn record(vault_id: Uuid, record_id: Uuid, device_id: &str, base: u64) -> serde_json::Value {
        serde_json::json!({
            "id": record_id,
            "vault_id": vault_id,
            "kind": "host",
            "format_version": 2,
            "revision": 0,
            "base_revision": base,
            "deleted": false,
            "nonce_b64": "bm9uY2U=",
            "ciphertext_b64": "Y2lwaGVydGV4dA==",
            "updated_at": chrono::Utc::now().to_rfc3339(),
            "updated_by_device": device_id,
        })
    }

    #[tokio::test]
    async fn full_sync_flow() {
        let app = router(open_db(":memory:").unwrap());
        let (status, health) = call(&app, "GET", "/health", None, serde_json::json!({})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(health["database"], "sqlite");
        assert_eq!(health["status"], "ok");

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
        let (status, body) = call(
            &app,
            "POST",
            "/v1/accounts/login",
            None,
            serde_json::json!({"email": "nobody@example.com", "password": "wrong-password"}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid credentials");

        // Sync before device registration is refused.
        let vault_id = Uuid::new_v4();
        let (status, _) = call(
            &app,
            "POST",
            "/v1/sync/pull",
            Some(&token),
            serde_json::json!({"vault_id": vault_id, "since_revision": 0}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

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
        let wrapped = serde_json::json!({
            "salt_b64": "c2FsdA==",
            "wrapped": {"nonce_b64": "bm9uY2U=", "ciphertext_b64": "d3JhcHBlZA=="}
        });
        let (status, vault) = call(
            &app,
            "POST",
            "/v1/vaults",
            Some(&token),
            serde_json::json!({"vault_id": vault_id, "wrapped_key": wrapped}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(vault["wrapped_key"]["salt_b64"], "c2FsdA==");
        let (status, vaults) = call(
            &app,
            "GET",
            "/v1/vaults",
            Some(&token),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(vaults["vaults"].as_array().unwrap().len(), 1);

        let record_id = Uuid::new_v4();
        let (status, pushed) = call(
            &app,
            "POST",
            "/v1/sync/push",
            Some(&token),
            serde_json::json!({"vault_id": vault_id, "records": [record(vault_id, record_id, &device_id, 0)]}),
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
        assert_eq!(pulled["has_more"], false);

        let (status, conflicted) = call(
            &app,
            "POST",
            "/v1/sync/push",
            Some(&token),
            serde_json::json!({"vault_id": vault_id, "records": [record(vault_id, record_id, &device_id, 0)]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(conflicted["outcomes"][0]["status"], "conflict");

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

    #[tokio::test]
    async fn device_list_revoke_and_rebind() {
        let app = router(open_db(":memory:").unwrap());
        let creds = serde_json::json!({"email": "b@example.com", "password": "long-password-1"});
        let (_, auth) = call(&app, "POST", "/v1/accounts/register", None, creds.clone()).await;
        let token1 = auth["token"].as_str().unwrap().to_string();
        let (_, device) = call(
            &app,
            "POST",
            "/v1/devices",
            Some(&token1),
            serde_json::json!({"name": "laptop"}),
        )
        .await;
        let device1 = device["device_id"].as_str().unwrap().to_string();

        let (_, auth) = call(&app, "POST", "/v1/accounts/login", None, creds).await;
        let token2 = auth["token"].as_str().unwrap().to_string();
        let (_, device) = call(
            &app,
            "POST",
            "/v1/devices",
            Some(&token2),
            serde_json::json!({"name": "desktop"}),
        )
        .await;
        let device2 = device["device_id"].as_str().unwrap().to_string();

        let (status, list) = call(
            &app,
            "GET",
            "/v1/devices",
            Some(&token1),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list["devices"].as_array().unwrap().len(), 2);

        let (status, rebound) = call(
            &app,
            "POST",
            "/v1/devices",
            Some(&token1),
            serde_json::json!({"name": "laptop renamed", "device_id": device1}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(rebound["device_id"], device1);

        let (status, _) = call(
            &app,
            "DELETE",
            &format!("/v1/devices/{device2}"),
            Some(&token1),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(
            &app,
            "GET",
            "/v1/devices",
            Some(&token2),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, list) = call(
            &app,
            "GET",
            "/v1/devices",
            Some(&token1),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let revoked = list["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["device_id"] == device2)
            .unwrap();
        assert_eq!(revoked["revoked"], true);

        let (_, auth) = call(
            &app,
            "POST",
            "/v1/accounts/login",
            None,
            serde_json::json!({"email": "b@example.com", "password": "long-password-1"}),
        )
        .await;
        let token3 = auth["token"].as_str().unwrap().to_string();
        let (status, _) = call(
            &app,
            "POST",
            "/v1/devices",
            Some(&token3),
            serde_json::json!({"name": "desktop", "device_id": device2}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _) = call(
            &app,
            "POST",
            "/v1/accounts/logout",
            Some(&token1),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(
            &app,
            "GET",
            "/v1/devices",
            Some(&token1),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn lock_recovers_from_poison_and_rate_map_is_bounded() {
        // A panicking holder must not wedge later lockers (#55).
        let mutex = Arc::new(Mutex::new(1u32));
        let holder = mutex.clone();
        let _ = std::thread::spawn(move || {
            let _guard = holder.lock().unwrap();
            panic!("simulated request panic");
        })
        .join();
        assert_eq!(*lock(&mutex), 1);

        // Expired rate-limit keys are swept; the map is capped.
        let window = Duration::from_secs(60);
        let map = Mutex::new(HashMap::new());
        {
            let mut guard = lock(&map);
            let old = Instant::now() - Duration::from_secs(3600);
            for i in 0..2048 {
                guard.insert(format!("old{i}"), vec![old]);
            }
        }
        assert!(!rate_limited(&map, "fresh", 10, window, true));
        assert!(lock(&map).len() <= 2, "expired keys not swept");
        {
            let mut guard = lock(&map);
            let now = Instant::now();
            for i in 0..MAX_RATE_LIMIT_KEYS {
                guard.insert(format!("live{i}"), vec![now]);
            }
        }
        assert!(rate_limited(&map, "one-more", 10, window, true));
        assert!(!rate_limited(&map, "live0", 10, window, false));
    }

    #[tokio::test]
    async fn corrupt_session_expiry_and_quotas_fail_closed() {
        let state = open_db(":memory:").unwrap();
        let app = router(state.clone());
        let (status, auth) = call(
            &app,
            "POST",
            "/v1/accounts/register",
            None,
            serde_json::json!({"email": "quota@example.com", "password": "long-password-1"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{auth}");
        let token = auth["token"].as_str().unwrap().to_string();
        let account_id = auth["account_id"].as_str().unwrap().to_string();

        // Corrupt expiry: session is dead, not immortal (#55).
        {
            let mut db = state.db.checkout();
            db.execute("UPDATE sessions SET expires_at = 'garbage'", params![])
                .unwrap();
        }
        let (status, _) = call(
            &app,
            "GET",
            "/v1/devices",
            Some(&token),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Fresh login, then fill device + vault quotas directly.
        let (_, auth) = call(
            &app,
            "POST",
            "/v1/accounts/login",
            None,
            serde_json::json!({"email": "quota@example.com", "password": "long-password-1"}),
        )
        .await;
        let token = auth["token"].as_str().unwrap().to_string();
        {
            let mut db = state.db.checkout();
            for _ in 0..MAX_DEVICES_PER_ACCOUNT {
                db.execute(
                    "INSERT INTO devices (id, account_id, name, created_at) VALUES (?1, ?2, 'd', 'now')",
                    params![Uuid::new_v4().to_string(), account_id],
                )
                .unwrap();
            }
            for _ in 0..MAX_PERSONAL_VAULTS_PER_ACCOUNT {
                db.execute(
                    "INSERT INTO vaults (id, account_id, kind) VALUES (?1, ?2, 'personal')",
                    params![Uuid::new_v4().to_string(), account_id],
                )
                .unwrap();
            }
        }
        let (status, body) = call(
            &app,
            "POST",
            "/v1/devices",
            Some(&token),
            serde_json::json!({"name": "one-too-many"}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let (status, body) = call(
            &app,
            "POST",
            "/v1/vaults",
            Some(&token),
            serde_json::json!({"vault_id": Uuid::new_v4()}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        // Oversized account password is refused before Argon2.
        let (status, _) = call(
            &app,
            "POST",
            "/v1/accounts/register",
            None,
            serde_json::json!({"email": "big@example.com", "password": "x".repeat(2000)}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn login_rate_limit_and_registration_toggle() {
        let app = router(open_db(":memory:").unwrap());
        let creds = serde_json::json!({"email": "c@example.com", "password": "long-password-1"});
        let (status, _) = call(&app, "POST", "/v1/accounts/register", None, creds).await;
        assert_eq!(status, StatusCode::OK);
        for _ in 0..LOGIN_MAX_FAILURES {
            let (status, _) = call(
                &app,
                "POST",
                "/v1/accounts/login",
                None,
                serde_json::json!({"email": "c@example.com", "password": "wrong-password"}),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let (status, _) = call(
            &app,
            "POST",
            "/v1/accounts/login",
            None,
            serde_json::json!({"email": "c@example.com", "password": "long-password-1"}),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

        let closed = router(open_db_with(":memory:", false).unwrap());
        let (status, _) = call(
            &closed,
            "POST",
            "/v1/accounts/register",
            None,
            serde_json::json!({"email": "d@example.com", "password": "long-password-1"}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn other_account_cannot_touch_vault() {
        let app = router(open_db(":memory:").unwrap());
        let (_, auth) = call(
            &app,
            "POST",
            "/v1/accounts/register",
            None,
            serde_json::json!({"email": "owner@example.com", "password": "long-password-1"}),
        )
        .await;
        let owner = auth["token"].as_str().unwrap().to_string();
        let vault_id = Uuid::new_v4();
        let (status, _) = call(
            &app,
            "POST",
            "/v1/vaults",
            Some(&owner),
            serde_json::json!({"vault_id": vault_id}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (_, auth) = call(
            &app,
            "POST",
            "/v1/accounts/register",
            None,
            serde_json::json!({"email": "other@example.com", "password": "long-password-1"}),
        )
        .await;
        let other = auth["token"].as_str().unwrap().to_string();
        let (_, _device) = call(
            &app,
            "POST",
            "/v1/devices",
            Some(&other),
            serde_json::json!({"name": "phone"}),
        )
        .await;
        let (status, _) = call(
            &app,
            "POST",
            "/v1/vaults",
            Some(&other),
            serde_json::json!({"vault_id": vault_id}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call(
            &app,
            "POST",
            "/v1/sync/pull",
            Some(&other),
            serde_json::json!({"vault_id": vault_id, "since_revision": 0}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    fn wrapped_blob() -> serde_json::Value {
        // Shape-valid wrapped key: 32-byte ephemeral, 24-byte
        // nonce, 48-byte ciphertext (contents are opaque here).
        serde_json::json!({
            "ephemeral_public_b64": BASE64.encode([7u8; 32]),
            "wrapped": {
                "nonce_b64": BASE64.encode([3u8; 24]),
                "ciphertext_b64": BASE64.encode([9u8; 48]),
            }
        })
    }

    async fn register_account(app: &Router, email: &str) -> (String, String, String) {
        let (status, auth) = call(
            app,
            "POST",
            "/v1/accounts/register",
            None,
            serde_json::json!({"email": email, "password": "long-password-1"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let token = auth["token"].as_str().unwrap().to_string();
        let account_id = auth["account_id"].as_str().unwrap().to_string();
        let (status, device) = call(
            app,
            "POST",
            "/v1/devices",
            Some(&token),
            serde_json::json!({"name": "laptop"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let device_id = device["device_id"].as_str().unwrap().to_string();
        // Publish a sharing key (distinct per account by email len).
        let (status, _) = call(
            app,
            "PUT",
            "/v1/accounts/sharing-key",
            Some(&token),
            serde_json::json!({"public_key_b64": BASE64.encode([email.len() as u8; 32])}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        (token, account_id, device_id)
    }

    #[tokio::test]
    async fn team_vault_roles_invite_and_rotation() {
        let app = router(open_db(":memory:").unwrap());
        let (owner, _owner_id, owner_device) = register_account(&app, "owner@example.com").await;
        let (member, member_id, member_device) = register_account(&app, "member@example.com").await;
        let (outsider, _outsider_id, _outsider_device) =
            register_account(&app, "outsider@example.com").await;

        // Sharing-key lookup: found for a published account,
        // indistinguishable 404 otherwise.
        let (status, found) = call(
            &app,
            "GET",
            "/v1/accounts/sharing-key?email=member@example.com",
            Some(&owner),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(found["account_id"], member_id);
        let (status, _) = call(
            &app,
            "GET",
            "/v1/accounts/sharing-key?email=ghost@example.com",
            Some(&owner),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Create team vault; personal vault list stays empty and
        // the personal wrapped-key endpoint refuses the team id.
        let vault_id = Uuid::new_v4();
        let (status, info) = call(
            &app,
            "POST",
            "/v1/team-vaults",
            Some(&owner),
            serde_json::json!({"vault_id": vault_id, "wrapped_key": wrapped_blob()}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(info["role"], "owner");
        assert_eq!(info["key_epoch"], 1);
        let (status, vaults) = call(
            &app,
            "GET",
            "/v1/vaults",
            Some(&owner),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(vaults["vaults"].as_array().unwrap().len(), 0);
        let (status, _) = call(
            &app,
            "POST",
            "/v1/vaults",
            Some(&owner),
            serde_json::json!({"vault_id": vault_id}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Owner pushes a record at epoch 1; stale epoch refused.
        let record_id = Uuid::new_v4();
        let push = |token: &str, device: &str, epoch: u64, base: u64| {
            let app = app.clone();
            let token = token.to_string();
            let body = serde_json::json!({
                "vault_id": vault_id,
                "key_epoch": epoch,
                "records": [record(vault_id, record_id, device, base)],
            });
            async move { call(&app, "POST", "/v1/sync/push", Some(&token), body).await }
        };
        let (status, _) = push(&owner, &owner_device, 99, 0).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, pushed) = push(&owner, &owner_device, 1, 0).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(pushed["outcomes"][0]["status"], "accepted");

        // Invite member as Viewer. Before accept: no wrapped key,
        // no members, no pull. Outsider sees nothing at all.
        let (status, _) = call(
            &app,
            "POST",
            &format!("/v1/team-vaults/{vault_id}/members"),
            Some(&owner),
            serde_json::json!({
                "email": "member@example.com",
                "role": "viewer",
                "wrapped_key": wrapped_blob(),
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, list) = call(
            &app,
            "GET",
            "/v1/team-vaults",
            Some(&member),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let invite = &list["vaults"][0];
        assert_eq!(invite["status"], "invited");
        assert_eq!(invite["invited_by_email"], "owner@example.com");
        assert!(invite["wrapped_key"].is_null());
        assert_eq!(invite["members"].as_array().unwrap().len(), 0);
        let (status, _) = call(
            &app,
            "POST",
            "/v1/sync/pull",
            Some(&member),
            serde_json::json!({"vault_id": vault_id, "since_revision": 0}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, list) = call(
            &app,
            "GET",
            "/v1/team-vaults",
            Some(&outsider),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list["vaults"].as_array().unwrap().len(), 0);
        let (status, _) = call(
            &app,
            "POST",
            "/v1/sync/pull",
            Some(&outsider),
            serde_json::json!({"vault_id": vault_id, "since_revision": 0}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Accept, then Viewer push is rejected server-side while
        // pull works and carries the epoch.
        let (status, info) = call(
            &app,
            "POST",
            &format!("/v1/team-vaults/{vault_id}/accept"),
            Some(&member),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!info["wrapped_key"].is_null());
        assert_eq!(info["members"].as_array().unwrap().len(), 2);
        let (status, _) = push(&member, &member_device, 1, 1).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, pulled) = call(
            &app,
            "POST",
            "/v1/sync/pull",
            Some(&member),
            serde_json::json!({"vault_id": vault_id, "since_revision": 0}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(pulled["key_epoch"], 1);
        assert_eq!(pulled["records"].as_array().unwrap().len(), 1);

        // Viewer cannot invite or change roles; owner promotes to
        // Editor and the same push now succeeds.
        let (status, _) = call(
            &app,
            "POST",
            &format!("/v1/team-vaults/{vault_id}/members"),
            Some(&member),
            serde_json::json!({
                "email": "outsider@example.com",
                "role": "viewer",
                "wrapped_key": wrapped_blob(),
            }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call(
            &app,
            "PUT",
            &format!("/v1/team-vaults/{vault_id}/members/{member_id}/role"),
            Some(&owner),
            serde_json::json!({"role": "editor"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, pushed) = push(&member, &member_device, 1, 1).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(pushed["outcomes"][0]["revision"], 2);

        // Removal with an incomplete record set aborts; the exact
        // set rotates atomically to epoch 2 and the member is out.
        let rotation = |records: serde_json::Value| {
            serde_json::json!({
                "new_epoch": 2,
                "wrapped_keys": [{
                    "account_id": _owner_id,
                    "wrapped_key": wrapped_blob(),
                }],
                "records": records,
            })
        };
        let (status, _) = call(
            &app,
            "POST",
            &format!("/v1/team-vaults/{vault_id}/members/{member_id}/remove"),
            Some(&owner),
            rotation(serde_json::json!([])),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, removed) = call(
            &app,
            "POST",
            &format!("/v1/team-vaults/{vault_id}/members/{member_id}/remove"),
            Some(&owner),
            rotation(serde_json::json!([record(
                vault_id,
                record_id,
                &owner_device,
                2
            )])),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(removed["key_epoch"], 2);
        let (status, _) = call(
            &app,
            "POST",
            "/v1/sync/pull",
            Some(&member),
            serde_json::json!({"vault_id": vault_id, "since_revision": 0}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Old-epoch pushes from remaining members are refused too.
        let (status, _) = push(&owner, &owner_device, 1, 3).await;
        assert_eq!(status, StatusCode::CONFLICT);
    }

    /// PostgreSQL backend (issue #84), gated on
    /// `VEYHOST_TEST_DATABASE_URL` so the default suite stays
    /// hermetic; CI provides a postgres service. Uses a unique
    /// account/vault per run, so it is safe against a shared
    /// test database and on re-runs.
    #[tokio::test]
    async fn postgres_backend_flow() {
        let Ok(url) = std::env::var("VEYHOST_TEST_DATABASE_URL") else {
            eprintln!("skipping postgres_backend_flow: VEYHOST_TEST_DATABASE_URL unset");
            return;
        };
        let config = DatabaseConfig::parse(&url).unwrap();
        assert_eq!(config.backend(), Backend::Postgres);
        let app = router(open_database(&config, true).unwrap());
        let (status, health) = call(&app, "GET", "/health", None, serde_json::json!({})).await;
        assert_eq!(status, StatusCode::OK, "{health}");
        assert_eq!(health["database"], "postgres");

        let email = format!("pg-{}@example.com", Uuid::new_v4());
        let creds = serde_json::json!({"email": email, "password": "long-password-1"});
        let (status, auth) = call(&app, "POST", "/v1/accounts/register", None, creds.clone()).await;
        assert_eq!(status, StatusCode::OK, "{auth}");
        let token = auth["token"].as_str().unwrap().to_string();
        // Unique-violation mapping must work on PostgreSQL too.
        let (status, _) = call(&app, "POST", "/v1/accounts/register", None, creds).await;
        assert_eq!(status, StatusCode::CONFLICT);

        let (status, device) = call(
            &app,
            "POST",
            "/v1/devices",
            Some(&token),
            serde_json::json!({"name": "laptop"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{device}");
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

        let push = |app: &Router, token: &str, device_id: &str, record_id: Uuid, base: u64| {
            let app = app.clone();
            let token = token.to_string();
            let device_id = device_id.to_string();
            async move {
                call(
                    &app,
                    "POST",
                    "/v1/sync/push",
                    Some(&token),
                    serde_json::json!({
                        "vault_id": vault_id,
                        "records": [record(vault_id, record_id, &device_id, base)]
                    }),
                )
                .await
            }
        };
        let record_id = Uuid::new_v4();
        let (status, pushed) = push(&app, &token, &device_id, record_id, 0).await;
        assert_eq!(status, StatusCode::OK, "{pushed}");
        assert_eq!(pushed["outcomes"][0]["status"], "accepted");
        assert_eq!(pushed["vault_revision"], 1);
        // Stale base conflicts, exactly as on SQLite.
        let (status, conflicted) = push(&app, &token, &device_id, record_id, 0).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(conflicted["outcomes"][0]["status"], "conflict");

        // A second server state on the same database (restart /
        // second process): schema init is idempotent, the session
        // is shared, and writes from both sides interleave.
        let app2 = router(open_database(&config, true).unwrap());
        let (status, pushed) = push(&app2, &token, &device_id, Uuid::new_v4(), 0).await;
        assert_eq!(status, StatusCode::OK, "{pushed}");
        assert_eq!(pushed["vault_revision"], 2);
        let (status, pulled) = call(
            &app,
            "POST",
            "/v1/sync/pull",
            Some(&token),
            serde_json::json!({"vault_id": vault_id, "since_revision": 0}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(pulled["records"].as_array().unwrap().len(), 2);
        assert_eq!(pulled["vault_revision"], 2);

        // Concurrent pushes of different records from both
        // states: the vault row lock must hand out distinct
        // revisions and lose neither write.
        let (a, b) = tokio::join!(
            push(&app, &token, &device_id, Uuid::new_v4(), 0),
            push(&app2, &token, &device_id, Uuid::new_v4(), 0),
        );
        assert_eq!(a.0, StatusCode::OK, "{}", a.1);
        assert_eq!(b.0, StatusCode::OK, "{}", b.1);
        assert_eq!(a.1["outcomes"][0]["status"], "accepted");
        assert_eq!(b.1["outcomes"][0]["status"], "accepted");
        let mut revisions = vec![
            a.1["outcomes"][0]["revision"].as_u64().unwrap(),
            b.1["outcomes"][0]["revision"].as_u64().unwrap(),
        ];
        revisions.sort_unstable();
        assert_eq!(revisions, vec![3, 4]);
    }

    fn base32_decode(text: &str) -> Vec<u8> {
        let mut bits = 0u32;
        let mut count = 0;
        let mut out = Vec::new();
        for c in text.chars() {
            let value = match c {
                'A'..='Z' => c as u32 - 'A' as u32,
                '2'..='7' => c as u32 - '2' as u32 + 26,
                _ => panic!("bad base32 {c}"),
            };
            bits = (bits << 5) | value;
            count += 5;
            if count >= 8 {
                count -= 8;
                out.push((bits >> count) as u8);
            }
        }
        out
    }

    #[tokio::test]
    async fn totp_enrollment_login_replay_and_session_rotation() {
        let app = router(open_db(":memory:").unwrap());
        let creds = serde_json::json!({"email": "totp@example.com", "password": "long-password-1"});
        let (status, auth) = call(&app, "POST", "/v1/accounts/register", None, creds.clone()).await;
        assert_eq!(status, StatusCode::OK);
        let token = auth["token"].as_str().unwrap().to_string();

        let (status, state) = call(
            &app,
            "GET",
            "/v1/accounts/totp",
            Some(&token),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(state["enabled"], false);

        let (status, enroll) = call(
            &app,
            "POST",
            "/v1/accounts/totp/enroll",
            Some(&token),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{enroll}");
        let secret = base32_decode(enroll["secret"].as_str().unwrap());
        assert_eq!(secret.len(), totp::SECRET_BYTES);
        assert!(
            enroll["otpauth_url"]
                .as_str()
                .unwrap()
                .starts_with("otpauth://totp/Veyhost:")
        );

        // Login still works without a code until enrollment is
        // confirmed (pending must not lock the account out).
        let (status, _) = call(&app, "POST", "/v1/accounts/login", None, creds.clone()).await;
        assert_eq!(status, StatusCode::OK);

        let step = chrono::Utc::now().timestamp() / totp::STEP_SECS;
        let code = |offset: i64| totp::code_for_step(&secret, step + offset);
        // Confirm with the previous step's code so the current
        // one remains usable for the login below (single-use).
        let (status, state) = call(
            &app,
            "POST",
            "/v1/accounts/totp/confirm",
            Some(&token),
            serde_json::json!({"code": code(-1)}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{state}");
        assert_eq!(state["enabled"], true);

        // Password alone no longer logs in; wrong code neither.
        let (status, body) = call(&app, "POST", "/v1/accounts/login", None, creds.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid credentials");
        let mut wrong = creds.clone();
        wrong["totp_code"] = serde_json::json!("000000");
        if code(0) != "000000" {
            let (status, _) = call(&app, "POST", "/v1/accounts/login", None, wrong).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let mut with_code = creds.clone();
        with_code["totp_code"] = serde_json::json!(code(0));
        let (status, auth) =
            call(&app, "POST", "/v1/accounts/login", None, with_code.clone()).await;
        assert_eq!(status, StatusCode::OK, "{auth}");
        let token2 = auth["token"].as_str().unwrap().to_string();
        // Replay of the same code is refused.
        let (status, _) = call(&app, "POST", "/v1/accounts/login", None, with_code).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Session rotation: new token works, old one dies.
        let (status, rotated) = call(
            &app,
            "POST",
            "/v1/accounts/session/rotate",
            Some(&token2),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rotated}");
        let token3 = rotated["token"].as_str().unwrap().to_string();
        assert_ne!(token3, token2);
        let (status, _) = call(
            &app,
            "GET",
            "/v1/devices",
            Some(&token2),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = call(
            &app,
            "GET",
            "/v1/devices",
            Some(&token3),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // Disable requires a fresh code (next step, in skew window).
        let (status, _) = call(
            &app,
            "POST",
            "/v1/accounts/totp/disable",
            Some(&token3),
            serde_json::json!({"code": "000000"}),
        )
        .await;
        if code(1) != "000000" {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let (status, state) = call(
            &app,
            "POST",
            "/v1/accounts/totp/disable",
            Some(&token3),
            serde_json::json!({"code": code(1)}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{state}");
        assert_eq!(state["enabled"], false);
        let (status, _) = call(&app, "POST", "/v1/accounts/login", None, creds).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn websocket_change_feed_notifies_after_push() {
        // Issue #10: a subscriber gets a notice when a push lands.
        let app = router(open_db(":memory:").unwrap());
        let creds = serde_json::json!({"email": "ws@example.com", "password": "long-password-1"});
        let (status, auth) = call(&app, "POST", "/v1/accounts/register", None, creds).await;
        assert_eq!(status, StatusCode::OK);
        let token = auth["token"].as_str().unwrap().to_string();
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

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serve_app = app.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, serve_app).await;
        });

        let client = veyhost_sync::client::SyncClient::new(&format!("http://{addr}")).unwrap();
        // Bad token is refused at upgrade time.
        assert!(client.events("not-a-token").await.is_err());
        let mut stream = client.events(&token).await.unwrap();

        let record_id = Uuid::new_v4();
        let (status, pushed) = call(
            &app,
            "POST",
            "/v1/sync/push",
            Some(&token),
            serde_json::json!({"vault_id": vault_id, "records": [record(vault_id, record_id, &device_id, 0)]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{pushed}");

        let notice = tokio::time::timeout(Duration::from_secs(5), stream.next_notice())
            .await
            .expect("notice within 5s")
            .unwrap()
            .expect("feed open");
        assert_eq!(notice.vault_id, vault_id);
        assert_eq!(notice.revision, 1);
    }
}
