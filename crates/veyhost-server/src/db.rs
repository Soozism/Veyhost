//! Database layer (issue #84): SQLite or PostgreSQL behind one
//! small synchronous interface, so the handlers in `lib.rs` and
//! `passkey.rs` run unchanged on either backend.
//!
//! Why dedicated threads: the sync `postgres` client blocks on its
//! own Tokio runtime, and calling it from an Axum handler (already
//! inside a runtime) panics with "cannot start a runtime from
//! within a runtime". Database work therefore runs on `veyhost-db`
//! threads that own connections; callers send a job and block on
//! the reply, exactly as they blocked on the SQLite connection
//! before.
//!
//! Pooling (issue #84): `DbPool` owns N connections (PostgreSQL:
//! `VEYHOST_DB_POOL_SIZE`, default 4; SQLite: exactly 1, it is a
//! single-writer file). A handler checks one connection out for
//! its whole unit of work, so a transaction (begin..commit across
//! several jobs) is pinned to one connection and can never
//! interleave with another handler on that connection, while
//! independent handlers run concurrently on the others. The old
//! process-wide `AppState` mutex that serialized every handler is
//! gone; cross-handler/cross-process correctness rests on the
//! same mechanisms multi-process deployments already relied on:
//! unique constraints (mapped to 409), transactions, and the
//! vault row lock in `Db::lock_vault_row` for push/rotation.
//!
//! SQL dialect: handlers write SQLite-style `?1` placeholders and
//! plain relational SQL (TEXT/BIGINT columns, `ON CONFLICT` upserts
//! — all valid in both engines). For PostgreSQL the placeholders
//! are rewritten to `$1` outside string literals; everything else
//! is sent verbatim. Values are only ever TEXT, BIGINT or NULL:
//! ids and timestamps stay TEXT, flags stay 0/1 integers, so rows
//! are byte-identical between backends and a SQLite database can
//! be copied row-for-row into PostgreSQL (see `docs/sync.md`).

use std::fmt;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rusqlite::Connection;

/// Which engine backs this server. Reported by `/health` and the
/// startup log; never carries credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    Postgres,
}

impl Backend {
    pub fn name(self) -> &'static str {
        match self {
            Backend::Sqlite => "sqlite",
            Backend::Postgres => "postgres",
        }
    }
}

/// Where the database lives, chosen at startup.
///
/// - `VEYHOST_DATABASE_URL` (or `DATABASE_URL`): `postgres://…` /
///   `postgresql://…` for PostgreSQL, `sqlite://path` /
///   `sqlite:path` for SQLite, or a libpq-style
///   `host=… dbname=… user=…` string for PostgreSQL.
/// - Otherwise `VEYHOST_DB`: a SQLite file path (the historical
///   default, `veyhost-server.db`).
#[derive(Clone)]
pub enum DatabaseConfig {
    Sqlite(String),
    Postgres(String),
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The PostgreSQL form embeds a password; never print it.
        match self {
            DatabaseConfig::Sqlite(path) => f.debug_tuple("Sqlite").field(path).finish(),
            DatabaseConfig::Postgres(_) => f.write_str("Postgres(<redacted>)"),
        }
    }
}

impl DatabaseConfig {
    pub fn backend(&self) -> Backend {
        match self {
            DatabaseConfig::Sqlite(_) => Backend::Sqlite,
            DatabaseConfig::Postgres(_) => Backend::Postgres,
        }
    }

    /// Human-readable, credential-free description for logs.
    pub fn describe(&self) -> String {
        match self {
            DatabaseConfig::Sqlite(path) => format!("sqlite:{path}"),
            DatabaseConfig::Postgres(_) => "postgres".to_string(),
        }
    }

    pub fn from_env() -> Result<Self, DbError> {
        let url = std::env::var("VEYHOST_DATABASE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("DATABASE_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        if let Some(url) = url {
            return Self::parse(&url);
        }
        let path = std::env::var("VEYHOST_DB")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "veyhost-server.db".to_string());
        Ok(DatabaseConfig::Sqlite(path))
    }

    pub fn parse(spec: &str) -> Result<Self, DbError> {
        let spec = spec.trim();
        if spec.is_empty() {
            return Err(DbError::config("database URL is empty"));
        }
        if let Some(rest) = spec
            .strip_prefix("postgres://")
            .or_else(|| spec.strip_prefix("postgresql://"))
        {
            if rest.is_empty() {
                return Err(DbError::config("postgres URL has no host/database"));
            }
            return Ok(DatabaseConfig::Postgres(spec.to_string()));
        }
        if let Some(rest) = spec.strip_prefix("sqlite://") {
            // sqlite:///abs/path, sqlite:////abs/path,
            // sqlite://relative, sqlite://:memory:
            let path = if rest == ":memory:" || rest == "/:memory:" {
                ":memory:".to_string()
            } else if let Some(abs) = rest.strip_prefix("//") {
                format!("/{abs}")
            } else {
                rest.to_string()
            };
            if path.is_empty() {
                return Err(DbError::config("sqlite URL has no path"));
            }
            return Ok(DatabaseConfig::Sqlite(path));
        }
        if let Some(path) = spec.strip_prefix("sqlite:") {
            if path.is_empty() {
                return Err(DbError::config("sqlite URL has no path"));
            }
            return Ok(DatabaseConfig::Sqlite(path.to_string()));
        }
        if let Some((scheme, _)) = spec.split_once("://") {
            // Name the scheme only: the rest may hold a password.
            return Err(DbError::config(&format!(
                "unsupported database URL scheme {scheme:?}; use postgres:// or sqlite:"
            )));
        }
        // libpq keyword form: host=… dbname=… user=… password=…
        let first_key = spec.split(['=', ' ']).next().unwrap_or("");
        if matches!(
            first_key,
            "host"
                | "hostaddr"
                | "port"
                | "dbname"
                | "user"
                | "password"
                | "sslmode"
                | "application_name"
                | "connect_timeout"
                | "options"
                | "channel_binding"
        ) && spec.contains('=')
        {
            return Ok(DatabaseConfig::Postgres(spec.to_string()));
        }
        // Anything else is a plain SQLite path (historical VEYHOST_DB).
        Ok(DatabaseConfig::Sqlite(spec.to_string()))
    }
}

/// One bound parameter / column value. The schema only uses these.
#[derive(Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    Int(i64),
    Text(String),
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Values include password hashes and ciphertext; a stray
        // debug print must not leak them.
        match self {
            Value::Null => f.write_str("Null"),
            Value::Int(i) => write!(f, "Int({i})"),
            Value::Text(s) => write!(f, "Text(<{} bytes>)", s.len()),
        }
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::Text(v.to_string())
    }
}
impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::Text(v)
    }
}
impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Value::Int(v)
    }
}
impl From<i32> for Value {
    fn from(v: i32) -> Self {
        Value::Int(v as i64)
    }
}
impl From<Option<String>> for Value {
    fn from(v: Option<String>) -> Self {
        v.map(Value::Text).unwrap_or(Value::Null)
    }
}
impl From<Option<&str>> for Value {
    fn from(v: Option<&str>) -> Self {
        v.map(|s| Value::Text(s.to_string())).unwrap_or(Value::Null)
    }
}

/// `params![a, b]` like rusqlite's, but values are cloned into
/// owned `Value`s so callers keep using their variables afterwards
/// (the old macro borrowed).
#[macro_export]
macro_rules! params {
    () => {
        &[] as &[$crate::db::Value]
    };
    ($($value:expr),+ $(,)?) => {
        &[$($crate::db::Value::from(($value).clone())),+]
    };
}

/// A result row: values in SELECT order.
pub(crate) struct Row {
    values: Vec<Value>,
}

pub(crate) trait FromValue: Sized {
    fn from_value(value: &Value) -> Result<Self, DbError>;
}

impl FromValue for String {
    fn from_value(value: &Value) -> Result<Self, DbError> {
        match value {
            Value::Text(s) => Ok(s.clone()),
            other => Err(DbError::type_mismatch("TEXT", other)),
        }
    }
}
impl FromValue for Option<String> {
    fn from_value(value: &Value) -> Result<Self, DbError> {
        match value {
            Value::Null => Ok(None),
            Value::Text(s) => Ok(Some(s.clone())),
            other => Err(DbError::type_mismatch("TEXT", other)),
        }
    }
}
impl FromValue for i64 {
    fn from_value(value: &Value) -> Result<Self, DbError> {
        match value {
            Value::Int(i) => Ok(*i),
            other => Err(DbError::type_mismatch("INTEGER", other)),
        }
    }
}
impl FromValue for Option<i64> {
    fn from_value(value: &Value) -> Result<Self, DbError> {
        match value {
            Value::Null => Ok(None),
            Value::Int(i) => Ok(Some(*i)),
            other => Err(DbError::type_mismatch("INTEGER", other)),
        }
    }
}

impl Row {
    pub(crate) fn get<T: FromValue>(&self, index: usize) -> Result<T, DbError> {
        let value = self
            .values
            .get(index)
            .ok_or_else(|| DbError::other(format!("column index {index} out of range")))?;
        T::from_value(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ErrorKind {
    /// Unique / foreign-key / check / not-null violation. Handlers
    /// map this to 409 where a race can produce it.
    Constraint,
    NoRows,
    Other,
}

/// Database error with a log-safe message: PostgreSQL `DETAIL`
/// (which echoes the offending values, e.g. an email) is dropped,
/// only the SQLSTATE and primary message are kept.
#[derive(Debug, Clone)]
pub struct DbError {
    kind: ErrorKind,
    message: String,
    /// Connection-level failure worth retrying at startup
    /// (PostgreSQL still starting, refused, DNS not ready yet).
    retryable: bool,
}

impl DbError {
    fn other(message: String) -> Self {
        DbError {
            kind: ErrorKind::Other,
            message,
            retryable: false,
        }
    }
    fn config(message: &str) -> Self {
        DbError::other(message.to_string())
    }
    fn type_mismatch(expected: &str, actual: &Value) -> Self {
        DbError::other(format!("expected {expected} column, got {actual:?}"))
    }
    fn no_rows() -> Self {
        DbError {
            kind: ErrorKind::NoRows,
            message: "query returned no rows".to_string(),
            retryable: false,
        }
    }
    pub(crate) fn is_constraint_violation(&self) -> bool {
        self.kind == ErrorKind::Constraint
    }
    fn is_no_rows(&self) -> bool {
        self.kind == ErrorKind::NoRows
    }
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for DbError {}

impl From<rusqlite::Error> for DbError {
    fn from(e: rusqlite::Error) -> Self {
        let kind = match &e {
            rusqlite::Error::SqliteFailure(failure, _)
                if failure.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                ErrorKind::Constraint
            }
            rusqlite::Error::QueryReturnedNoRows => ErrorKind::NoRows,
            _ => ErrorKind::Other,
        };
        DbError {
            kind,
            message: format!("sqlite: {e}"),
            retryable: false,
        }
    }
}

impl From<postgres::Error> for DbError {
    fn from(e: postgres::Error) -> Self {
        match e.code() {
            Some(code) => {
                // SQLSTATE class 23 = integrity constraint violation.
                let kind = if code.code().starts_with("23") {
                    ErrorKind::Constraint
                } else {
                    ErrorKind::Other
                };
                let detail = e
                    .as_db_error()
                    .map(|db| db.message().to_string())
                    .unwrap_or_else(|| e.to_string());
                // 08 connection exception, 53 insufficient
                // resources, 57 operator intervention (incl.
                // 57P03 "the database system is starting up")
                // can clear on their own; auth (28), missing
                // database (3D), syntax (42) cannot.
                let class = &code.code()[..2];
                DbError {
                    kind,
                    message: format!("postgres {}: {detail}", code.code()),
                    retryable: matches!(class, "08" | "53" | "57"),
                }
            }
            None => DbError {
                kind: ErrorKind::Other,
                message: format!("postgres: {e}"),
                retryable: true,
            },
        }
    }
}

/// `.optional()` like rusqlite's `OptionalExtension`: no-rows
/// becomes `None`, every other error propagates.
pub(crate) trait OptionalExtension<T> {
    fn optional(self) -> Result<Option<T>, DbError>;
}
impl<T> OptionalExtension<T> for Result<T, DbError> {
    fn optional(self) -> Result<Option<T>, DbError> {
        match self {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.is_no_rows() => Ok(None),
            Err(e) => Err(e),
        }
    }
}

enum Job {
    Execute {
        sql: String,
        params: Vec<Value>,
        reply: Sender<Result<usize, DbError>>,
    },
    Query {
        sql: String,
        params: Vec<Value>,
        reply: Sender<Result<Vec<Row>, DbError>>,
    },
    Batch {
        sql: String,
        reply: Sender<Result<(), DbError>>,
    },
    Begin {
        reply: Sender<Result<(), DbError>>,
    },
    Commit {
        reply: Sender<Result<(), DbError>>,
    },
    Rollback {
        reply: Sender<Result<(), DbError>>,
    },
    LockVaultRow {
        vault_id: String,
        reply: Sender<Result<(), DbError>>,
    },
    Ping {
        reply: Sender<Result<(), DbError>>,
    },
}

/// Handle to one database thread/connection. Methods take
/// `&mut self`: a pooled checkout is exclusive, and the borrow
/// checker then proves one handler drives the connection at a
/// time (which is what makes multi-job transactions safe).
pub(crate) struct Db {
    jobs: Sender<Job>,
    backend: Backend,
    in_transaction: bool,
}

impl Db {
    pub(crate) fn open(config: &DatabaseConfig) -> Result<Db, DbError> {
        let backend = config.backend();
        let config = config.clone();
        let (jobs, receiver) = channel::<Job>();
        let (ready, ready_rx) = channel::<Result<(), DbError>>();
        std::thread::Builder::new()
            .name("veyhost-db".to_string())
            .spawn(move || {
                let inner = match Inner::open(&config) {
                    Ok(inner) => {
                        let _ = ready.send(Ok(()));
                        inner
                    }
                    Err(e) => {
                        let _ = ready.send(Err(e));
                        return;
                    }
                };
                run_db_thread(inner, receiver);
            })
            .map_err(|e| DbError::other(format!("spawn database thread: {e}")))?;
        ready_rx
            .recv()
            .map_err(|_| DbError::other("database thread died during startup".to_string()))??;
        Ok(Db {
            jobs,
            backend,
            in_transaction: false,
        })
    }

    pub(crate) fn backend(&self) -> Backend {
        self.backend
    }

    fn send<T>(&self, make: impl FnOnce(Sender<Result<T, DbError>>) -> Job) -> Result<T, DbError> {
        let (reply, rx) = channel();
        self.jobs
            .send(make(reply))
            .map_err(|_| DbError::other("database thread is gone".to_string()))?;
        rx.recv()
            .map_err(|_| DbError::other("database thread died mid-query".to_string()))?
    }

    pub(crate) fn execute(&mut self, sql: &str, params: &[Value]) -> Result<usize, DbError> {
        let sql = sql.to_string();
        let params = params.to_vec();
        self.send(|reply| Job::Execute { sql, params, reply })
    }

    pub(crate) fn query_all<T, F>(
        &mut self,
        sql: &str,
        params: &[Value],
        mut map: F,
    ) -> Result<Vec<T>, DbError>
    where
        F: FnMut(&Row) -> Result<T, DbError>,
    {
        let sql = sql.to_string();
        let params = params.to_vec();
        let rows = self.send(|reply| Job::Query { sql, params, reply })?;
        rows.iter().map(&mut map).collect()
    }

    pub(crate) fn query_row<T, F>(
        &mut self,
        sql: &str,
        params: &[Value],
        map: F,
    ) -> Result<T, DbError>
    where
        F: FnOnce(&Row) -> Result<T, DbError>,
    {
        let sql = sql.to_string();
        let params = params.to_vec();
        let rows = self.send(|reply| Job::Query { sql, params, reply })?;
        let row = rows.into_iter().next().ok_or_else(DbError::no_rows)?;
        map(&row)
    }

    pub(crate) fn execute_batch(&mut self, sql: &str) -> Result<(), DbError> {
        let sql = sql.to_string();
        self.send(|reply| Job::Batch { sql, reply })
    }

    /// Start a transaction; the guard rolls back on drop unless
    /// `commit` is called, so early `?` returns stay atomic.
    pub(crate) fn transaction(&mut self) -> Result<Tx<'_>, DbError> {
        if self.in_transaction {
            return Err(DbError::other("nested database transaction".to_string()));
        }
        self.send(|reply| Job::Begin { reply })?;
        self.in_transaction = true;
        Ok(Tx {
            db: self,
            finished: false,
        })
    }

    /// Serialize vault-scoped writes across server processes.
    /// PostgreSQL: `SELECT … FOR UPDATE` on the vault row (call
    /// inside a transaction). SQLite: no-op — `BEGIN IMMEDIATE`
    /// already holds the writer lock, and one process owns the
    /// file. A missing vault row locks nothing; the caller's
    /// access check then fails as before.
    pub(crate) fn lock_vault_row(&mut self, vault_id: &str) -> Result<(), DbError> {
        let vault_id = vault_id.to_string();
        self.send(|reply| Job::LockVaultRow { vault_id, reply })
    }

    pub(crate) fn ping(&mut self) -> Result<(), DbError> {
        self.send(|reply| Job::Ping { reply })
    }

    /// Pool-return hygiene: a connection must never go back idle
    /// inside a transaction (a panicking handler's `Tx` guard
    /// already rolls back on drop; this is the belt to its
    /// braces, so the next checkout starts clean either way).
    fn rollback_if_needed(&mut self) {
        if self.in_transaction {
            self.in_transaction = false;
            let _ = self.send(|reply| Job::Rollback { reply });
        }
    }
}

/// Default PostgreSQL pool size; SQLite is always 1.
pub(crate) const DEFAULT_POOL_SIZE: usize = 4;
/// Upper bound: each connection is a thread plus a server-side
/// backend; beyond this the database, not the pool, is the limit.
pub(crate) const MAX_POOL_SIZE: usize = 16;

/// Parse `VEYHOST_DB_POOL_SIZE`. Pure for tests. SQLite ignores
/// the value (single writer; extra connections to `:memory:`
/// would be different databases), PostgreSQL validates it.
pub(crate) fn parse_pool_size(value: Option<&str>, backend: Backend) -> Result<usize, DbError> {
    if backend == Backend::Sqlite {
        return Ok(1);
    }
    match value.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(DEFAULT_POOL_SIZE),
        Some(raw) => {
            let size: usize = raw
                .parse()
                .map_err(|_| DbError::config("VEYHOST_DB_POOL_SIZE must be a positive integer"))?;
            if size == 0 || size > MAX_POOL_SIZE {
                return Err(DbError::config(&format!(
                    "VEYHOST_DB_POOL_SIZE must be between 1 and {MAX_POOL_SIZE}"
                )));
            }
            Ok(size)
        }
    }
}

struct PoolInner {
    idle: Mutex<Vec<Db>>,
    available: Condvar,
    size: usize,
    backend: Backend,
}

/// Connection pool (issue #84): N database threads, checked out
/// one handler at a time. Clone is cheap (shared inner).
#[derive(Clone)]
pub(crate) struct DbPool {
    inner: Arc<PoolInner>,
}

impl DbPool {
    pub(crate) fn open(config: &DatabaseConfig) -> Result<DbPool, DbError> {
        let size = parse_pool_size(
            std::env::var("VEYHOST_DB_POOL_SIZE").ok().as_deref(),
            config.backend(),
        )?;
        Self::open_with_size(config, size)
    }

    pub(crate) fn open_with_size(config: &DatabaseConfig, size: usize) -> Result<DbPool, DbError> {
        let size = size.clamp(1, MAX_POOL_SIZE);
        let mut idle = Vec::with_capacity(size);
        for _ in 0..size {
            idle.push(Db::open(config)?);
        }
        Ok(DbPool {
            inner: Arc::new(PoolInner {
                idle: Mutex::new(idle),
                available: Condvar::new(),
                size,
                backend: config.backend(),
            }),
        })
    }

    pub(crate) fn backend(&self) -> Backend {
        self.inner.backend
    }

    pub(crate) fn size(&self) -> usize {
        self.inner.size
    }

    /// Check one connection out, blocking while all are busy.
    /// Holders are bounded by the statement timeout, and a nested
    /// checkout deadlocks exactly as the old non-reentrant
    /// `AppState` mutex did — handlers must not nest.
    pub(crate) fn checkout(&self) -> PooledDb {
        let mut idle = self
            .inner
            .idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if let Some(db) = idle.pop() {
                return PooledDb {
                    db: Some(db),
                    pool: self.inner.clone(),
                };
            }
            idle = self
                .inner
                .available
                .wait(idle)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

/// One checked-out connection; returns to the pool on drop
/// (rolling back first if a transaction was left open).
pub(crate) struct PooledDb {
    db: Option<Db>,
    pool: Arc<PoolInner>,
}

impl std::ops::Deref for PooledDb {
    type Target = Db;
    fn deref(&self) -> &Db {
        self.db.as_ref().expect("pooled db present until drop")
    }
}
impl std::ops::DerefMut for PooledDb {
    fn deref_mut(&mut self) -> &mut Db {
        self.db.as_mut().expect("pooled db present until drop")
    }
}
impl Drop for PooledDb {
    fn drop(&mut self) {
        if let Some(mut db) = self.db.take() {
            db.rollback_if_needed();
            let mut idle = self
                .pool
                .idle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            idle.push(db);
            self.pool.available.notify_one();
        }
    }
}

/// Transaction guard; derefs to `Db` so helpers taking `&mut Db`
/// work inside a transaction unchanged.
pub(crate) struct Tx<'a> {
    db: &'a mut Db,
    finished: bool,
}

impl Tx<'_> {
    pub(crate) fn commit(mut self) -> Result<(), DbError> {
        self.finished = true;
        self.db.in_transaction = false;
        self.db.send(|reply| Job::Commit { reply })
    }
}

impl std::ops::Deref for Tx<'_> {
    type Target = Db;
    fn deref(&self) -> &Db {
        self.db
    }
}
impl std::ops::DerefMut for Tx<'_> {
    fn deref_mut(&mut self) -> &mut Db {
        self.db
    }
}
impl Drop for Tx<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.db.in_transaction = false;
            let _ = self.db.send(|reply| Job::Rollback { reply });
        }
    }
}

fn run_db_thread(mut inner: Inner, jobs: Receiver<Job>) {
    while let Ok(job) = jobs.recv() {
        // A panic in one job must not kill the database for the
        // life of the process: roll back and report the job as
        // failed, then keep serving.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            inner.handle(job);
        }));
        if result.is_err() {
            eprintln!("veyhost-server: database job panicked; rolling back");
            inner.rollback_quietly();
        }
    }
    // Handle dropped: connection closes with the thread.
}

enum Inner {
    Sqlite {
        conn: Connection,
        in_transaction: bool,
    },
    Postgres {
        client: Box<postgres::Client>,
        config: postgres::Config,
        in_transaction: bool,
    },
}

impl Inner {
    fn open(config: &DatabaseConfig) -> Result<Inner, DbError> {
        match config {
            DatabaseConfig::Sqlite(path) => {
                let conn = Connection::open(path)?;
                conn.execute_batch(
                    "PRAGMA journal_mode = WAL;
                     PRAGMA foreign_keys = ON;
                     PRAGMA busy_timeout = 5000;",
                )?;
                Ok(Inner::Sqlite {
                    conn,
                    in_transaction: false,
                })
            }
            DatabaseConfig::Postgres(url) => {
                let mut pg_config: postgres::Config = url
                    .parse()
                    .map_err(|e| DbError::other(format!("invalid postgres URL: {e}")))?;
                if pg_config.get_connect_timeout().is_none() {
                    pg_config.connect_timeout(Duration::from_secs(10));
                }
                if pg_config.get_application_name().is_none() {
                    pg_config.application_name("veyhost-server");
                }
                if pg_config.get_options().is_none() {
                    // Bound any single statement; the largest legit
                    // ones are indexed lookups and one-row writes.
                    pg_config.options("-c statement_timeout=30000");
                }
                pg_config.keepalives_idle(Duration::from_secs(60));
                let client = connect_postgres_with_retry(&pg_config)?;
                Ok(Inner::Postgres {
                    client: Box::new(client),
                    config: pg_config,
                    in_transaction: false,
                })
            }
        }
    }

    fn in_transaction(&self) -> bool {
        match self {
            Inner::Sqlite { in_transaction, .. } => *in_transaction,
            Inner::Postgres { in_transaction, .. } => *in_transaction,
        }
    }

    fn set_in_transaction(&mut self, value: bool) {
        match self {
            Inner::Sqlite { in_transaction, .. } => *in_transaction = value,
            Inner::Postgres { in_transaction, .. } => *in_transaction = value,
        }
    }

    fn rollback_quietly(&mut self) {
        if self.in_transaction() {
            let _ = self.exec_simple("ROLLBACK");
            self.set_in_transaction(false);
        }
    }

    /// Reconnect a PostgreSQL client that died while idle (server
    /// restart, failover, idle-connection reaping). Only done
    /// before a job starts and outside a transaction, so no
    /// statement is ever silently replayed: a job that fails
    /// mid-flight reports its error, the next one reconnects.
    fn ensure_connected(&mut self) -> Result<(), DbError> {
        if self.in_transaction() {
            return Ok(());
        }
        if let Inner::Postgres { client, config, .. } = self
            && client.is_closed()
        {
            eprintln!("veyhost-server: postgres connection closed; reconnecting");
            **client = connect_postgres_with_retry(config)?;
        }
        Ok(())
    }

    fn exec_simple(&mut self, sql: &str) -> Result<(), DbError> {
        match self {
            Inner::Sqlite { conn, .. } => {
                conn.execute_batch(sql)?;
                Ok(())
            }
            Inner::Postgres { client, .. } => {
                client.batch_execute(sql)?;
                Ok(())
            }
        }
    }

    fn handle(&mut self, job: Job) {
        match job {
            Job::Execute { sql, params, reply } => {
                let _ = reply.send(
                    self.ensure_connected()
                        .and_then(|()| self.execute(&sql, &params)),
                );
            }
            Job::Query { sql, params, reply } => {
                let _ = reply.send(
                    self.ensure_connected()
                        .and_then(|()| self.query(&sql, &params)),
                );
            }
            Job::Batch { sql, reply } => {
                let _ = reply.send(
                    self.ensure_connected()
                        .and_then(|()| self.exec_simple(&sql)),
                );
            }
            Job::Begin { reply } => {
                let result = self.ensure_connected().and_then(|()| {
                    // IMMEDIATE takes SQLite's writer lock up front
                    // so check-then-write sequences cannot race a
                    // second connection; PostgreSQL relies on the
                    // vault row lock instead.
                    let sql = match self {
                        Inner::Sqlite { .. } => "BEGIN IMMEDIATE",
                        Inner::Postgres { .. } => "BEGIN",
                    };
                    self.exec_simple(sql)
                });
                if result.is_ok() {
                    self.set_in_transaction(true);
                }
                let _ = reply.send(result);
            }
            Job::Commit { reply } => {
                let result = self.exec_simple("COMMIT");
                self.set_in_transaction(false);
                let _ = reply.send(result);
            }
            Job::Rollback { reply } => {
                let result = if self.in_transaction() {
                    self.exec_simple("ROLLBACK")
                } else {
                    Ok(())
                };
                self.set_in_transaction(false);
                let _ = reply.send(result);
            }
            Job::LockVaultRow { vault_id, reply } => {
                let result = match self {
                    Inner::Sqlite { .. } => Ok(()),
                    Inner::Postgres { .. } => self
                        .query(
                            "SELECT id FROM vaults WHERE id = ?1 FOR UPDATE",
                            &[Value::Text(vault_id)],
                        )
                        .map(|_| ()),
                };
                let _ = reply.send(result);
            }
            Job::Ping { reply } => {
                let result = self
                    .ensure_connected()
                    .and_then(|()| self.query("SELECT 1", &[]).map(|_| ()));
                let _ = reply.send(result);
            }
        }
    }

    fn execute(&mut self, sql: &str, params: &[Value]) -> Result<usize, DbError> {
        match self {
            Inner::Sqlite { conn, .. } => {
                let values: Vec<rusqlite::types::Value> = params.iter().map(sqlite_value).collect();
                let changed = conn.execute(sql, rusqlite::params_from_iter(values))?;
                Ok(changed)
            }
            Inner::Postgres { client, .. } => {
                let sql = translate_placeholders(sql);
                let refs: Vec<&(dyn postgres::types::ToSql + Sync)> = params
                    .iter()
                    .map(|v| v as &(dyn postgres::types::ToSql + Sync))
                    .collect();
                let changed = client.execute(sql.as_str(), &refs[..])?;
                Ok(changed as usize)
            }
        }
    }

    fn query(&mut self, sql: &str, params: &[Value]) -> Result<Vec<Row>, DbError> {
        match self {
            Inner::Sqlite { conn, .. } => {
                let mut stmt = conn.prepare(sql)?;
                let column_count = stmt.column_count();
                let values: Vec<rusqlite::types::Value> = params.iter().map(sqlite_value).collect();
                let mut rows = stmt.query(rusqlite::params_from_iter(values))?;
                let mut out = Vec::new();
                while let Some(row) = rows.next()? {
                    let mut values = Vec::with_capacity(column_count);
                    for index in 0..column_count {
                        values.push(match row.get::<_, rusqlite::types::Value>(index)? {
                            rusqlite::types::Value::Null => Value::Null,
                            rusqlite::types::Value::Integer(i) => Value::Int(i),
                            rusqlite::types::Value::Text(s) => Value::Text(s),
                            other => {
                                return Err(DbError::other(format!(
                                    "unsupported sqlite column type: {other:?}"
                                )));
                            }
                        });
                    }
                    out.push(Row { values });
                }
                Ok(out)
            }
            Inner::Postgres { client, .. } => {
                let sql = translate_placeholders(sql);
                let refs: Vec<&(dyn postgres::types::ToSql + Sync)> = params
                    .iter()
                    .map(|v| v as &(dyn postgres::types::ToSql + Sync))
                    .collect();
                let rows = client.query(sql.as_str(), &refs[..])?;
                rows.iter().map(postgres_row).collect()
            }
        }
    }
}

fn sqlite_value(value: &Value) -> rusqlite::types::Value {
    match value {
        Value::Null => rusqlite::types::Value::Null,
        Value::Int(i) => rusqlite::types::Value::Integer(*i),
        Value::Text(s) => rusqlite::types::Value::Text(s.clone()),
    }
}

fn postgres_row(row: &postgres::Row) -> Result<Row, DbError> {
    use postgres::types::Type;
    let mut values = Vec::with_capacity(row.columns().len());
    for (index, column) in row.columns().iter().enumerate() {
        let value = match *column.type_() {
            Type::TEXT | Type::VARCHAR | Type::NAME | Type::BPCHAR => row
                .try_get::<_, Option<String>>(index)
                .map_err(DbError::from)?
                .map(Value::Text)
                .unwrap_or(Value::Null),
            Type::INT8 => row
                .try_get::<_, Option<i64>>(index)
                .map_err(DbError::from)?
                .map(Value::Int)
                .unwrap_or(Value::Null),
            Type::INT4 => row
                .try_get::<_, Option<i32>>(index)
                .map_err(DbError::from)?
                .map(|i| Value::Int(i as i64))
                .unwrap_or(Value::Null),
            Type::INT2 => row
                .try_get::<_, Option<i16>>(index)
                .map_err(DbError::from)?
                .map(|i| Value::Int(i as i64))
                .unwrap_or(Value::Null),
            Type::BOOL => row
                .try_get::<_, Option<bool>>(index)
                .map_err(DbError::from)?
                .map(|b| Value::Int(b as i64))
                .unwrap_or(Value::Null),
            ref other => {
                return Err(DbError::other(format!(
                    "unsupported postgres column type: {other}"
                )));
            }
        };
        values.push(value);
    }
    Ok(Row { values })
}

impl postgres::types::ToSql for Value {
    fn to_sql(
        &self,
        ty: &postgres::types::Type,
        out: &mut postgres::types::private::BytesMut,
    ) -> Result<postgres::types::IsNull, Box<dyn std::error::Error + Sync + Send>> {
        use postgres::types::{IsNull, Type};
        match self {
            Value::Null => Ok(IsNull::Yes),
            Value::Text(s) => s.to_sql(ty, out),
            Value::Int(i) => match *ty {
                Type::INT2 => (*i as i16).to_sql(ty, out),
                Type::INT4 => (*i as i32).to_sql(ty, out),
                Type::BOOL => (*i != 0).to_sql(ty, out),
                _ => i.to_sql(ty, out),
            },
        }
    }

    fn accepts(_ty: &postgres::types::Type) -> bool {
        // The server infers each parameter's type from context;
        // the match above encodes for every type this schema uses.
        true
    }

    postgres::types::to_sql_checked!();
}

/// Rewrite SQLite `?N` (and bare `?`) placeholders to PostgreSQL
/// `$N`, leaving `?` inside string literals and quoted identifiers
/// untouched.
fn translate_placeholders(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    let mut bare_index = 0usize;
    while let Some(c) = chars.next() {
        match c {
            '\'' | '"' => {
                out.push(c);
                while let Some(inner) = chars.next() {
                    out.push(inner);
                    if inner == c {
                        // '' is an escaped quote, not the end.
                        if chars.peek() == Some(&c) {
                            out.push(chars.next().expect("peeked"));
                        } else {
                            break;
                        }
                    }
                }
            }
            '?' => {
                let mut digits = String::new();
                while let Some(d) = chars.peek() {
                    if d.is_ascii_digit() {
                        digits.push(chars.next().expect("peeked"));
                    } else {
                        break;
                    }
                }
                if digits.is_empty() {
                    bare_index += 1;
                    out.push_str(&format!("${bare_index}"));
                } else {
                    out.push('$');
                    out.push_str(&digits);
                }
            }
            _ => out.push(c),
        }
    }
    out
}

fn connect_postgres(config: &postgres::Config) -> Result<postgres::Client, DbError> {
    use postgres::config::SslMode;
    match config.get_ssl_mode() {
        SslMode::Disable => Ok(config.connect(postgres::NoTls)?),
        // Prefer/Require: TLS via rustls with Mozilla roots, no
        // OpenSSL. Prefer falls back to plaintext only when the
        // server itself refuses TLS (libpq semantics); Require
        // never does. A private CA (sslrootcert) is not supported
        // yet — use sslmode=disable on a private network instead
        // of weakening verification.
        _ => {
            let tls = tokio_postgres_rustls::MakeRustlsConnect::with_webpki_roots();
            Ok(config.connect(tls)?)
        }
    }
}

/// Connect, retrying transient failures for up to ~30s so the
/// server can start alongside PostgreSQL (compose, systemd,
/// failover) without a crash loop. Authentication and other
/// server-reported errors fail immediately: retrying cannot fix
/// a wrong password, and the log should say so at once.
fn connect_postgres_with_retry(config: &postgres::Config) -> Result<postgres::Client, DbError> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut delay = Duration::from_millis(250);
    loop {
        match connect_postgres(config) {
            Ok(client) => return Ok(client),
            Err(e) => {
                if !e.retryable || Instant::now() + delay > deadline {
                    return Err(e);
                }
                eprintln!("veyhost-server: postgres not ready ({e}); retrying");
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_secs(2));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_parse() {
        assert!(matches!(
            DatabaseConfig::parse("postgres://u:p@db:5432/veyhost").unwrap(),
            DatabaseConfig::Postgres(_)
        ));
        assert!(matches!(
            DatabaseConfig::parse("postgresql://u:p@db/veyhost").unwrap(),
            DatabaseConfig::Postgres(_)
        ));
        assert!(matches!(
            DatabaseConfig::parse("host=db dbname=veyhost user=veyhost").unwrap(),
            DatabaseConfig::Postgres(_)
        ));
        match DatabaseConfig::parse("sqlite:///var/lib/veyhost/server.db").unwrap() {
            DatabaseConfig::Sqlite(path) => assert_eq!(path, "/var/lib/veyhost/server.db"),
            _ => panic!("expected sqlite"),
        }
        match DatabaseConfig::parse("sqlite://server.db").unwrap() {
            DatabaseConfig::Sqlite(path) => assert_eq!(path, "server.db"),
            _ => panic!("expected sqlite"),
        }
        match DatabaseConfig::parse("sqlite::memory:").unwrap() {
            DatabaseConfig::Sqlite(path) => assert_eq!(path, ":memory:"),
            _ => panic!("expected sqlite"),
        }
        match DatabaseConfig::parse("/var/lib/veyhost/server.db").unwrap() {
            DatabaseConfig::Sqlite(path) => assert_eq!(path, "/var/lib/veyhost/server.db"),
            _ => panic!("expected sqlite"),
        }
        // Unknown scheme: error names the scheme, never the secret.
        let err = DatabaseConfig::parse("mysql://u:secretpw@db/x").unwrap_err();
        assert!(err.to_string().contains("mysql"), "{err}");
        assert!(!err.to_string().contains("secretpw"), "{err}");
        assert!(DatabaseConfig::parse("").is_err());
        assert!(DatabaseConfig::parse("postgres://").is_err());
        // Debug never prints the password.
        let debug = format!(
            "{:?}",
            DatabaseConfig::parse("postgres://u:secretpw@db/x").unwrap()
        );
        assert!(!debug.contains("secretpw"), "{debug}");
    }

    #[test]
    fn placeholder_translation() {
        assert_eq!(
            translate_placeholders("SELECT * FROM t WHERE a = ?1 AND b = ?2 AND c = ?1"),
            "SELECT * FROM t WHERE a = $1 AND b = $2 AND c = $1"
        );
        assert_eq!(
            translate_placeholders("INSERT INTO t VALUES (?1, 'what?', ?12)"),
            "INSERT INTO t VALUES ($1, 'what?', $12)"
        );
        assert_eq!(
            translate_placeholders("SELECT 'it''s ?1', \"col?2\" FROM t WHERE a = ?"),
            "SELECT 'it''s ?1', \"col?2\" FROM t WHERE a = $1"
        );
        assert_eq!(translate_placeholders("SELECT 1"), "SELECT 1");
    }

    #[test]
    fn sqlite_round_trip_and_transaction_rollback() {
        let mut db = Db::open(&DatabaseConfig::Sqlite(":memory:".to_string())).unwrap();
        db.execute_batch("CREATE TABLE t (id TEXT PRIMARY KEY, n INTEGER NOT NULL)")
            .unwrap();
        db.execute("INSERT INTO t VALUES (?1, ?2)", params!["a", 41_i64])
            .unwrap();
        let n: i64 = db
            .query_row("SELECT n + 1 FROM t WHERE id = ?1", params!["a"], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(n, 42);
        // Constraint violations are classified for 409 mapping.
        let err = db
            .execute("INSERT INTO t VALUES (?1, ?2)", params!["a", 1_i64])
            .unwrap_err();
        assert!(err.is_constraint_violation(), "{err}");
        // Dropped transaction rolls back.
        {
            let mut tx = db.transaction().unwrap();
            tx.execute("INSERT INTO t VALUES (?1, ?2)", params!["b", 2_i64])
                .unwrap();
        }
        let count: i64 = db
            .query_row("SELECT COUNT(*) FROM t", params![], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
        // Committed transaction persists; optional() maps no-rows.
        {
            let mut tx = db.transaction().unwrap();
            tx.execute("INSERT INTO t VALUES (?1, ?2)", params!["b", 2_i64])
                .unwrap();
            tx.commit().unwrap();
        }
        let missing: Option<String> = db
            .query_row("SELECT id FROM t WHERE id = ?1", params!["zzz"], |r| {
                r.get(0)
            })
            .optional()
            .unwrap();
        assert_eq!(missing, None);
        db.ping().unwrap();
    }

    #[test]
    fn pool_size_parsing() {
        assert_eq!(parse_pool_size(None, Backend::Postgres).unwrap(), 4);
        assert_eq!(parse_pool_size(Some(" 8 "), Backend::Postgres).unwrap(), 8);
        assert_eq!(parse_pool_size(Some(""), Backend::Postgres).unwrap(), 4);
        assert!(parse_pool_size(Some("0"), Backend::Postgres).is_err());
        assert!(parse_pool_size(Some("17"), Backend::Postgres).is_err());
        assert!(parse_pool_size(Some("many"), Backend::Postgres).is_err());
        assert_eq!(parse_pool_size(Some("8"), Backend::Sqlite).unwrap(), 1);
        assert_eq!(parse_pool_size(None, Backend::Sqlite).unwrap(), 1);
    }

    #[test]
    fn pool_checkouts_run_concurrently_and_return_clean() {
        let path =
            std::env::temp_dir().join(format!("veyhost-pool-test-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let config = DatabaseConfig::Sqlite(path.to_string_lossy().into_owned());
        let pool = DbPool::open_with_size(&config, 3).unwrap();
        assert_eq!(pool.size(), 3);
        {
            let mut db = pool.checkout();
            db.execute_batch("CREATE TABLE t (id TEXT PRIMARY KEY)")
                .unwrap();
        }
        // Three simultaneous checkouts: a size-1 pool (or the old
        // global mutex) would deadlock here.
        let mut held: Vec<PooledDb> = (0..3).map(|_| pool.checkout()).collect();
        for (i, db) in held.iter_mut().enumerate() {
            db.execute("INSERT INTO t VALUES (?1)", params![format!("row-{i}")])
                .unwrap();
        }
        // A transaction left open at return is rolled back, so the
        // next checkout of that connection starts clean.
        {
            let mut tx = held[0].transaction().unwrap();
            tx.execute("INSERT INTO t VALUES (?1)", params!["rolled-back"])
                .unwrap();
            std::mem::forget(tx); // simulate a handler dying mid-tx
        }
        drop(held);
        let mut db = pool.checkout();
        let count: i64 = db
            .query_row("SELECT COUNT(*) FROM t", params![], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 3);
        let mut tx = db.transaction().unwrap();
        tx.execute("INSERT INTO t VALUES (?1)", params!["after"])
            .unwrap();
        tx.commit().unwrap();
        drop(db);
        drop(pool);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }
}
