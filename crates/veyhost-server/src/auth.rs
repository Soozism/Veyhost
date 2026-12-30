//! Account authentication and devices (issue #79 slice out of
//! the `lib.rs` god object): register/login/logout with rate
//! limiting and dummy-hash timing defence, session rotation,
//! TOTP enrollment/confirmation, bearer-token authentication
//! (device-bound, revoked-device and expiry checks) and device
//! registration/listing/revocation. Vault/team/sync handlers
//! stay in `lib.rs`, which re-exports the names the router and
//! `passkey.rs` use.

use super::*;
use crate::params;

/// Peer address when the server is run with connect-info (the real
/// binary always is); absent in in-process tests, where rate limiting
/// falls back to the email key alone.
pub(crate) struct OptionalConnectInfo(Option<SocketAddr>);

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

pub(crate) fn client_ip(connect: &OptionalConnectInfo) -> String {
    connect
        .0
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

pub(crate) fn valid_email(email: &str) -> bool {
    let email = email.trim();
    email.len() <= 254
        && email.matches('@').count() == 1
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
        && !email.chars().any(char::is_whitespace)
}

pub(crate) async fn register(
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

pub(crate) async fn login(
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
pub(crate) async fn rotate_session(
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

pub(crate) async fn totp_status(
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
pub(crate) async fn totp_enroll(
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

pub(crate) async fn totp_confirm(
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

pub(crate) async fn totp_disable(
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

pub(crate) async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<serde_json::Value> {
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

pub(crate) fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|t| !t.is_empty())
}

pub(crate) struct Session {
    pub(crate) account_id: Uuid,
    pub(crate) device_id: Option<Uuid>,
}

pub(crate) fn authenticate(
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

pub(crate) fn authenticate_device(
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

pub(crate) async fn register_device(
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

pub(crate) async fn list_devices(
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

pub(crate) async fn revoke_device(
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
