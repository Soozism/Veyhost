//! Passkey (WebAuthn) sync login, issue #3.
//!
//! The desktop app has no WebAuthn API, so the ceremony runs in the
//! user's browser on this server's own origin — the only place a
//! passkey for this relying party can be created/used:
//!
//! 1. App (signed in, for enroll; signed out, for login) requests a
//!    ticket: `POST /v1/passkeys/{enroll,login}-ticket`. The ticket
//!    carries a fresh 32-byte challenge, expires in 5 minutes, is
//!    single-use, and comes with a poll secret only the app knows.
//! 2. App opens `{server}/passkey#ticket=…` in the system browser
//!    (fragment: never sent to the server, so it cannot land in
//!    access logs or Referer headers) and shows a six-digit
//!    confirmation code; the page must enter that code before the
//!    server releases options or accepts a ceremony, so holding
//!    the link alone cannot enroll an attacker's passkey into the
//!    account or fixate a login session (issue #54).
//!    The page fetches options, runs `navigator.credentials.create`
//!    (enroll, discoverable credential, attestation `none`) or
//!    `.get` (login, discoverable — no email needed), and posts the
//!    result to `/v1/passkeys/ticket/{id}/verify`.
//! 3. This module verifies the attestation/assertion itself (below),
//!    marks the ticket complete, and the app polls
//!    `/v1/passkeys/ticket/{id}/poll` with its secret to receive the
//!    session exactly once. No session token is ever stored in the
//!    ticket row or put in a URL.
//!
//! Verification is implemented here in pure Rust (ES256 + EdDSA
//! COSE keys; attestation formats `none` and packed self-attestation)
//! because webauthn-rs hard-depends on OpenSSL, which this server
//! deliberately avoids. Checked on every ceremony: clientData type,
//! challenge equality, origin allow-list, `rpIdHash`, user-presence
//! flag, credential-id/user-handle binding, signature over
//! `authenticatorData || SHA256(clientDataJSON)`, and monotonic
//! signature counter (synced passkeys reporting 0 are accepted).
//! Unsupported attestation (packed x5c, TPM, Android, Apple) and
//! RS256 keys are refused with a named error; requesting attestation
//! `none` means platform passkeys (Windows Hello, iCloud Keychain,
//! Google Password Manager) enroll without it.
//!
//! User verification is required (not merely preferred) and the
//! UV flag is checked, so a stolen authenticator without its PIN/
//! biometric cannot sign in. Ceremony payloads and the hand-rolled
//! CBOR decoder are size-capped so a crafted attestation cannot
//! amplify memory (issue #54).
//!
//! Honest limits: passkeys need a secure context — an HTTPS domain
//! (the RP id) or `http://localhost`. A LAN `http://192.168.…`
//! self-hosted server cannot use passkeys; password login remains.
//! Residual risk: someone who sees both the live link and the
//! confirmation code within its 5 minutes could complete that one
//! ceremony; the app-only poll secret still keeps any session out
//! of their hands, and a login ticket only ever authenticates as
//! the passkey's own account.

use crate::db::OptionalExtension;
use crate::params;
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse},
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use veyhost_sync::{
    AuthResponse, PasskeyEnrollRequest, PasskeyInfo, PasskeyListResponse, PasskeyPollRequest,
    PasskeyStatusResponse, PasskeyTicketResponse,
};

use crate::{
    ApiResult, AppState, OptionalConnectInfo, ServerError, authenticate, client_ip, error,
    internal, lock, new_session, random_bytes, rate_limited, token_hash,
};

const TICKET_TTL_SECS: i64 = 5 * 60;
const LOGIN_TICKET_MAX: usize = 20;
/// Wrong confirmation codes before the ticket is burned.
const MAX_CODE_ATTEMPTS: i64 = 5;
/// Caps on ceremony payloads (issue #54): a real attestation is a
/// few hundred bytes; anything near these bounds is crafted.
const MAX_CREDENTIAL_FIELD_B64: usize = 96 * 1024;
const MAX_ATTESTATION_BYTES: usize = 64 * 1024;
const MAX_AUTH_DATA_BYTES: usize = 64 * 1024;
const MAX_COSE_KEY_BYTES: usize = 4 * 1024;

fn b64url(bytes: &[u8]) -> String {
    B64URL.encode(bytes)
}

fn b64url_decode(text: &str) -> Result<Vec<u8>, String> {
    if text.len() > MAX_CREDENTIAL_FIELD_B64 {
        return Err("credential field too large".to_string());
    }
    // Browsers send unpadded base64url; tolerate padding anyway.
    let trimmed = text.trim().trim_end_matches('=');
    B64URL
        .decode(trimmed)
        .map_err(|_| "invalid base64url in credential".to_string())
}

/// Relying-party id + allowed origins for this request. Configured
/// values win; otherwise derive from Host (localhost http allowed,
/// everything else https only).
fn rp_for(state: &AppState, headers: &HeaderMap) -> Result<(String, Vec<String>), String> {
    if let Some(rp_id) = &state.rp_id {
        let origin = state
            .rp_origin
            .clone()
            .unwrap_or_else(|| format!("https://{rp_id}"));
        return Ok((rp_id.clone(), vec![origin]));
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or("missing Host header")?
        .trim()
        .to_string();
    let hostname = host
        .strip_prefix('[')
        .and_then(|h| h.split(']').next())
        .unwrap_or_else(|| host.rsplit_once(':').map(|(h, _)| h).unwrap_or(&host))
        .to_string();
    let mut origins = vec![format!("https://{host}")];
    if matches!(hostname.as_str(), "localhost" | "127.0.0.1" | "::1") {
        origins.push(format!("http://{host}"));
    }
    Ok((hostname, origins))
}

struct Ticket {
    kind: String,
    account_id: Option<Uuid>,
    challenge: Vec<u8>,
    label: String,
    status: String,
    expired: bool,
    confirm_code_hash: Option<String>,
}

fn confirm_code_hash(ticket_id: Uuid, code: &str) -> String {
    token_hash(&format!("{ticket_id}:{}", code.trim()))
}

/// The browser must present the code the app showed the user.
/// A wrong code counts toward burning the ticket, so the six
/// digits cannot be brute-forced within the ticket's lifetime.
fn check_confirm_code(
    state: &AppState,
    ticket_id: Uuid,
    ticket: &Ticket,
    presented: Option<&str>,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let ok = match (&ticket.confirm_code_hash, presented) {
        (Some(expected), Some(code)) => *expected == confirm_code_hash(ticket_id, code),
        _ => false,
    };
    if ok {
        return Ok(());
    }
    let mut db = state.db.checkout();
    let _ = db.execute(
        "UPDATE passkey_tickets SET code_attempts = code_attempts + 1 WHERE id = ?1",
        params![ticket_id.to_string()],
    );
    let attempts: i64 = db
        .query_row(
            "SELECT code_attempts FROM passkey_tickets WHERE id = ?1",
            params![ticket_id.to_string()],
            |r| r.get(0),
        )
        .unwrap_or(MAX_CODE_ATTEMPTS);
    if attempts >= MAX_CODE_ATTEMPTS {
        let _ = db.execute(
            "DELETE FROM passkey_tickets WHERE id = ?1",
            params![ticket_id.to_string()],
        );
    }
    Err(error(
        StatusCode::FORBIDDEN,
        "wrong confirmation code; enter the code shown in the Veyhost app",
    ))
}

fn load_ticket(state: &AppState, ticket_id: Uuid) -> Result<Option<Ticket>, ServerError> {
    let mut db = state.db.checkout();
    type TicketRow = (
        String,
        Option<String>,
        String,
        String,
        String,
        String,
        Option<String>,
    );
    let row: Option<TicketRow> = db
        .query_row(
            "SELECT kind, account_id, challenge, label, status, expires_at, confirm_code_hash \
             FROM passkey_tickets WHERE id = ?1",
            params![ticket_id.to_string()],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    Ok(row.map(
        |(kind, account_id, challenge, label, status, expires_at, confirm_code_hash)| Ticket {
            kind,
            account_id: account_id.and_then(|id| Uuid::parse_str(&id).ok()),
            challenge: BASE64.decode(challenge).unwrap_or_default(),
            label,
            status,
            // Fail closed: a missing/corrupt expiry is expired,
            // never a ticket that lives forever.
            expired: !chrono::DateTime::parse_from_rfc3339(&expires_at)
                .is_ok_and(|t| t.with_timezone(&chrono::Utc) > chrono::Utc::now()),
            confirm_code_hash,
        },
    ))
}

fn create_ticket(
    state: &AppState,
    kind: &str,
    account_id: Option<Uuid>,
    label: &str,
) -> Result<PasskeyTicketResponse, ServerError> {
    let ticket_id = Uuid::new_v4();
    let challenge = random_bytes();
    let poll_secret = BASE64.encode(random_bytes());
    let confirm_code = format!(
        "{:06}",
        u32::from_be_bytes(random_bytes()[..4].try_into().unwrap()) % 1_000_000
    );
    let now = chrono::Utc::now();
    let mut db = state.db.checkout();
    // Opportunistic cleanup so expired tickets never accumulate.
    let _ = db.execute(
        "DELETE FROM passkey_tickets WHERE expires_at <= ?1",
        params![now.to_rfc3339()],
    );
    db.execute(
        "INSERT INTO passkey_tickets \
         (id, kind, account_id, challenge, poll_secret_hash, status, label, created_at, expires_at, confirm_code_hash) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7, ?8, ?9)",
        params![
            ticket_id.to_string(),
            kind,
            account_id.map(|id| id.to_string()),
            BASE64.encode(challenge),
            token_hash(&poll_secret),
            label,
            now.to_rfc3339(),
            (now + chrono::Duration::seconds(TICKET_TTL_SECS)).to_rfc3339(),
            confirm_code_hash(ticket_id, &confirm_code),
        ],
    )?;
    Ok(PasskeyTicketResponse {
        ticket_id,
        poll_secret,
        // Fragment, not query: fragments are never sent to the
        // server, so the ticket stays out of logs/Referer (#54).
        browser_url: format!("/passkey#ticket={ticket_id}"),
        confirm_code,
        expires_in_secs: TICKET_TTL_SECS as u64,
    })
}

pub async fn login_ticket(
    State(state): State<AppState>,
    connect: OptionalConnectInfo,
) -> ApiResult<PasskeyTicketResponse> {
    if rate_limited(
        &state.login_failures,
        &format!("passkey|{}", client_ip(&connect)),
        LOGIN_TICKET_MAX,
        std::time::Duration::from_secs(15 * 60),
        true,
    ) {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many passkey login attempts; try again later",
        ));
    }
    create_ticket(&state, "login", None, "")
        .map(Json)
        .map_err(internal)
}

pub async fn enroll_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PasskeyEnrollRequest>,
) -> ApiResult<PasskeyTicketResponse> {
    let session = authenticate(&state, &headers)?;
    let label: String = req.label.trim().chars().take(80).collect();
    create_ticket(&state, "enroll", Some(session.account_id), &label)
        .map(Json)
        .map_err(internal)
}

pub async fn ticket_options(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
) -> ApiResult<serde_json::Value> {
    let ticket = load_ticket(&state, ticket_id)
        .map_err(internal)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "passkey ticket not found"))?;
    if ticket.expired || ticket.status != "pending" {
        return Err(error(StatusCode::GONE, "passkey ticket expired"));
    }
    check_confirm_code(
        &state,
        ticket_id,
        &ticket,
        headers
            .get("x-veyhost-confirm-code")
            .and_then(|v| v.to_str().ok()),
    )?;
    let (rp_id, _origins) =
        rp_for(&state, &headers).map_err(|e| error(StatusCode::BAD_REQUEST, &e))?;
    let challenge = b64url(&ticket.challenge);
    let options = if ticket.kind == "enroll" {
        let account_id = ticket
            .account_id
            .ok_or_else(|| error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;
        let (email, existing) = {
            let mut db = state.db.checkout();
            let email: Option<String> = db
                .query_row(
                    "SELECT email FROM accounts WHERE id = ?1",
                    params![account_id.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| internal(ServerError::Db(e)))?;
            let existing: Vec<String> = db
                .query_all(
                    "SELECT id FROM passkey_credentials WHERE account_id = ?1",
                    params![account_id.to_string()],
                    |r| r.get(0),
                )
                .map_err(|e| internal(ServerError::Db(e)))?;
            (email.unwrap_or_default(), existing)
        };
        serde_json::json!({
            "kind": "enroll",
            "publicKey": {
                "challenge": challenge,
                "rp": { "id": rp_id, "name": "Veyhost" },
                "user": {
                    "id": b64url(account_id.as_bytes()),
                    "name": email,
                    "displayName": email,
                },
                "pubKeyCredParams": [
                    { "type": "public-key", "alg": -7 },
                    { "type": "public-key", "alg": -8 },
                ],
                "timeout": 120000,
                "attestation": "none",
                "authenticatorSelection": {
                    "residentKey": "required",
                    "requireResidentKey": true,
                    "userVerification": "required",
                },
                "excludeCredentials": existing.iter().map(|id| serde_json::json!({
                    "type": "public-key", "id": id,
                })).collect::<Vec<_>>(),
            },
        })
    } else {
        serde_json::json!({
            "kind": "login",
            "publicKey": {
                "challenge": challenge,
                "rpId": rp_id,
                "timeout": 120000,
                "userVerification": "required",
                "allowCredentials": [],
            },
        })
    };
    Ok(Json(options))
}

#[derive(serde::Deserialize)]
pub struct VerifyRequest {
    #[serde(default)]
    confirm_code: Option<String>,
    credential: CredentialJson,
}

#[derive(serde::Deserialize)]
struct CredentialJson {
    id: String,
    #[serde(rename = "type")]
    #[allow(dead_code)]
    kind: String,
    response: CredentialResponse,
}

#[derive(serde::Deserialize)]
struct CredentialResponse {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "attestationObject", default)]
    attestation_object: Option<String>,
    #[serde(rename = "authenticatorData", default)]
    authenticator_data: Option<String>,
    #[serde(default)]
    signature: Option<String>,
    #[serde(rename = "userHandle", default)]
    user_handle: Option<String>,
}

pub async fn ticket_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
    Json(req): Json<VerifyRequest>,
) -> ApiResult<serde_json::Value> {
    let ticket = load_ticket(&state, ticket_id)
        .map_err(internal)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "passkey ticket not found"))?;
    if ticket.expired || ticket.status != "pending" {
        return Err(error(StatusCode::GONE, "passkey ticket expired"));
    }
    check_confirm_code(&state, ticket_id, &ticket, req.confirm_code.as_deref())?;
    let (rp_id, origins) =
        rp_for(&state, &headers).map_err(|e| error(StatusCode::BAD_REQUEST, &e))?;
    let result = verify_ceremony(&state, &ticket, &rp_id, &origins, &req.credential);
    match result {
        Ok(account_id) => {
            let mut db = state.db.checkout();
            db.execute(
                "UPDATE passkey_tickets SET status = 'complete', account_id = ?1 WHERE id = ?2",
                params![account_id.to_string(), ticket_id.to_string()],
            )
            .map_err(|e| internal(ServerError::Db(e)))?;
            Ok(Json(serde_json::json!({ "ok": true })))
        }
        Err(message) => {
            // Single-use: a failed ceremony burns the ticket so the
            // challenge cannot be probed repeatedly.
            let mut db = state.db.checkout();
            let _ = db.execute(
                "DELETE FROM passkey_tickets WHERE id = ?1",
                params![ticket_id.to_string()],
            );
            Err(error(StatusCode::UNAUTHORIZED, &message))
        }
    }
}

pub async fn ticket_poll(
    State(state): State<AppState>,
    Path(ticket_id): Path<Uuid>,
    Json(req): Json<PasskeyPollRequest>,
) -> ApiResult<PasskeyStatusResponse> {
    let mut db = state.db.checkout();
    let row: Option<(String, Option<String>, String, String)> = db
        .query_row(
            "SELECT kind, account_id, status, expires_at FROM passkey_tickets \
             WHERE id = ?1 AND poll_secret_hash = ?2",
            params![ticket_id.to_string(), token_hash(&req.poll_secret)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| internal(ServerError::Db(e)))?;
    let Some((kind, account_id, status, expires_at)) = row else {
        return Err(error(
            StatusCode::FORBIDDEN,
            "unknown passkey ticket or wrong poll secret",
        ));
    };
    let expired = !chrono::DateTime::parse_from_rfc3339(&expires_at)
        .is_ok_and(|t| t.with_timezone(&chrono::Utc) > chrono::Utc::now());
    if expired {
        let _ = db.execute(
            "DELETE FROM passkey_tickets WHERE id = ?1",
            params![ticket_id.to_string()],
        );
        return Ok(Json(PasskeyStatusResponse {
            status: "expired".into(),
            auth: None,
            email: None,
        }));
    }
    if status != "complete" {
        return Ok(Json(PasskeyStatusResponse {
            status: "pending".into(),
            auth: None,
            email: None,
        }));
    }
    // Complete: hand out exactly once, then delete the ticket. The
    // session is minted now, so no token ever sat in the ticket row.
    let _ = db.execute(
        "DELETE FROM passkey_tickets WHERE id = ?1",
        params![ticket_id.to_string()],
    );
    if kind != "login" {
        return Ok(Json(PasskeyStatusResponse {
            status: "complete".into(),
            auth: None,
            email: None,
        }));
    }
    let account_id = account_id
        .and_then(|id| Uuid::parse_str(&id).ok())
        .ok_or_else(|| error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;
    let email: Option<String> = db
        .query_row(
            "SELECT email FROM accounts WHERE id = ?1",
            params![account_id.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| internal(ServerError::Db(e)))?;
    let token = new_session(&mut db, account_id).map_err(internal)?;
    Ok(Json(PasskeyStatusResponse {
        status: "complete".into(),
        auth: Some(AuthResponse { account_id, token }),
        email,
    }))
}

pub async fn list_passkeys(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<PasskeyListResponse> {
    let session = authenticate(&state, &headers)?;
    let mut db = state.db.checkout();
    let rows = db
        .query_all(
            "SELECT id, label, created_at, last_used_at FROM passkey_credentials \
             WHERE account_id = ?1 ORDER BY created_at",
            params![session.account_id.to_string()],
            |r| {
                Ok((
                    r.get::<String>(0)?,
                    r.get::<String>(1)?,
                    r.get::<String>(2)?,
                    r.get::<Option<String>>(3)?,
                ))
            },
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    let mut passkeys = Vec::new();
    for (id, label, created_at, last_used_at) in rows {
        let parse = |s: &str| {
            chrono::DateTime::parse_from_rfc3339(s)
                .map(|t| t.with_timezone(&chrono::Utc))
                .unwrap_or_else(|_| chrono::Utc::now())
        };
        passkeys.push(PasskeyInfo {
            id,
            label,
            created_at: parse(&created_at),
            last_used_at: last_used_at.as_deref().map(parse),
        });
    }
    Ok(Json(PasskeyListResponse { passkeys }))
}

pub async fn delete_passkey(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(credential_id): Path<String>,
) -> ApiResult<serde_json::Value> {
    let session = authenticate(&state, &headers)?;
    let mut db = state.db.checkout();
    let deleted = db
        .execute(
            "DELETE FROM passkey_credentials WHERE id = ?1 AND account_id = ?2",
            params![credential_id, session.account_id.to_string()],
        )
        .map_err(|e| internal(ServerError::Db(e)))?;
    if deleted == 0 {
        return Err(error(StatusCode::NOT_FOUND, "passkey not found"));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

// ---------- WebAuthn verification ----------

fn verify_ceremony(
    state: &AppState,
    ticket: &Ticket,
    rp_id: &str,
    origins: &[String],
    credential: &CredentialJson,
) -> Result<Uuid, String> {
    let client_data = b64url_decode(&credential.response.client_data_json)?;
    let client: serde_json::Value =
        serde_json::from_slice(&client_data).map_err(|_| "invalid clientDataJSON".to_string())?;
    let expected_type = if ticket.kind == "enroll" {
        "webauthn.create"
    } else {
        "webauthn.get"
    };
    if client["type"].as_str() != Some(expected_type) {
        return Err("unexpected WebAuthn ceremony type".into());
    }
    let challenge = client["challenge"]
        .as_str()
        .ok_or("missing challenge in clientDataJSON")?;
    if b64url_decode(challenge)? != ticket.challenge {
        return Err("challenge mismatch".into());
    }
    let origin = client["origin"].as_str().ok_or("missing origin")?;
    if !origins.iter().any(|o| o == origin) {
        return Err(format!(
            "origin {origin} is not allowed for this server (expected {})",
            origins.join(" or ")
        ));
    }
    if client["crossOrigin"].as_bool() == Some(true) {
        return Err("cross-origin WebAuthn is not accepted".into());
    }
    let client_hash = Sha256::digest(&client_data);

    if ticket.kind == "enroll" {
        let account_id = ticket.account_id.ok_or("enroll ticket has no account")?;
        let attestation = b64url_decode(
            credential
                .response
                .attestation_object
                .as_deref()
                .ok_or("missing attestationObject")?,
        )?;
        let (auth_data, fmt, att_stmt) = parse_attestation_object(&attestation)?;
        let parsed = parse_auth_data(&auth_data, rp_id)?;
        let (cred_id, cose_key) = parsed
            .attested
            .ok_or("attestation carries no credential public key")?;
        if b64url(&cred_id) != credential.id {
            return Err("credential id mismatch".into());
        }
        let key = parse_cose_key(&cose_key)?;
        match fmt.as_str() {
            "none" => {}
            "packed" => {
                if att_stmt_get(&att_stmt, "x5c").is_some() {
                    return Err(
                        "packed attestation with x5c is not supported; enroll with a platform passkey (attestation none)"
                            .into(),
                    );
                }
                let sig = att_stmt_get(&att_stmt, "sig")
                    .and_then(|v| v.as_bytes())
                    .ok_or("packed attestation missing signature")?;
                let mut signed = auth_data.clone();
                signed.extend(client_hash);
                verify_signature(&key, &signed, sig)?;
            }
            other => {
                return Err(format!(
                    "attestation format {other} is not supported; enroll with a platform passkey (attestation none)"
                ));
            }
        }
        let mut db = state.db.checkout();
        let existing: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM passkey_credentials WHERE account_id = ?1",
                params![account_id.to_string()],
                |r| r.get(0),
            )
            .map_err(|e| format!("database error: {e}"))?;
        if existing >= crate::MAX_PASSKEYS_PER_ACCOUNT {
            return Err("passkey limit reached for this account".into());
        }
        let inserted = db.execute(
            "INSERT INTO passkey_credentials \
             (id, account_id, public_key_cose, sign_count, label, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                b64url(&cred_id),
                account_id.to_string(),
                BASE64.encode(&cose_key),
                parsed.sign_count as i64,
                ticket.label,
                chrono::Utc::now().to_rfc3339(),
            ],
        );
        match inserted {
            Ok(_) => Ok(account_id),
            Err(e) if e.is_constraint_violation() => Err("this passkey is already enrolled".into()),
            Err(e) => Err(format!("database error: {e}")),
        }
    } else {
        let auth_data = b64url_decode(
            credential
                .response
                .authenticator_data
                .as_deref()
                .ok_or("missing authenticatorData")?,
        )?;
        let signature = b64url_decode(
            credential
                .response
                .signature
                .as_deref()
                .ok_or("missing signature")?,
        )?;
        let parsed = parse_auth_data(&auth_data, rp_id)?;
        let mut db = state.db.checkout();
        let row: Option<(String, String, i64)> = db
            .query_row(
                "SELECT account_id, public_key_cose, sign_count FROM passkey_credentials \
                 WHERE id = ?1",
                params![credential.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| format!("database error: {e}"))?;
        let (account_id, cose_b64, stored_count) =
            row.ok_or("passkey is not enrolled on this server")?;
        let account_id =
            Uuid::parse_str(&account_id).map_err(|_| "stored account id invalid".to_string())?;
        if let Some(user_handle) = &credential.response.user_handle
            && !user_handle.is_empty()
            && b64url_decode(user_handle)? != account_id.as_bytes()
        {
            return Err("user handle does not match the enrolled account".into());
        }
        let cose_key = BASE64
            .decode(cose_b64)
            .map_err(|_| "stored credential key invalid".to_string())?;
        let key = parse_cose_key(&cose_key)?;
        let mut signed = auth_data.clone();
        signed.extend(client_hash);
        verify_signature(&key, &signed, &signature)?;
        // Cloned-authenticator check; synced passkeys report 0.
        if (stored_count > 0 || parsed.sign_count > 0) && (parsed.sign_count as i64) <= stored_count
        {
            return Err("signature counter did not increase (possible cloned passkey)".into());
        }
        db.execute(
            "UPDATE passkey_credentials SET sign_count = ?1, last_used_at = ?2 WHERE id = ?3",
            params![
                parsed.sign_count as i64,
                chrono::Utc::now().to_rfc3339(),
                credential.id
            ],
        )
        .map_err(|e| format!("database error: {e}"))?;
        Ok(account_id)
    }
}

struct ParsedAuthData {
    sign_count: u32,
    /// (credential id, COSE public key bytes) when attested data present.
    attested: Option<(Vec<u8>, Vec<u8>)>,
}

fn parse_auth_data(auth_data: &[u8], rp_id: &str) -> Result<ParsedAuthData, String> {
    if auth_data.len() > MAX_AUTH_DATA_BYTES {
        return Err("authenticatorData too large".into());
    }
    if auth_data.len() < 37 {
        return Err("authenticatorData too short".into());
    }
    if auth_data[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        return Err("rpIdHash mismatch (passkey was created for a different site)".into());
    }
    let flags = auth_data[32];
    if flags & 0x01 == 0 {
        return Err("user-presence flag not set".into());
    }
    // UV is required in the options, so enforce it here too: a
    // presence-only touch (stolen key, no PIN/biometric) must not
    // enroll or sign in (issue #54).
    if flags & 0x04 == 0 {
        return Err("user-verification flag not set".into());
    }
    let sign_count = u32::from_be_bytes(auth_data[33..37].try_into().unwrap());
    let mut attested = None;
    if flags & 0x40 != 0 {
        // attestedCredentialData: aaguid(16) || credIdLen(2) || credId || COSE key
        if auth_data.len() < 37 + 18 {
            return Err("attested credential data truncated".into());
        }
        let cred_len = u16::from_be_bytes(auth_data[53..55].try_into().unwrap()) as usize;
        if cred_len > 1023 {
            return Err("credential id too long".into());
        }
        let cred_start = 55;
        let cred_end = cred_start + cred_len;
        if auth_data.len() < cred_end {
            return Err("credential id truncated".into());
        }
        let cred_id = auth_data[cred_start..cred_end].to_vec();
        // COSE key is one CBOR item; extensions may follow it.
        let mut offset = cred_end;
        let _ = cbor_parse(auth_data, &mut offset, 0)?;
        let cose_key = auth_data[cred_end..offset].to_vec();
        attested = Some((cred_id, cose_key));
    }
    Ok(ParsedAuthData {
        sign_count,
        attested,
    })
}

fn parse_attestation_object(bytes: &[u8]) -> Result<(Vec<u8>, String, Cbor), String> {
    if bytes.len() > MAX_ATTESTATION_BYTES {
        return Err("attestationObject too large".into());
    }
    let mut offset = 0;
    let value = cbor_parse(bytes, &mut offset, 0)?;
    let Cbor::Map(entries) = value else {
        return Err("attestationObject is not a CBOR map".into());
    };
    let get = |key: &str| {
        entries
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| v.clone())
    };
    let auth_data = get("authData")
        .and_then(|v| v.as_bytes().map(|b| b.to_vec()))
        .ok_or("attestationObject missing authData")?;
    let fmt = get("fmt")
        .and_then(|v| v.as_text().map(str::to_string))
        .ok_or("attestationObject missing fmt")?;
    let att_stmt = get("attStmt").unwrap_or(Cbor::Map(Vec::new()));
    Ok((auth_data, fmt, att_stmt))
}

fn att_stmt_get<'a>(att_stmt: &'a Cbor, key: &str) -> Option<&'a Cbor> {
    if let Cbor::Map(entries) = att_stmt {
        entries
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| v)
    } else {
        None
    }
}

enum CredKey {
    Es256 { x: [u8; 32], y: [u8; 32] },
    EdDsa { x: [u8; 32] },
}

fn parse_cose_key(bytes: &[u8]) -> Result<CredKey, String> {
    if bytes.len() > MAX_COSE_KEY_BYTES {
        return Err("COSE key too large".into());
    }
    let mut offset = 0;
    let value = cbor_parse(bytes, &mut offset, 0)?;
    let Cbor::Map(entries) = value else {
        return Err("COSE key is not a CBOR map".into());
    };
    let get_int = |label: i64| {
        entries
            .iter()
            .find(|(k, _)| k.as_int() == Some(label))
            .map(|(_, v)| v.clone())
    };
    let kty = get_int(1).and_then(|v| v.as_int());
    let alg = get_int(3).and_then(|v| v.as_int());
    let coord = |label: i64| -> Result<[u8; 32], String> {
        let bytes = get_int(label)
            .and_then(|v| v.as_bytes().map(|b| b.to_vec()))
            .ok_or("COSE key missing coordinate")?;
        bytes
            .try_into()
            .map_err(|_| "COSE coordinate is not 32 bytes".to_string())
    };
    match (kty, alg) {
        (Some(2), Some(-7)) => {
            if get_int(-1).and_then(|v| v.as_int()) != Some(1) {
                return Err("ES256 key is not on P-256".into());
            }
            Ok(CredKey::Es256 {
                x: coord(-2)?,
                y: coord(-3)?,
            })
        }
        (Some(1), Some(-8)) => {
            if get_int(-1).and_then(|v| v.as_int()) != Some(6) {
                return Err("EdDSA key is not Ed25519".into());
            }
            Ok(CredKey::EdDsa { x: coord(-2)? })
        }
        _ => Err(format!(
            "unsupported passkey algorithm (kty {kty:?}, alg {alg:?}); ES256 and EdDSA are supported"
        )),
    }
}

fn verify_signature(key: &CredKey, message: &[u8], signature: &[u8]) -> Result<(), String> {
    match key {
        CredKey::Es256 { x, y } => {
            use p256::ecdsa::signature::Verifier as _;
            let mut point = vec![0x04u8];
            point.extend(x);
            point.extend(y);
            let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                .map_err(|_| "invalid ES256 public key".to_string())?;
            let sig = p256::ecdsa::Signature::from_der(signature)
                .map_err(|_| "invalid ES256 signature encoding".to_string())?;
            verifying
                .verify(message, &sig)
                .map_err(|_| "passkey signature verification failed".to_string())
        }
        CredKey::EdDsa { x } => {
            use ed25519_dalek::Verifier as _;
            let verifying = ed25519_dalek::VerifyingKey::from_bytes(x)
                .map_err(|_| "invalid Ed25519 public key".to_string())?;
            let sig_bytes: [u8; 64] = signature
                .try_into()
                .map_err(|_| "invalid Ed25519 signature length".to_string())?;
            let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
            verifying
                .verify(message, &sig)
                .map_err(|_| "passkey signature verification failed".to_string())
        }
    }
}

// ---------- minimal bounded CBOR decoder ----------
//
// Only what attestation objects and COSE keys contain: unsigned /
// negative ints, byte and text strings, arrays, maps, bool/null.
// Indefinite lengths, tags and floats are rejected, nesting and
// lengths are bounded by the input size.

#[derive(Debug, Clone, PartialEq)]
enum Cbor {
    UInt(u64),
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

impl Cbor {
    fn as_text(&self) -> Option<&str> {
        if let Cbor::Text(s) = self {
            Some(s)
        } else {
            None
        }
    }
    fn as_bytes(&self) -> Option<&[u8]> {
        if let Cbor::Bytes(b) = self {
            Some(b)
        } else {
            None
        }
    }
    fn as_int(&self) -> Option<i64> {
        match self {
            Cbor::UInt(n) => i64::try_from(*n).ok(),
            Cbor::Int(n) => Some(*n),
            _ => None,
        }
    }
}

fn cbor_parse(bytes: &[u8], offset: &mut usize, depth: usize) -> Result<Cbor, String> {
    if depth > 16 {
        return Err("CBOR nesting too deep".into());
    }
    let head = *bytes.get(*offset).ok_or("truncated CBOR")?;
    *offset += 1;
    let major = head >> 5;
    let minor = head & 0x1f;
    let argument = |offset: &mut usize| -> Result<u64, String> {
        let take = |offset: &mut usize, n: usize| -> Result<u64, String> {
            let slice = bytes.get(*offset..*offset + n).ok_or("truncated CBOR")?;
            *offset += n;
            Ok(slice.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64))
        };
        match minor {
            0..=23 => Ok(minor as u64),
            24 => take(offset, 1),
            25 => take(offset, 2),
            26 => take(offset, 4),
            27 => take(offset, 8),
            _ => Err("indefinite/reserved CBOR length not supported".into()),
        }
    };
    match major {
        0 => Ok(Cbor::UInt(argument(offset)?)),
        1 => {
            let n = argument(offset)?;
            i64::try_from(n)
                .map(|n| Cbor::Int(-1 - n))
                .map_err(|_| "CBOR integer out of range".to_string())
        }
        2 | 3 => {
            let len = usize::try_from(argument(offset)?)
                .map_err(|_| "CBOR string too large".to_string())?;
            let end = offset
                .checked_add(len)
                .ok_or("CBOR string too large".to_string())?;
            let slice = bytes.get(*offset..end).ok_or("truncated CBOR string")?;
            *offset += len;
            if major == 2 {
                Ok(Cbor::Bytes(slice.to_vec()))
            } else {
                String::from_utf8(slice.to_vec())
                    .map(Cbor::Text)
                    .map_err(|_| "CBOR text is not UTF-8".to_string())
            }
        }
        4 => {
            let len = usize::try_from(argument(offset)?)
                .map_err(|_| "CBOR array too large".to_string())?;
            // Each element needs at least one input byte. Bounding
            // by *remaining* input (and not preallocating the
            // claimed length) stops a tiny crafted header from
            // amplifying into a huge allocation (issue #54).
            if len > bytes.len().saturating_sub(*offset) {
                return Err("CBOR array length exceeds input".into());
            }
            let mut items = Vec::with_capacity(len.min(32));
            for _ in 0..len {
                items.push(cbor_parse(bytes, offset, depth + 1)?);
            }
            Ok(Cbor::Array(items))
        }
        5 => {
            let len =
                usize::try_from(argument(offset)?).map_err(|_| "CBOR map too large".to_string())?;
            // Each entry needs at least two input bytes (key+value).
            if len > bytes.len().saturating_sub(*offset) / 2 {
                return Err("CBOR map length exceeds input".into());
            }
            let mut entries = Vec::with_capacity(len.min(32));
            for _ in 0..len {
                let key = cbor_parse(bytes, offset, depth + 1)?;
                let value = cbor_parse(bytes, offset, depth + 1)?;
                entries.push((key, value));
            }
            Ok(Cbor::Map(entries))
        }
        7 => match minor {
            20 => Ok(Cbor::Bool(false)),
            21 => Ok(Cbor::Bool(true)),
            22 => Ok(Cbor::Null),
            _ => Err("unsupported CBOR simple/float value".into()),
        },
        _ => Err("unsupported CBOR major type".into()),
    }
}

// ---------- browser ceremony page ----------

pub async fn page() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::REFERRER_POLICY, "no-referrer"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'",
            ),
        ],
        Html(PAGE_HTML),
    )
}

const PAGE_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Veyhost passkey</title>
<style>
  body { font-family: system-ui, sans-serif; background: #101418; color: #e8edf2;
         display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
  main { max-width: 26rem; padding: 2rem; text-align: center; }
  h1 { font-size: 1.25rem; } p { color: #a9b4c0; line-height: 1.5; }
  button { background: #2f6fed; color: white; border: 0; border-radius: .5rem;
           padding: .7rem 1.4rem; font-size: 1rem; cursor: pointer; }
  button:disabled { opacity: .5; cursor: default; }
  #status { min-height: 3em; }
</style>
</head>
<body>
<main>
  <h1 id="title">Veyhost passkey</h1>
  <p id="status">Enter the confirmation code shown in the Veyhost app.</p>
  <p><input id="code" inputmode="numeric" autocomplete="one-time-code"
       maxlength="6" placeholder="123456" aria-label="Confirmation code"
       style="font-size:1.4rem;letter-spacing:.3em;text-align:center;width:9em;
              padding:.4rem;border-radius:.5rem;border:1px solid #445"></p>
  <button id="go">Continue</button>
  <p>Only continue if you started this from the Veyhost app just now.
     This link expires in a few minutes and works once.</p>
</main>
<script>
// Ticket arrives in the fragment so it is never sent to the
// server (no access-log / Referer leakage); strip it from the
// address bar/history immediately after reading it.
const ticket = new URLSearchParams(location.hash.slice(1)).get("ticket");
history.replaceState(null, "", location.pathname);
const statusEl = document.getElementById("status");
const goBtn = document.getElementById("go");
const titleEl = document.getElementById("title");
const b64urlToBuf = (s) => {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
};
const bufToB64url = (buf) => {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
async function main() {
  if (!ticket) { statusEl.textContent = "Missing ticket. Start again from the Veyhost app."; goBtn.disabled = true; return; }
  if (!window.PublicKeyCredential) {
    statusEl.textContent = "This browser does not support passkeys. Use password sign-in in the app.";
    goBtn.disabled = true;
    return;
  }
  const codeEl = document.getElementById("code");
  codeEl.focus();
  await new Promise((resolve) => { goBtn.onclick = resolve; });
  const confirmCode = codeEl.value.trim();
  goBtn.disabled = true;
  statusEl.textContent = "Preparing…";
  let options;
  try {
    const res = await fetch("/v1/passkeys/ticket/" + ticket + "/options", {
      headers: { "x-veyhost-confirm-code": confirmCode },
    });
    options = await res.json();
    if (!res.ok) throw new Error(options.error || res.status);
  } catch (e) {
    statusEl.textContent = "Could not start (" + e.message + "). Check the code in the app and reload this page, or start again from the app.";
    return;
  }
  codeEl.style.display = "none";
  const pk = options.publicKey;
  pk.challenge = b64urlToBuf(pk.challenge);
  if (options.kind === "enroll") {
    titleEl.textContent = "Create a passkey for Veyhost";
    statusEl.textContent = "Your device will ask you to confirm (fingerprint, face, PIN or security key).";
    goBtn.textContent = "Create passkey";
    pk.user.id = b64urlToBuf(pk.user.id);
    for (const c of pk.excludeCredentials || []) c.id = b64urlToBuf(c.id);
  } else {
    titleEl.textContent = "Sign in to Veyhost with a passkey";
    statusEl.textContent = "Your device will ask you to confirm (fingerprint, face, PIN or security key).";
    goBtn.textContent = "Sign in with passkey";
    for (const c of pk.allowCredentials || []) c.id = b64urlToBuf(c.id);
  }
  goBtn.disabled = false;
  goBtn.onclick = async () => {
    goBtn.disabled = true;
    statusEl.textContent = "Waiting for your device…";
    try {
      const cred = options.kind === "enroll"
        ? await navigator.credentials.create({ publicKey: pk })
        : await navigator.credentials.get({ publicKey: pk });
      const r = cred.response;
      const payload = {
        confirm_code: confirmCode,
        credential: {
          id: cred.id,
          type: cred.type,
          response: {
            clientDataJSON: bufToB64url(r.clientDataJSON),
            attestationObject: r.attestationObject ? bufToB64url(r.attestationObject) : null,
            authenticatorData: r.authenticatorData ? bufToB64url(r.authenticatorData) : null,
            signature: r.signature ? bufToB64url(r.signature) : null,
            userHandle: r.userHandle ? bufToB64url(r.userHandle) : null,
          },
        },
      };
      const res = await fetch("/v1/passkeys/ticket/" + ticket + "/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      const out = await res.json();
      if (!res.ok) throw new Error(out.error || res.status);
      titleEl.textContent = "Done";
      statusEl.textContent = options.kind === "enroll"
        ? "Passkey created. Return to the Veyhost app — you can close this tab."
        : "Signed in. Return to the Veyhost app — you can close this tab.";
      goBtn.style.display = "none";
    } catch (e) {
      statusEl.textContent = "Passkey ceremony failed: " + e.message +
        ". You can retry here, or use password sign-in in the app.";
      goBtn.disabled = false;
    }
  };
}
main();
</script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{open_db, router};
    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    const HOST: &str = "localhost:8787";
    const ORIGIN: &str = "http://localhost:8787";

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
            .header("content-type", "application/json")
            .header("host", HOST)
            .header("origin", ORIGIN);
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

    async fn options_call(
        app: &Router,
        ticket_id: &str,
        code: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder()
            .method("GET")
            .uri(format!("/v1/passkeys/ticket/{ticket_id}/options"))
            .header("host", HOST)
            .header("origin", ORIGIN);
        if let Some(code) = code {
            builder = builder.header("x-veyhost-confirm-code", code);
        }
        let response = app
            .clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    // --- CBOR encoding helpers for the synthetic authenticator ---
    fn cbor_head(out: &mut Vec<u8>, major: u8, value: u64) {
        let major = major << 5;
        if value < 24 {
            out.push(major | value as u8);
        } else if value < 256 {
            out.push(major | 24);
            out.push(value as u8);
        } else if value < 65536 {
            out.push(major | 25);
            out.extend((value as u16).to_be_bytes());
        } else {
            out.push(major | 26);
            out.extend((value as u32).to_be_bytes());
        }
    }
    fn cbor_int(out: &mut Vec<u8>, value: i64) {
        if value >= 0 {
            cbor_head(out, 0, value as u64);
        } else {
            cbor_head(out, 1, (-1 - value) as u64);
        }
    }
    fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
        cbor_head(out, 2, bytes.len() as u64);
        out.extend(bytes);
    }
    fn cbor_text(out: &mut Vec<u8>, text: &str) {
        cbor_head(out, 3, text.len() as u64);
        out.extend(text.as_bytes());
    }

    /// A synthetic platform authenticator: ES256 credential, attestation
    /// `none`, discoverable (user handle = account id). This exercises
    /// the real server verification; only the browser/device is faked.
    struct FakeAuthenticator {
        signing: p256::ecdsa::SigningKey,
        cred_id: Vec<u8>,
        sign_count: u32,
    }

    impl FakeAuthenticator {
        fn new() -> Self {
            Self {
                signing: p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap(),
                cred_id: vec![0xabu8; 32],
                sign_count: 0,
            }
        }

        fn cose_key(&self) -> Vec<u8> {
            let point = self.signing.verifying_key().to_sec1_point(false);
            let mut out = Vec::new();
            cbor_head(&mut out, 5, 5);
            cbor_int(&mut out, 1);
            cbor_int(&mut out, 2); // kty EC2
            cbor_int(&mut out, 3);
            cbor_int(&mut out, -7); // alg ES256
            cbor_int(&mut out, -1);
            cbor_int(&mut out, 1); // crv P-256
            cbor_int(&mut out, -2);
            cbor_bytes(&mut out, point.x().unwrap());
            cbor_int(&mut out, -3);
            cbor_bytes(&mut out, point.y().unwrap());
            out
        }

        fn client_data(&self, kind: &str, challenge_b64url: &str, origin: &str) -> Vec<u8> {
            serde_json::json!({
                "type": kind,
                "challenge": challenge_b64url,
                "origin": origin,
                "crossOrigin": false,
            })
            .to_string()
            .into_bytes()
        }

        fn create(&mut self, challenge: &str, origin: &str) -> serde_json::Value {
            self.sign_count += 1;
            let mut auth_data = Vec::new();
            auth_data.extend(Sha256::digest(b"localhost"));
            auth_data.push(0x01 | 0x04 | 0x40); // UP | UV | AT
            auth_data.extend(self.sign_count.to_be_bytes());
            auth_data.extend([0u8; 16]); // aaguid
            auth_data.extend((self.cred_id.len() as u16).to_be_bytes());
            auth_data.extend(&self.cred_id);
            auth_data.extend(self.cose_key());
            let mut attestation = Vec::new();
            cbor_head(&mut attestation, 5, 3);
            cbor_text(&mut attestation, "fmt");
            cbor_text(&mut attestation, "none");
            cbor_text(&mut attestation, "attStmt");
            cbor_head(&mut attestation, 5, 0);
            cbor_text(&mut attestation, "authData");
            cbor_bytes(&mut attestation, &auth_data);
            serde_json::json!({
                "credential": {
                    "id": b64url(&self.cred_id),
                    "type": "public-key",
                    "response": {
                        "clientDataJSON": b64url(&self.client_data("webauthn.create", challenge, origin)),
                        "attestationObject": b64url(&attestation),
                    },
                }
            })
        }

        fn get(&mut self, challenge: &str, origin: &str, user_handle: &[u8]) -> serde_json::Value {
            use p256::ecdsa::signature::Signer as _;
            self.sign_count += 1;
            let mut auth_data = Vec::new();
            auth_data.extend(Sha256::digest(b"localhost"));
            auth_data.push(0x01 | 0x04); // UP | UV
            auth_data.extend(self.sign_count.to_be_bytes());
            let client_data = self.client_data("webauthn.get", challenge, origin);
            let mut signed = auth_data.clone();
            signed.extend(Sha256::digest(&client_data));
            let signature: p256::ecdsa::Signature = self.signing.sign(&signed);
            serde_json::json!({
                "credential": {
                    "id": b64url(&self.cred_id),
                    "type": "public-key",
                    "response": {
                        "clientDataJSON": b64url(&client_data),
                        "authenticatorData": b64url(&auth_data),
                        "signature": b64url(signature.to_der().as_bytes()),
                        "userHandle": b64url(user_handle),
                    },
                }
            })
        }
    }

    #[tokio::test]
    async fn passkey_enroll_and_login_flow() {
        let app = router(open_db(":memory:").unwrap());
        let (status, auth) = call(
            &app,
            "POST",
            "/v1/accounts/register",
            None,
            serde_json::json!({"email": "pk@example.com", "password": "long-password-1"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{auth}");
        let token = auth["token"].as_str().unwrap().to_string();
        let account_id = Uuid::parse_str(auth["account_id"].as_str().unwrap()).unwrap();
        let mut authenticator = FakeAuthenticator::new();

        // Enroll ticket → options → verify → poll complete (no session).
        let (status, ticket) = call(
            &app,
            "POST",
            "/v1/passkeys/enroll-ticket",
            Some(&token),
            serde_json::json!({"label": "test device"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{ticket}");
        let ticket_id = ticket["ticket_id"].as_str().unwrap().to_string();
        let poll_secret = ticket["poll_secret"].as_str().unwrap().to_string();
        let confirm_code = ticket["confirm_code"].as_str().unwrap().to_string();
        assert_eq!(confirm_code.len(), 6);
        // Ticket is in the fragment, never the query string (#54).
        assert_eq!(
            ticket["browser_url"].as_str().unwrap(),
            format!("/passkey#ticket={ticket_id}")
        );
        // Options are not released without the app-shown code.
        let (status, _) = options_call(&app, &ticket_id, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, options) = options_call(&app, &ticket_id, Some(&confirm_code)).await;
        assert_eq!(status, StatusCode::OK, "{options}");
        assert_eq!(options["kind"], "enroll");
        assert_eq!(
            options["publicKey"]["authenticatorSelection"]["userVerification"],
            "required"
        );
        assert_eq!(options["publicKey"]["rp"]["id"], "localhost");
        let challenge = options["publicKey"]["challenge"].as_str().unwrap();
        let mut payload = authenticator.create(challenge, ORIGIN);
        payload["confirm_code"] = serde_json::json!(confirm_code);
        let (status, out) = call(
            &app,
            "POST",
            &format!("/v1/passkeys/ticket/{ticket_id}/verify"),
            None,
            payload,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        let (status, poll) = call(
            &app,
            "POST",
            &format!("/v1/passkeys/ticket/{ticket_id}/poll"),
            None,
            serde_json::json!({"poll_secret": poll_secret}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{poll}");
        assert_eq!(poll["status"], "complete");
        assert!(poll["auth"].is_null(), "enroll must not mint a session");

        // Listed with its label.
        let (status, list) = call(
            &app,
            "GET",
            "/v1/passkeys",
            Some(&token),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{list}");
        assert_eq!(list["passkeys"][0]["label"], "test device");
        let cred_id = list["passkeys"][0]["id"].as_str().unwrap().to_string();

        // Login ticket (no auth) → assertion → poll returns a working session.
        let (status, ticket) = call(
            &app,
            "POST",
            "/v1/passkeys/login-ticket",
            None,
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{ticket}");
        let ticket_id = ticket["ticket_id"].as_str().unwrap().to_string();
        let poll_secret = ticket["poll_secret"].as_str().unwrap().to_string();
        let confirm_code = ticket["confirm_code"].as_str().unwrap().to_string();
        // Wrong poll secret is refused before completion too.
        let (status, _) = call(
            &app,
            "POST",
            &format!("/v1/passkeys/ticket/{ticket_id}/poll"),
            None,
            serde_json::json!({"poll_secret": "wrong"}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, poll) = call(
            &app,
            "POST",
            &format!("/v1/passkeys/ticket/{ticket_id}/poll"),
            None,
            serde_json::json!({"poll_secret": poll_secret}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(poll["status"], "pending");
        let (_, options) = options_call(&app, &ticket_id, Some(&confirm_code)).await;
        assert_eq!(options["kind"], "login");
        assert_eq!(options["publicKey"]["userVerification"], "required");
        let challenge = options["publicKey"]["challenge"]
            .as_str()
            .unwrap()
            .to_string();
        let mut payload = authenticator.get(&challenge, ORIGIN, account_id.as_bytes());
        payload["confirm_code"] = serde_json::json!(confirm_code);
        let (status, out) = call(
            &app,
            "POST",
            &format!("/v1/passkeys/ticket/{ticket_id}/verify"),
            None,
            payload,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        let (status, poll) = call(
            &app,
            "POST",
            &format!("/v1/passkeys/ticket/{ticket_id}/poll"),
            None,
            serde_json::json!({"poll_secret": poll_secret}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{poll}");
        assert_eq!(poll["status"], "complete");
        assert_eq!(poll["email"], "pk@example.com");
        let session_token = poll["auth"]["token"].as_str().unwrap().to_string();
        // The passkey session is a real session.
        let (status, devices) = call(
            &app,
            "GET",
            "/v1/devices",
            Some(&session_token),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{devices}");
        // Ticket is single-use: second poll is refused.
        let (status, _) = call(
            &app,
            "POST",
            &format!("/v1/passkeys/ticket/{ticket_id}/poll"),
            None,
            serde_json::json!({"poll_secret": poll_secret}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Replay with a stale counter is rejected as a possible clone.
        authenticator.sign_count = 1;
        let (_, ticket) = call(
            &app,
            "POST",
            "/v1/passkeys/login-ticket",
            None,
            serde_json::json!({}),
        )
        .await;
        let ticket_id = ticket["ticket_id"].as_str().unwrap().to_string();
        let confirm_code = ticket["confirm_code"].as_str().unwrap().to_string();
        let (_, options) = options_call(&app, &ticket_id, Some(&confirm_code)).await;
        let challenge = options["publicKey"]["challenge"]
            .as_str()
            .unwrap()
            .to_string();
        let mut payload = authenticator.get(&challenge, ORIGIN, account_id.as_bytes());
        payload["confirm_code"] = serde_json::json!(confirm_code);
        let (status, out) = call(
            &app,
            "POST",
            &format!("/v1/passkeys/ticket/{ticket_id}/verify"),
            None,
            payload,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{out}");
        assert!(out["error"].as_str().unwrap().contains("counter"), "{out}");

        // Wrong origin is rejected with the allowed origin named.
        authenticator.sign_count = 100;
        let (_, ticket) = call(
            &app,
            "POST",
            "/v1/passkeys/login-ticket",
            None,
            serde_json::json!({}),
        )
        .await;
        let ticket_id = ticket["ticket_id"].as_str().unwrap().to_string();
        let confirm_code = ticket["confirm_code"].as_str().unwrap().to_string();
        let (_, options) = options_call(&app, &ticket_id, Some(&confirm_code)).await;
        let challenge = options["publicKey"]["challenge"]
            .as_str()
            .unwrap()
            .to_string();
        let mut payload =
            authenticator.get(&challenge, "https://evil.example", account_id.as_bytes());
        payload["confirm_code"] = serde_json::json!(confirm_code);
        let (status, out) = call(
            &app,
            "POST",
            &format!("/v1/passkeys/ticket/{ticket_id}/verify"),
            None,
            payload,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{out}");
        assert!(out["error"].as_str().unwrap().contains("origin"), "{out}");

        // Password login still works; deleting the passkey removes it.
        let (status, _) = call(
            &app,
            "POST",
            "/v1/accounts/login",
            None,
            serde_json::json!({"email": "pk@example.com", "password": "long-password-1"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(
            &app,
            "DELETE",
            &format!("/v1/passkeys/{cred_id}"),
            Some(&token),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (_, list) = call(
            &app,
            "GET",
            "/v1/passkeys",
            Some(&token),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(list["passkeys"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn cbor_and_uv_guards() {
        // Crafted container headers claiming huge lengths on tiny
        // input are refused by remaining-input bounds (#54).
        for crafted in [
            vec![0x9a, 0xff, 0xff, 0xff, 0xff], // array(4294967295)
            vec![0xba, 0xff, 0xff, 0xff, 0xff], // map(4294967295)
            vec![0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // bytes(huge)
        ] {
            let mut offset = 0;
            assert!(cbor_parse(&crafted, &mut offset, 0).is_err());
        }
        assert!(parse_attestation_object(&vec![0u8; MAX_ATTESTATION_BYTES + 1]).is_err());
        // Presence without user verification is refused.
        let mut auth_data = Vec::new();
        auth_data.extend(Sha256::digest(b"localhost"));
        auth_data.push(0x01); // UP only, no UV
        auth_data.extend(1u32.to_be_bytes());
        let err = parse_auth_data(&auth_data, "localhost").err().unwrap();
        assert!(err.contains("user-verification"), "{err}");
    }

    #[test]
    fn cbor_parser_never_panics_on_fuzzed_input() {
        // Issue #83: the hand-written CBOR parser eats
        // authenticator-supplied bytes. Seeded random + mutated
        // inputs must return Ok/Err, never panic or allocate
        // beyond the input size.
        let mut state = 0xc130_0083u64;
        let mut next = move || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            state
        };
        let iterations = std::env::var("VEYHOST_FUZZ_ITERS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2_000usize);
        // A small valid map {"a": [1, "x", true, null]} to mutate.
        let seed: Vec<u8> = vec![0xa1, 0x61, b'a', 0x84, 0x01, 0x61, b'x', 0xf5, 0xf6];
        for i in 0..iterations {
            let input: Vec<u8> = if i % 2 == 0 {
                (0..(next() % 64)).map(|_| next() as u8).collect()
            } else {
                let mut bytes = seed.clone();
                for _ in 0..1 + next() % 6 {
                    if bytes.is_empty() {
                        break;
                    }
                    let at = (next() as usize) % bytes.len();
                    match next() % 3 {
                        0 => bytes[at] = next() as u8,
                        1 => bytes.insert(at, next() as u8),
                        _ => {
                            bytes.remove(at);
                        }
                    }
                }
                bytes
            };
            let mut offset = 0;
            let _ = cbor_parse(&input, &mut offset, 0);
            assert!(offset <= input.len(), "offset escaped the input");
            let _ = parse_attestation_object(&input);
            let _ = parse_auth_data(&input, "localhost");
        }
        // Deep nesting is refused, not recursed into a stack overflow.
        let deep = vec![0x81u8; 10_000];
        let mut offset = 0;
        assert!(cbor_parse(&deep, &mut offset, 0).is_err());
    }

    #[tokio::test]
    async fn wrong_confirm_codes_burn_ticket() {
        let app = router(open_db(":memory:").unwrap());
        let (_, auth) = call(
            &app,
            "POST",
            "/v1/accounts/register",
            None,
            serde_json::json!({"email": "code@example.com", "password": "long-password-1"}),
        )
        .await;
        let token = auth["token"].as_str().unwrap().to_string();
        let (_, ticket) = call(
            &app,
            "POST",
            "/v1/passkeys/enroll-ticket",
            Some(&token),
            serde_json::json!({"label": "x"}),
        )
        .await;
        let ticket_id = ticket["ticket_id"].as_str().unwrap().to_string();
        let code = ticket["confirm_code"].as_str().unwrap().to_string();
        let wrong = if code == "000000" { "111111" } else { "000000" };
        for _ in 0..MAX_CODE_ATTEMPTS {
            let (status, _) = options_call(&app, &ticket_id, Some(wrong)).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
        // Burned: even the right code no longer works.
        let (status, _) = options_call(&app, &ticket_id, Some(&code)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn passkey_page_is_served() {
        let app = router(open_db(":memory:").unwrap());
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/passkey")
                    .header("host", HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&bytes);
        assert!(html.contains("navigator.credentials"));
        assert!(html.contains("Only continue if you started this"));
        assert!(
            html.contains("location.hash"),
            "ticket must come from fragment"
        );
        assert!(!html.contains("location.search"));
    }
}
