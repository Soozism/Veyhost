//! Async HTTP client for the sync API (issues #9/#10).
//!
//! The client only ever sends: account credentials (register/login),
//! a bearer token, device names, and encrypted record envelopes plus
//! the Argon2id-wrapped vault key. The master password, the vault key
//! and record plaintext never leave the device. Errors never echo
//! credentials or tokens.

use std::time::Duration;

use uuid::Uuid;

use crate::{
    AuthResponse, ChangeRoleRequest, ChangeRoleResponse, CreateTeamVaultRequest,
    CreateVaultRequest, Credentials, DeviceListResponse, DeviceResponse, InviteMemberRequest,
    PasskeyEnrollRequest, PasskeyListResponse, PasskeyPollRequest, PasskeyStatusResponse,
    PasskeyTicketResponse, PublishSharingKeyRequest, PullRequest, PullResponse, PushRequest,
    PushResponse, RegisterDeviceRequest, RemoveMemberRequest, RemoveMemberResponse,
    RewrapMemberKeyRequest, SharingKeyResponse, SyncNotice, TeamVaultInfo, TeamVaultListResponse,
    TotpCodeRequest, TotpEnrollResponse, TotpStatusResponse, VaultInfo, VaultListResponse,
};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Server unreachable (offline, DNS, refused, timeout). Sync is
    /// offline-first: callers keep local data and retry later.
    #[error("sync server unreachable: {0}")]
    Offline(String),
    /// Server answered with an error status and a safe message.
    #[error("sync server error ({status}): {message}")]
    Http { status: u16, message: String },
    #[error("invalid sync server URL: {0}")]
    InvalidUrl(String),
    #[error("unexpected sync server response: {0}")]
    BadResponse(String),
}

pub type Result<T> = std::result::Result<T, ClientError>;

/// Whether `host` is provably local without resolving DNS: loopback,
/// private, link-local or unique-local IP literals, `localhost`
/// (including `*.localhost`), and mDNS `*.local` names. A public
/// hostname is never assumed local — it could resolve anywhere, and
/// a DNS answer could change between check and connect — so plain
/// http to one would send the account password and bearer token in
/// cleartext over an untrusted network (issue #57).
fn host_is_local(host: &reqwest::Url) -> bool {
    use std::net::IpAddr;
    match host.host_str() {
        None => false,
        Some(name) => {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if name == "localhost" || name.ends_with(".localhost") || name.ends_with(".local") {
                return true;
            }
            let bare = name.trim_start_matches('[').trim_end_matches(']');
            match bare.parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) => {
                    ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified()
                }
                Ok(IpAddr::V6(ip)) => {
                    ip.is_loopback()
                        || ip.is_unspecified()
                        // fe80::/10 link-local, fc00::/7 unique-local.
                        || (ip.segments()[0] & 0xffc0) == 0xfe80
                        || (ip.segments()[0] & 0xfe00) == 0xfc00
                }
                Err(_) => false,
            }
        }
    }
}

/// Normalize a user-entered server URL: trim, drop trailing slashes,
/// require https, except plain http to a provably local host (see
/// [`host_is_local`]) for self-hosted LAN installs. Records stay
/// end-to-end encrypted either way, but the account password and
/// bearer token are only protected by TLS, so http to a public host
/// is refused rather than warned about (issue #57).
pub fn normalize_server_url(raw: &str) -> Result<String> {
    let url = raw.trim().trim_end_matches('/');
    if url.is_empty() {
        return Err(ClientError::InvalidUrl("URL is empty".into()));
    }
    let parsed = reqwest::Url::parse(url)
        .map_err(|_| ClientError::InvalidUrl(format!("{url} is not a valid URL")))?;
    match parsed.scheme() {
        "https" => {}
        "http" if host_is_local(&parsed) => {}
        "http" => {
            return Err(ClientError::InvalidUrl(
                "plain http is only allowed for localhost/LAN servers; \
                 use https for a public sync server so your account \
                 password and token are not sent in cleartext"
                    .into(),
            ));
        }
        other => {
            return Err(ClientError::InvalidUrl(format!(
                "scheme {other} is not http or https"
            )));
        }
    }
    if parsed.host_str().is_none() {
        return Err(ClientError::InvalidUrl("URL has no host".into()));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ClientError::InvalidUrl(
            "URL must not contain credentials".into(),
        ));
    }
    Ok(url.to_string())
}

fn host_of(base: &str) -> String {
    base.split("://")
        .nth(1)
        .unwrap_or(base)
        .split('/')
        .next()
        .unwrap_or_default()
        .to_string()
}

/// Live change feed; see [`SyncClient::events`].
pub struct SyncEventStream {
    socket: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
}

impl SyncEventStream {
    /// Next notice, or `None` when the feed closed. Ping frames
    /// are answered; malformed frames are skipped, never fatal
    /// to the caller's sync loop.
    pub async fn next_notice(&mut self) -> Result<Option<SyncNotice>> {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        loop {
            match self.socket.next().await {
                Some(Ok(Message::Text(text))) => {
                    if let Ok(notice) = serde_json::from_str::<SyncNotice>(&text) {
                        return Ok(Some(notice));
                    }
                }
                Some(Ok(Message::Ping(payload))) => {
                    let _ = self.socket.send(Message::Pong(payload)).await;
                }
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Ok(_)) => {}
                Some(Err(e)) => {
                    return Err(ClientError::Offline(format!("change feed: {e}")));
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct SyncClient {
    base: String,
    http: reqwest::Client,
}

impl std::fmt::Debug for SyncClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncClient")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl SyncClient {
    pub fn new(server_url: &str) -> Result<Self> {
        let base = normalize_server_url(server_url)?;
        let http = reqwest::Client::builder()
            // Never let a redirect downgrade https to http (that
            // would re-send the bearer token in cleartext) or wander
            // to another host; the sync API does not redirect.
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                let downgrade = attempt.previous().last().is_some_and(|prev| {
                    prev.scheme() == "https" && attempt.url().scheme() != "https"
                });
                let cross_host = attempt
                    .previous()
                    .last()
                    .is_some_and(|prev| prev.host_str() != attempt.url().host_str());
                if downgrade || cross_host || attempt.previous().len() >= 3 {
                    attempt.error("refusing sync server redirect")
                } else {
                    attempt.follow()
                }
            }))
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("veyhost/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| ClientError::BadResponse(e.to_string()))?;
        Ok(Self { base, http })
    }

    pub fn base_url(&self) -> &str {
        &self.base
    }

    async fn post<T: serde::Serialize, R: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        token: Option<&str>,
        body: &T,
    ) -> Result<R> {
        let mut req = self.http.post(format!("{}{path}", self.base)).json(body);
        if let Some(token) = token {
            req = req.bearer_auth(token);
        }
        let response = req.send().await.map_err(map_reqwest_err)?;
        decode(response).await
    }

    async fn get<R: serde::de::DeserializeOwned>(&self, path: &str, token: &str) -> Result<R> {
        let response = self
            .http
            .get(format!("{}{path}", self.base))
            .bearer_auth(token)
            .send()
            .await
            .map_err(map_reqwest_err)?;
        decode(response).await
    }

    /// Open the realtime change feed (issue #10): a WebSocket
    /// that yields a [`SyncNotice`] whenever another device (or
    /// a team member) pushes. The caller reacts by syncing;
    /// periodic sync remains the fallback when the feed drops.
    pub async fn events(&self, token: &str) -> Result<SyncEventStream> {
        let ws_base = if let Some(rest) = self.base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            return Err(ClientError::InvalidUrl(self.base.clone()));
        };
        let request = tokio_tungstenite::tungstenite::http::Request::builder()
            .uri(format!("{ws_base}/v1/sync/events"))
            .header("authorization", format!("Bearer {token}"))
            .header("host", host_of(&self.base))
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header(
                "sec-websocket-key",
                tokio_tungstenite::tungstenite::handshake::client::generate_key(),
            )
            .body(())
            .map_err(|e| ClientError::BadResponse(e.to_string()))?;
        let (socket, _response) = tokio_tungstenite::connect_async(request)
            .await
            .map_err(|e| ClientError::Offline(format!("change feed: {e}")))?;
        Ok(SyncEventStream { socket })
    }

    pub async fn health(&self) -> Result<()> {
        let response = self
            .http
            .get(format!("{}/health", self.base))
            .send()
            .await
            .map_err(map_reqwest_err)?;
        let _: serde_json::Value = decode(response).await?;
        Ok(())
    }

    pub async fn register(&self, email: &str, account_password: &str) -> Result<AuthResponse> {
        self.post(
            "/v1/accounts/register",
            None,
            &Credentials {
                email: email.to_string(),
                password: account_password.to_string(),
                totp_code: None,
            },
        )
        .await
    }

    pub async fn login(&self, email: &str, account_password: &str) -> Result<AuthResponse> {
        self.login_with_totp(email, account_password, None).await
    }

    /// Login with an optional TOTP code (issue #9). When the
    /// account has 2FA enabled the server refuses a missing or
    /// wrong code with the same generic error as a bad password.
    pub async fn login_with_totp(
        &self,
        email: &str,
        account_password: &str,
        totp_code: Option<&str>,
    ) -> Result<AuthResponse> {
        self.post(
            "/v1/accounts/login",
            None,
            &Credentials {
                email: email.to_string(),
                password: account_password.to_string(),
                totp_code: totp_code.map(str::to_string),
            },
        )
        .await
    }

    /// Rotate the session token (issue #9): the server mints a
    /// fresh token bound to the same device and deletes the old
    /// one atomically, so a leaked old token dies at rotation.
    pub async fn rotate_session(&self, token: &str) -> Result<AuthResponse> {
        self.post(
            "/v1/accounts/session/rotate",
            Some(token),
            &serde_json::json!({}),
        )
        .await
    }

    pub async fn totp_status(&self, token: &str) -> Result<TotpStatusResponse> {
        self.get("/v1/accounts/totp", token).await
    }

    /// Start TOTP enrollment: returns the secret to put in an
    /// authenticator app. 2FA is not active until confirmed.
    pub async fn totp_enroll(&self, token: &str) -> Result<TotpEnrollResponse> {
        self.post(
            "/v1/accounts/totp/enroll",
            Some(token),
            &serde_json::json!({}),
        )
        .await
    }

    pub async fn totp_confirm(&self, token: &str, code: &str) -> Result<TotpStatusResponse> {
        self.post(
            "/v1/accounts/totp/confirm",
            Some(token),
            &TotpCodeRequest {
                code: code.to_string(),
            },
        )
        .await
    }

    /// Disable 2FA; requires a current code so a stolen session
    /// alone cannot strip the second factor.
    pub async fn totp_disable(&self, token: &str, code: &str) -> Result<TotpStatusResponse> {
        self.post(
            "/v1/accounts/totp/disable",
            Some(token),
            &TotpCodeRequest {
                code: code.to_string(),
            },
        )
        .await
    }

    // ---------- passkey login (issue #3) ----------

    /// Start a passkey login ceremony: returns a ticket whose
    /// `browser_url` the app opens in the system browser, then polls.
    pub async fn passkey_login_ticket(&self) -> Result<PasskeyTicketResponse> {
        self.post("/v1/passkeys/login-ticket", None, &serde_json::json!({}))
            .await
    }

    /// Start enrolling a new passkey for the signed-in account.
    pub async fn passkey_enroll_ticket(
        &self,
        token: &str,
        label: &str,
    ) -> Result<PasskeyTicketResponse> {
        self.post(
            "/v1/passkeys/enroll-ticket",
            Some(token),
            &PasskeyEnrollRequest {
                label: label.to_string(),
            },
        )
        .await
    }

    /// Poll a passkey ticket. A completed login ticket returns the
    /// session exactly once (the ticket is deleted server-side).
    pub async fn passkey_poll(
        &self,
        ticket_id: Uuid,
        poll_secret: &str,
    ) -> Result<PasskeyStatusResponse> {
        self.post(
            &format!("/v1/passkeys/ticket/{ticket_id}/poll"),
            None,
            &PasskeyPollRequest {
                poll_secret: poll_secret.to_string(),
            },
        )
        .await
    }

    pub async fn list_passkeys(&self, token: &str) -> Result<PasskeyListResponse> {
        self.get("/v1/passkeys", token).await
    }

    pub async fn delete_passkey(&self, token: &str, credential_id: &str) -> Result<()> {
        let response = self
            .http
            .delete(format!("{}/v1/passkeys/{credential_id}", self.base))
            .bearer_auth(token)
            .send()
            .await
            .map_err(map_reqwest_err)?;
        let _: serde_json::Value = decode(response).await?;
        Ok(())
    }

    pub async fn logout(&self, token: &str) -> Result<()> {
        let _: serde_json::Value = self
            .post("/v1/accounts/logout", Some(token), &serde_json::json!({}))
            .await?;
        Ok(())
    }

    /// Register this device, or re-bind an existing device id to the
    /// current session. Binding is what lets the server revoke one
    /// device's sessions without touching the others.
    pub async fn register_device(
        &self,
        token: &str,
        name: &str,
        device_id: Option<Uuid>,
    ) -> Result<DeviceResponse> {
        self.post(
            "/v1/devices",
            Some(token),
            &RegisterDeviceRequest {
                name: name.to_string(),
                device_id,
            },
        )
        .await
    }

    pub async fn list_devices(&self, token: &str) -> Result<DeviceListResponse> {
        self.get("/v1/devices", token).await
    }

    pub async fn revoke_device(&self, token: &str, device_id: Uuid) -> Result<()> {
        let response = self
            .http
            .delete(format!("{}/v1/devices/{device_id}", self.base))
            .bearer_auth(token)
            .send()
            .await
            .map_err(map_reqwest_err)?;
        let _: serde_json::Value = decode(response).await?;
        Ok(())
    }

    pub async fn list_vaults(&self, token: &str) -> Result<VaultListResponse> {
        self.get("/v1/vaults", token).await
    }

    pub async fn create_vault(&self, token: &str, req: &CreateVaultRequest) -> Result<VaultInfo> {
        self.post("/v1/vaults", Some(token), req).await
    }

    pub async fn push(&self, token: &str, req: &PushRequest) -> Result<PushResponse> {
        self.post("/v1/sync/push", Some(token), req).await
    }

    pub async fn pull(&self, token: &str, req: &PullRequest) -> Result<PullResponse> {
        self.post("/v1/sync/pull", Some(token), req).await
    }

    // ---------- team vaults (issue #24) ----------

    /// Publish this account's X25519 sharing public key so teammates
    /// can wrap team vault keys for it. Idempotent for the same key.
    pub async fn publish_sharing_key(
        &self,
        token: &str,
        public_key_b64: &str,
        replace_existing: bool,
    ) -> Result<SharingKeyResponse> {
        let response = self
            .http
            .put(format!("{}/v1/accounts/sharing-key", self.base))
            .bearer_auth(token)
            .json(&PublishSharingKeyRequest {
                public_key_b64: public_key_b64.to_string(),
                replace_existing,
            })
            .send()
            .await
            .map_err(map_reqwest_err)?;
        decode(response).await
    }

    /// Look up an account's sharing public key by email, to invite
    /// them. 404 when no such account has published a key (the
    /// server does not distinguish unknown email from no key yet).
    pub async fn sharing_key_for_email(
        &self,
        token: &str,
        email: &str,
    ) -> Result<SharingKeyResponse> {
        let response = self
            .http
            .get(format!("{}/v1/accounts/sharing-key", self.base))
            .query(&[("email", email)])
            .bearer_auth(token)
            .send()
            .await
            .map_err(map_reqwest_err)?;
        decode(response).await
    }

    pub async fn list_team_vaults(&self, token: &str) -> Result<TeamVaultListResponse> {
        self.get("/v1/team-vaults", token).await
    }

    pub async fn create_team_vault(
        &self,
        token: &str,
        req: &CreateTeamVaultRequest,
    ) -> Result<TeamVaultInfo> {
        self.post("/v1/team-vaults", Some(token), req).await
    }

    pub async fn team_vault(&self, token: &str, vault_id: Uuid) -> Result<TeamVaultInfo> {
        self.get(&format!("/v1/team-vaults/{vault_id}"), token)
            .await
    }

    pub async fn invite_member(
        &self,
        token: &str,
        vault_id: Uuid,
        req: &InviteMemberRequest,
    ) -> Result<TeamVaultInfo> {
        self.post(
            &format!("/v1/team-vaults/{vault_id}/members"),
            Some(token),
            req,
        )
        .await
    }

    pub async fn accept_invite(&self, token: &str, vault_id: Uuid) -> Result<TeamVaultInfo> {
        self.post(
            &format!("/v1/team-vaults/{vault_id}/accept"),
            Some(token),
            &serde_json::json!({}),
        )
        .await
    }

    pub async fn decline_invite(&self, token: &str, vault_id: Uuid) -> Result<()> {
        let _: serde_json::Value = self
            .post(
                &format!("/v1/team-vaults/{vault_id}/decline"),
                Some(token),
                &serde_json::json!({}),
            )
            .await?;
        Ok(())
    }

    pub async fn change_member_role(
        &self,
        token: &str,
        vault_id: Uuid,
        account_id: Uuid,
        req: &ChangeRoleRequest,
    ) -> Result<ChangeRoleResponse> {
        let response = self
            .http
            .put(format!(
                "{}/v1/team-vaults/{vault_id}/members/{account_id}/role",
                self.base
            ))
            .bearer_auth(token)
            .json(req)
            .send()
            .await
            .map_err(map_reqwest_err)?;
        decode(response).await
    }

    /// Store a re-wrapped team key for a member who recovered
    /// their sharing identity (issue #56).
    pub async fn rewrap_member_key(
        &self,
        token: &str,
        vault_id: Uuid,
        account_id: Uuid,
        req: &RewrapMemberKeyRequest,
    ) -> Result<TeamVaultInfo> {
        let response = self
            .http
            .put(format!(
                "{}/v1/team-vaults/{vault_id}/members/{account_id}/wrapped-key",
                self.base
            ))
            .bearer_auth(token)
            .json(req)
            .send()
            .await
            .map_err(map_reqwest_err)?;
        decode(response).await
    }

    /// Cancel a pending invite (no rotation: the invitee never
    /// received the key). Active members are removed through
    /// [`Self::remove_member`], which rotates.
    pub async fn cancel_invite(
        &self,
        token: &str,
        vault_id: Uuid,
        account_id: Uuid,
    ) -> Result<TeamVaultInfo> {
        let response = self
            .http
            .delete(format!(
                "{}/v1/team-vaults/{vault_id}/members/{account_id}",
                self.base
            ))
            .bearer_auth(token)
            .send()
            .await
            .map_err(map_reqwest_err)?;
        decode(response).await
    }

    /// Remove an active member with atomic key rotation: the
    /// request carries every live record re-encrypted under the new
    /// key and the new key wrapped for every remaining member.
    pub async fn remove_member(
        &self,
        token: &str,
        vault_id: Uuid,
        account_id: Uuid,
        req: &RemoveMemberRequest,
    ) -> Result<RemoveMemberResponse> {
        self.post(
            &format!("/v1/team-vaults/{vault_id}/members/{account_id}/remove"),
            Some(token),
            req,
        )
        .await
    }
}

fn map_reqwest_err(e: reqwest::Error) -> ClientError {
    // reqwest error strings contain the URL (safe: no credentials in
    // it, enforced by normalize_server_url) but never headers/body.
    if e.is_connect() || e.is_timeout() || e.is_request() {
        ClientError::Offline(e.to_string())
    } else {
        ClientError::BadResponse(e.to_string())
    }
}

async fn decode<R: serde::de::DeserializeOwned>(response: reqwest::Response) -> Result<R> {
    let status = response.status();
    let text = response
        .text()
        .await
        .map_err(|e| ClientError::BadResponse(e.to_string()))?;
    if !status.is_success() {
        let message = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
            .unwrap_or_else(|| status.canonical_reason().unwrap_or("error").to_string());
        return Err(ClientError::Http {
            status: status.as_u16(),
            message,
        });
    }
    serde_json::from_str(&text).map_err(|e| ClientError::BadResponse(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_normalization() {
        assert_eq!(
            normalize_server_url(" https://sync.example.com/ ").unwrap(),
            "https://sync.example.com"
        );
        assert_eq!(
            normalize_server_url("http://127.0.0.1:8787").unwrap(),
            "http://127.0.0.1:8787"
        );
        assert!(normalize_server_url("").is_err());
        assert!(normalize_server_url("ftp://example.com").is_err());
        assert!(normalize_server_url("https://user:pass@example.com").is_err());
        assert!(normalize_server_url("not a url").is_err());
    }

    #[test]
    fn plain_http_only_for_local_hosts() {
        // Issue #57: password + token must not go cleartext to a
        // public host just because the user typed http.
        for public in [
            "http://sync.example.com",
            "http://example.com:8787",
            "http://8.8.8.8:8787",
            "http://172.32.0.1:8787",
            "http://[2606:4700:4700::1111]:8787",
            "http://localhost.evil.example.com",
            "http://evil-local.example.com",
            "http://nas.lan",
        ] {
            assert!(normalize_server_url(public).is_err(), "{public} accepted");
        }
        for local in [
            "http://localhost:8787",
            "http://dev.localhost:8787",
            "http://nas.local:8787",
            "http://127.0.0.1:8787",
            "http://192.168.1.20:8787",
            "http://10.0.0.5:8787",
            "http://172.16.0.5:8787",
            "http://169.254.1.5:8787",
            "http://[::1]:8787",
            "http://[fe80::1]:8787",
            "http://[fd00::1]:8787",
        ] {
            assert!(normalize_server_url(local).is_ok(), "{local} refused");
        }
        assert!(normalize_server_url("https://sync.example.com").is_ok());
    }
}
