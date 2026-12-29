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
    AuthResponse, ChangeRoleRequest, CreateTeamVaultRequest, CreateVaultRequest, Credentials,
    DeviceListResponse, DeviceResponse, InviteMemberRequest, PasskeyEnrollRequest,
    PasskeyListResponse, PasskeyPollRequest, PasskeyStatusResponse, PasskeyTicketResponse,
    PublishSharingKeyRequest, PullRequest, PullResponse, PushRequest, PushResponse,
    RegisterDeviceRequest, RemoveMemberRequest, RemoveMemberResponse, SharingKeyResponse,
    TeamVaultInfo, TeamVaultListResponse, VaultInfo, VaultListResponse,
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

/// Normalize a user-entered server URL: trim, drop trailing slashes,
/// require http(s). Plain http is allowed for self-hosted LAN installs
/// (records stay end-to-end encrypted; the account password and token
/// are the only things TLS would additionally protect, and the UI
/// says so next to the field).
pub fn normalize_server_url(raw: &str) -> Result<String> {
    let url = raw.trim().trim_end_matches('/');
    if url.is_empty() {
        return Err(ClientError::InvalidUrl("URL is empty".into()));
    }
    let parsed = reqwest::Url::parse(url)
        .map_err(|_| ClientError::InvalidUrl(format!("{url} is not a valid URL")))?;
    match parsed.scheme() {
        "http" | "https" => {}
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
            },
        )
        .await
    }

    pub async fn login(&self, email: &str, account_password: &str) -> Result<AuthResponse> {
        self.post(
            "/v1/accounts/login",
            None,
            &Credentials {
                email: email.to_string(),
                password: account_password.to_string(),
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
    ) -> Result<SharingKeyResponse> {
        let response = self
            .http
            .put(format!("{}/v1/accounts/sharing-key", self.base))
            .bearer_auth(token)
            .json(&PublishSharingKeyRequest {
                public_key_b64: public_key_b64.to_string(),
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
        role: crate::Role,
    ) -> Result<TeamVaultInfo> {
        let response = self
            .http
            .put(format!(
                "{}/v1/team-vaults/{vault_id}/members/{account_id}/role",
                self.base
            ))
            .bearer_auth(token)
            .json(&ChangeRoleRequest { role })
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
}
