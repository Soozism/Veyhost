//! Auto-update client (Stage 5): signed-manifest check, verified
//! download, staged apply with rollback, restart.
//!
//! Trust model — the manifest URL is *not* trusted, the signature is:
//!
//! 1. The server (GitHub Releases, a self-hosted static host, any
//!    HTTPS file host) serves one JSON envelope:
//!    `{ "manifest": {…}, "signature": "<base64 Ed25519>" }` where the
//!    signature covers the canonical JSON encoding of `manifest`
//!    (serde struct field order, no whitespace — see
//!    [`Manifest::canonical_bytes`]).
//! 2. The client verifies the signature against a pinned release
//!    public key before trusting *any* field: the public key is
//!    injected at build time only (`VEYHOST_UPDATE_PUBKEY`, base64,
//!    read via `option_env!` by the release workflow). There is
//!    deliberately no runtime override — no environment variable,
//!    settings file entry or UI field can replace it (audit #46
//!    item 4: write access to the data directory must not become
//!    a trusted-manifest / RCE path). A self-hosted channel pins
//!    its own key by building with it. A build with no key pinned
//!    refuses to check — it never silently trusts an unsigned
//!    manifest.
//! 3. The artifact for this platform is downloaded to a staging file
//!    and verified against the manifest's SHA-256 and size before it
//!    is applied. A mismatch deletes the staging file.
//! 4. Apply is staged: the running executable is renamed to
//!    `<exe>.old` (allowed on Windows for a running exe, unlike
//!    overwrite), the staged file is moved into place, and any
//!    failure rolls the old binary back. The caller then restarts
//!    into the new binary. Installer artifacts (MSI/NSIS/DMG/DEB)
//!    are verified the same way and then handed to the OS installer
//!    instead of replacing the exe directly.
//!
//! HTTPS is required for the manifest and artifact URLs, except
//! loopback HTTP (local test server / LAN self-hosting during
//! development) — the signature still gates trust either way.
//!
//! There is no hosted update server in this repository and no
//! default manifest URL is baked in: the user (or the release
//! workflow, via `VEYHOST_UPDATE_MANIFEST_URL` at build time) points
//! the client at a manifest they control. See `docs/packaging.md`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Value of `manifest.format`; anything else is rejected.
pub const MANIFEST_FORMAT: &str = "veyhost-update";
/// Only manifest schema version this client understands.
pub const MANIFEST_SCHEMA: u32 = 1;
/// Hard cap on a manifest download (it is a few KB of JSON).
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
/// Hard cap on an artifact download (the app binary is tens of MB).
pub const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
/// Freeze protection (issue #62): a signed manifest whose
/// `released_at` is older than this is refused as stale. Without
/// an expiry, a network/server attacker can replay the last
/// signed manifest forever and freeze clients on a vulnerable
/// version while every check reports "up to date". 180 days is
/// deliberately generous — a channel that publishes nothing for
/// half a year must publish a fresh manifest (even for the same
/// version) before clients accept it again; the error says so.
pub const MAX_MANIFEST_AGE_SECS: i64 = 180 * 24 * 60 * 60;
/// Clock-skew allowance for a manifest dated slightly in the
/// future (publisher clock ahead of the client).
pub const MAX_MANIFEST_FUTURE_SKEW_SECS: i64 = 24 * 60 * 60;

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error(
        "no update public key is pinned in this build; use a release build (the key is compile-time only and cannot be set at runtime)"
    )]
    NoPublicKey,
    #[error("invalid update public key: {0}")]
    BadPublicKey(String),
    #[error("no update manifest URL configured")]
    NoManifestUrl,
    #[error("refusing non-HTTPS update URL (only loopback HTTP is allowed): {0}")]
    InsecureUrl(String),
    #[error("update request failed: {0}")]
    Http(String),
    #[error("update server returned HTTP {0}")]
    HttpStatus(u16),
    #[error("manifest is not valid: {0}")]
    BadManifest(String),
    #[error("manifest signature does not verify against the pinned release key")]
    BadSignature,
    #[error("manifest is for channel {found:?}, this client follows {expected:?}")]
    WrongChannel { found: String, expected: String },
    #[error("update manifest is stale or rolled back: {0}")]
    StaleManifest(String),
    #[error("manifest has no artifact for this platform ({0})")]
    NoArtifact(String),
    #[error("artifact size mismatch: manifest says {expected} bytes, downloaded {actual}")]
    SizeMismatch { expected: u64, actual: u64 },
    #[error("artifact SHA-256 mismatch: manifest {expected}, downloaded {actual}")]
    HashMismatch { expected: String, actual: String },
    #[error("download exceeds the {0}-byte safety cap")]
    TooLarge(u64),
    #[error("apply failed: {0}")]
    Apply(String),
    #[error("io error: {0}")]
    Io(String),
}

pub type Result<T> = std::result::Result<T, UpdateError>;

fn io_err(e: std::io::Error) -> UpdateError {
    UpdateError::Io(e.to_string())
}

/// How a downloaded artifact is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactKind {
    /// Raw executable (portable build): replaces the running exe.
    Binary,
    /// AppImage: a single file, replaces itself like a binary.
    #[serde(rename = "appimage")]
    AppImage,
    /// OS installer (MSI / NSIS exe / DMG / DEB): verified, then
    /// launched / handed to the OS; it owns the replacement.
    Installer,
}

impl ArtifactKind {
    pub fn replaces_exe(self) -> bool {
        matches!(self, ArtifactKind::Binary | ArtifactKind::AppImage)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    /// Absolute download URL (HTTPS, or loopback HTTP for tests).
    pub url: String,
    /// Lowercase hex SHA-256 of the artifact file.
    pub sha256: String,
    pub size: u64,
    pub kind: ArtifactKind,
    /// File name to stage as (e.g. `veyhost-0.2.0-linux-x86_64.AppImage`).
    pub file_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub format: String,
    pub schema: u32,
    /// Release version, semver (`0.2.0`, optionally `-beta.1`).
    pub version: String,
    /// Release channel this manifest belongs to (`stable`, `beta`, …).
    pub channel: String,
    /// RFC 3339 release timestamp. Signed, and checked for
    /// freshness/rollback at check time (issue #62) — not merely
    /// informational.
    pub released_at: String,
    /// Optional release-notes URL shown in the UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_url: Option<String>,
    /// Artifacts keyed by platform id: `windows-x86_64`,
    /// `windows-aarch64`, `macos-x86_64`, `macos-aarch64`,
    /// `linux-x86_64`, `linux-aarch64`. A platform may publish
    /// several kinds under `<platform>:<kind>` keys
    /// (e.g. `linux-x86_64:appimage`, `windows-x86_64:msi`); the
    /// bare platform key is the default for that platform.
    pub artifacts: BTreeMap<String, Artifact>,
}

impl Manifest {
    /// The exact bytes the signature covers. Deterministic: serde
    /// emits struct fields in declaration order and `BTreeMap` keys
    /// sorted, with no whitespace.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("manifest serializes")
    }

    /// `released_at` as Unix seconds; malformed timestamps are a
    /// bad manifest, never silently ignored (issue #62).
    pub fn released_at_unix(&self) -> Result<i64> {
        parse_rfc3339_unix(&self.released_at).ok_or_else(|| {
            UpdateError::BadManifest(format!(
                "released_at {:?} is not an RFC 3339 timestamp",
                self.released_at
            ))
        })
    }

    pub fn validate(&self) -> Result<()> {
        if self.format != MANIFEST_FORMAT {
            return Err(UpdateError::BadManifest(format!(
                "format {:?}, expected {MANIFEST_FORMAT:?}",
                self.format
            )));
        }
        if self.schema != MANIFEST_SCHEMA {
            return Err(UpdateError::BadManifest(format!(
                "schema {}, this client understands {MANIFEST_SCHEMA}",
                self.schema
            )));
        }
        parse_version(&self.version).ok_or_else(|| {
            UpdateError::BadManifest(format!("version {:?} is not semver", self.version))
        })?;
        self.released_at_unix()?;
        if self.artifacts.is_empty() {
            return Err(UpdateError::BadManifest("no artifacts".into()));
        }
        for (platform, artifact) in &self.artifacts {
            check_url_allowed(&artifact.url)?;
            if artifact.sha256.len() != 64
                || !artifact.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(UpdateError::BadManifest(format!(
                    "artifact {platform}: sha256 is not 64 hex chars"
                )));
            }
            if artifact.size == 0 || artifact.size > MAX_ARTIFACT_BYTES {
                return Err(UpdateError::BadManifest(format!(
                    "artifact {platform}: implausible size {}",
                    artifact.size
                )));
            }
            if artifact.file_name.is_empty()
                || artifact.file_name.contains('/')
                || artifact.file_name.contains('\\')
                || artifact.file_name.contains("..")
            {
                return Err(UpdateError::BadManifest(format!(
                    "artifact {platform}: unsafe file_name {:?}",
                    artifact.file_name
                )));
            }
        }
        Ok(())
    }

    /// Artifact for `platform`, preferring the `preferred_kind`
    /// variant (`<platform>:<kind>`) when published, else the bare
    /// platform key.
    pub fn artifact_for(&self, platform: &str, preferred_kind: Option<&str>) -> Option<&Artifact> {
        if let Some(kind) = preferred_kind
            && let Some(artifact) = self.artifacts.get(&format!("{platform}:{kind}"))
        {
            return Some(artifact);
        }
        self.artifacts.get(platform)
    }
}

/// The signed envelope served at the manifest URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedManifest {
    pub manifest: Manifest,
    /// Base64 Ed25519 signature over `manifest.canonical_bytes()`.
    pub signature: String,
}

impl SignedManifest {
    pub fn sign(manifest: Manifest, signing_key: &SigningKey) -> Self {
        let signature = signing_key.sign(&manifest.canonical_bytes());
        Self {
            manifest,
            signature: BASE64.encode(signature.to_bytes()),
        }
    }

    /// Verify signature + manifest validity. Returns the trusted
    /// manifest; nothing in it may be used before this succeeds.
    pub fn verify(&self, public_key: &VerifyingKey) -> Result<&Manifest> {
        let sig_bytes = BASE64
            .decode(&self.signature)
            .map_err(|_| UpdateError::BadSignature)?;
        let sig_array: [u8; 64] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| UpdateError::BadSignature)?;
        let signature = Signature::from_bytes(&sig_array);
        public_key
            .verify(&self.manifest.canonical_bytes(), &signature)
            .map_err(|_| UpdateError::BadSignature)?;
        self.manifest.validate()?;
        Ok(&self.manifest)
    }
}

/// Parse a base64 Ed25519 public key (32 bytes).
pub fn parse_public_key(base64_key: &str) -> Result<VerifyingKey> {
    let bytes = BASE64
        .decode(base64_key.trim())
        .map_err(|e| UpdateError::BadPublicKey(e.to_string()))?;
    let array: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| UpdateError::BadPublicKey("key is not 32 bytes".into()))?;
    VerifyingKey::from_bytes(&array).map_err(|e| UpdateError::BadPublicKey(e.to_string()))
}

/// Generate a fresh release signing key. The private half must be
/// stored offline / in CI secrets — never in the repository.
pub fn generate_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand::fill(&mut seed);
    SigningKey::from_bytes(&seed)
}

pub fn signing_key_from_base64(base64_key: &str) -> Result<SigningKey> {
    let bytes = BASE64
        .decode(base64_key.trim())
        .map_err(|e| UpdateError::BadPublicKey(e.to_string()))?;
    let array: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| UpdateError::BadPublicKey("signing key is not 32 bytes".into()))?;
    Ok(SigningKey::from_bytes(&array))
}

pub fn public_key_base64(key: &VerifyingKey) -> String {
    BASE64.encode(key.to_bytes())
}

pub fn signing_key_base64(key: &SigningKey) -> String {
    BASE64.encode(key.to_bytes())
}

/// The release public key pinned into this build, if any.
///
/// Compile-time only (audit #46 item 4): the value is read with
/// `option_env!` from the build environment, so it is baked into
/// the binary by the release workflow. The runtime environment,
/// the plaintext `update.settings` file and the Settings UI have
/// no way to supply or replace it — an attacker who can write the
/// data directory (but does not have the master password or the
/// release signing key) cannot point the client at a manifest
/// signed with their own key. `None` = this build cannot verify
/// updates and must refuse to check.
pub fn pinned_public_key() -> Result<Option<VerifyingKey>> {
    match option_env!("VEYHOST_UPDATE_PUBKEY") {
        Some(baked) if !baked.trim().is_empty() => parse_public_key(baked).map(Some),
        _ => Ok(None),
    }
}

/// Default manifest URL baked in at build time by the release
/// workflow; empty for dev/self-hosted builds (user sets it in
/// Settings → Updates).
pub fn baked_manifest_url() -> Option<&'static str> {
    match option_env!("VEYHOST_UPDATE_MANIFEST_URL") {
        Some(url) if !url.trim().is_empty() => Some(url),
        _ => None,
    }
}

/// Platform id used as the manifest artifact key for this build.
pub fn current_platform() -> String {
    let os = if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };
    let arch = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    };
    format!("{os}-{arch}")
}

/// Preferred artifact kind for how this copy was installed. An
/// AppImage updates itself; a portable binary updates itself;
/// anything else takes the platform default (installer on
/// Windows/macOS, AppImage/tarball default on Linux per manifest).
pub fn preferred_kind() -> Option<&'static str> {
    if std::env::var_os("APPIMAGE").is_some() {
        return Some("appimage");
    }
    if crate::portable::is_portable() {
        return Some("portable");
    }
    None
}

// ---------- versions ----------

/// Parsed semver: numeric core + optional prerelease identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub core: [u64; 3],
    pub prerelease: Vec<String>,
}

pub fn parse_version(text: &str) -> Option<Version> {
    let text = text.trim().trim_start_matches('v');
    let (core_text, prerelease_text) = match text.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (text, None),
    };
    // Build metadata (+…) does not affect precedence.
    let core_text = core_text.split('+').next()?;
    let mut core = [0u64; 3];
    let parts: Vec<&str> = core_text.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        core[i] = part.parse().ok()?;
    }
    let prerelease = match prerelease_text {
        Some(pre) => {
            let pre = pre.split('+').next()?;
            if pre.is_empty() {
                return None;
            }
            pre.split('.').map(str::to_string).collect()
        }
        None => Vec::new(),
    };
    Some(Version { core, prerelease })
}

/// Semver precedence: `a > b` means `a` is newer.
pub fn version_is_newer(candidate: &str, current: &str) -> bool {
    match (parse_version(candidate), parse_version(current)) {
        (Some(a), Some(b)) => compare_versions(&a, &b) == std::cmp::Ordering::Greater,
        _ => false,
    }
}

fn compare_versions(a: &Version, b: &Version) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match a.core.cmp(&b.core) {
        Ordering::Equal => {}
        other => return other,
    }
    // A release outranks any of its prereleases.
    match (a.prerelease.is_empty(), b.prerelease.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => {
            for (x, y) in a.prerelease.iter().zip(&b.prerelease) {
                let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(nx), Ok(ny)) => nx.cmp(&ny),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    _ => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            a.prerelease.len().cmp(&b.prerelease.len())
        }
    }
}

// ---------- URLs ----------

/// HTTPS everywhere; plain HTTP only to loopback (local test server,
/// `http://127.0.0.1:…`). The signature gates trust regardless —
/// this stops a network attacker from even feeding the client
/// junk / tracking checks over plaintext.
pub fn check_url_allowed(url: &str) -> Result<()> {
    if url.starts_with("https://") {
        return Ok(());
    }
    if let Some(rest) = url.strip_prefix("http://") {
        // IPv6 loopback is bracketed: http://[::1]:8788/…
        let host = if let Some(after_bracket) = rest.strip_prefix('[') {
            after_bracket.split(']').next().unwrap_or_default()
        } else {
            rest.split(['/', ':', '?', '#']).next().unwrap_or_default()
        };
        if host == "127.0.0.1" || host == "localhost" || host == "::1" {
            return Ok(());
        }
    }
    Err(UpdateError::InsecureUrl(url.to_string()))
}

// ---------- release timestamps / freeze protection (#62) ----------

/// Days since the Unix epoch for a civil date (Howard Hinnant's
/// algorithm); exact for the full RFC 3339 year range we accept.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

/// Parse an RFC 3339 timestamp (`2026-12-28T00:00:00Z`,
/// `…+03:30`, optional fractional seconds) to Unix seconds.
/// Strict: anything else is `None`, so a signed manifest cannot
/// smuggle an unparseable date past the freshness check.
pub fn parse_rfc3339_unix(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<i64> {
        let slice = text.get(range)?;
        if slice.bytes().all(|b| b.is_ascii_digit()) {
            slice.parse().ok()
        } else {
            None
        }
    };
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = num(0..4)?;
    let month = num(5..7)? as u32;
    let day = num(8..10)? as u32;
    let hour = num(11..13)?;
    let minute = num(14..16)?;
    let second = num(17..19)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // Reject impossible dates (Feb 30) by round-tripping.
    let days = days_from_civil(year, month, day);
    if civil_from_days(days) != (year, month, day) {
        return None;
    }
    let mut rest = &text[19..];
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        rest = &frac[digits..];
    }
    let offset_secs = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let oh = rest.get(1..3)?.parse::<i64>().ok()?;
        let om = rest.get(4..6)?.parse::<i64>().ok()?;
        if rest.as_bytes()[3] != b':' || oh > 23 || om > 59 {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };
    Some(days * 86_400 + hour * 3600 + minute * 60 + second.min(59) - offset_secs)
}

/// Format Unix seconds as an RFC 3339 UTC timestamp (the form
/// `packaging/make-manifest.py` emits).
pub fn format_rfc3339_utc(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// The newest manifest this client has ever accepted on a
/// channel, persisted in `update.settings` (issue #62). A later
/// check that is offered anything older — lower version, or an
/// earlier `released_at` — is a freeze/rollback attempt (or a
/// misconfigured mirror) and is refused, even though the old
/// manifest's signature still verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestHighWater {
    pub channel: String,
    pub version: String,
    pub released_at_unix: i64,
}

/// Freshness + rollback gate for a verified manifest (#62).
/// `now_unix` is injected for tests.
pub fn check_manifest_freshness(
    manifest: &Manifest,
    now_unix: i64,
    seen: Option<&ManifestHighWater>,
) -> Result<i64> {
    let released = manifest.released_at_unix()?;
    if released > now_unix + MAX_MANIFEST_FUTURE_SKEW_SECS {
        return Err(UpdateError::StaleManifest(format!(
            "released_at {} is in the future",
            manifest.released_at
        )));
    }
    if released < now_unix - MAX_MANIFEST_AGE_SECS {
        return Err(UpdateError::StaleManifest(format!(
            "released_at {} is more than {} days old; the update channel may be frozen —              download the latest release manually or ask the channel operator to publish a fresh manifest",
            manifest.released_at,
            MAX_MANIFEST_AGE_SECS / 86_400
        )));
    }
    if let Some(seen) = seen
        && seen.channel == manifest.channel
        && (version_is_newer(&seen.version, &manifest.version) || released < seen.released_at_unix)
    {
        return Err(UpdateError::StaleManifest(format!(
            "manifest {} ({}) is older than {} ({}) already seen on this channel;              refusing a possible freeze/rollback replay",
            manifest.version,
            manifest.released_at,
            seen.version,
            format_rfc3339_utc(seen.released_at_unix)
        )));
    }
    Ok(released)
}

// ---------- check / download ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    UpToDate {
        current: String,
        latest: String,
        /// For the caller's persisted high-water mark (#62).
        latest_released_at_unix: i64,
    },
    Available(Box<AvailableUpdate>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvailableUpdate {
    pub version: String,
    pub channel: String,
    pub released_at: String,
    pub released_at_unix: i64,
    pub notes_url: Option<String>,
    pub platform: String,
    pub artifact: Artifact,
}

fn http_client() -> Result<reqwest::Client> {
    // Redirects (issue #62): reqwest's default policy follows up
    // to 10, including HTTPS → plain HTTP. Every hop must pass
    // the same URL policy as the initial URL (HTTPS, or loopback
    // HTTP), and the chain is capped at 5.
    let redirect = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many update redirects");
        }
        match check_url_allowed(attempt.url().as_str()) {
            Ok(()) => attempt.follow(),
            Err(_) => attempt.error("update redirect to a non-HTTPS URL refused"),
        }
    });
    reqwest::Client::builder()
        .user_agent(concat!("veyhost/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(120))
        .redirect(redirect)
        .build()
        .map_err(|e| UpdateError::Http(e.to_string()))
}

/// Fetch + verify the manifest at `manifest_url` and decide whether
/// it offers something newer than `current_version` on `channel`
/// for `platform`. `seen` is the persisted high-water mark from
/// previous checks; a manifest older than it (or simply stale)
/// is refused (issue #62). The caller records the returned
/// version/`released_at` as the new high-water mark.
pub async fn check(
    manifest_url: &str,
    channel: &str,
    current_version: &str,
    platform: &str,
    preferred_kind: Option<&str>,
    public_key: &VerifyingKey,
    seen: Option<&ManifestHighWater>,
) -> Result<CheckOutcome> {
    if manifest_url.trim().is_empty() {
        return Err(UpdateError::NoManifestUrl);
    }
    check_url_allowed(manifest_url)?;
    let client = http_client()?;
    let response = client
        .get(manifest_url)
        .send()
        .await
        .map_err(|e| UpdateError::Http(e.to_string()))?;
    if !response.status().is_success() {
        return Err(UpdateError::HttpStatus(response.status().as_u16()));
    }
    let bytes = read_capped(response, MAX_MANIFEST_BYTES as u64).await?;
    let signed: SignedManifest =
        serde_json::from_slice(&bytes).map_err(|e| UpdateError::BadManifest(e.to_string()))?;
    let manifest = signed.verify(public_key)?.clone();
    if manifest.channel != channel {
        return Err(UpdateError::WrongChannel {
            found: manifest.channel.clone(),
            expected: channel.to_string(),
        });
    }
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let released_at_unix = check_manifest_freshness(&manifest, now_unix, seen)?;
    if !version_is_newer(&manifest.version, current_version) {
        return Ok(CheckOutcome::UpToDate {
            current: current_version.to_string(),
            latest: manifest.version.clone(),
            latest_released_at_unix: released_at_unix,
        });
    }
    let artifact = manifest
        .artifact_for(platform, preferred_kind)
        .ok_or_else(|| UpdateError::NoArtifact(platform.to_string()))?
        .clone();
    Ok(CheckOutcome::Available(Box::new(AvailableUpdate {
        version: manifest.version.clone(),
        channel: manifest.channel.clone(),
        released_at: manifest.released_at.clone(),
        released_at_unix,
        notes_url: manifest.notes_url.clone(),
        platform: platform.to_string(),
        artifact,
    })))
}

async fn read_capped(response: reqwest::Response, cap: u64) -> Result<Vec<u8>> {
    use futures::StreamExt as _;
    let mut stream = response.bytes_stream();
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| UpdateError::Http(e.to_string()))?;
        if out.len() as u64 + chunk.len() as u64 > cap {
            return Err(UpdateError::TooLarge(cap));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Download `artifact` into `staging_dir`, verifying size + SHA-256
/// as it streams. On any mismatch the partial file is deleted.
/// Returns the staged file path. `on_progress` receives
/// `(downloaded, total)` byte counts.
pub async fn download(
    artifact: &Artifact,
    staging_dir: &Path,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<PathBuf> {
    check_url_allowed(&artifact.url)?;
    std::fs::create_dir_all(staging_dir).map_err(io_err)?;
    let staged = staging_dir.join(&artifact.file_name);
    let partial = staging_dir.join(format!("{}.part", artifact.file_name));

    let result = download_inner(artifact, &partial, &mut on_progress).await;
    match result {
        Ok(()) => {
            std::fs::rename(&partial, &staged).map_err(io_err)?;
            Ok(staged)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&partial);
            Err(e)
        }
    }
}

async fn download_inner(
    artifact: &Artifact,
    partial: &Path,
    on_progress: &mut impl FnMut(u64, u64),
) -> Result<()> {
    use futures::StreamExt as _;
    use std::io::Write as _;

    let client = http_client()?;
    let response = client
        .get(&artifact.url)
        .send()
        .await
        .map_err(|e| UpdateError::Http(e.to_string()))?;
    if !response.status().is_success() {
        return Err(UpdateError::HttpStatus(response.status().as_u16()));
    }
    let mut file = std::fs::File::create(partial).map_err(io_err)?;
    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| UpdateError::Http(e.to_string()))?;
        downloaded += chunk.len() as u64;
        if downloaded > MAX_ARTIFACT_BYTES {
            return Err(UpdateError::TooLarge(MAX_ARTIFACT_BYTES));
        }
        hasher.update(&chunk);
        file.write_all(&chunk).map_err(io_err)?;
        on_progress(downloaded, artifact.size);
    }
    file.flush().map_err(io_err)?;
    drop(file);
    if downloaded != artifact.size {
        return Err(UpdateError::SizeMismatch {
            expected: artifact.size,
            actual: downloaded,
        });
    }
    let actual = hex(&hasher.finalize());
    if actual != artifact.sha256.to_lowercase() {
        return Err(UpdateError::HashMismatch {
            expected: artifact.sha256.clone(),
            actual,
        });
    }
    Ok(())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub fn sha256_file(path: &Path) -> Result<String> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).map_err(io_err)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(io_err)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------- apply / restart ----------

/// What applying a staged artifact did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    /// The executable at this path was replaced; restart into it.
    ReplacedExe { exe: PathBuf, backup: PathBuf },
    /// An OS installer was launched (or is ready to launch); it
    /// owns replacing the installation.
    InstallerLaunched { installer: PathBuf },
}

/// Re-verify a staged file against the signed manifest artifact
/// immediately before applying it (issue #62 TOCTOU): the bytes
/// verified at download time may have been swapped in the
/// staging directory since (another local process, a sync tool,
/// a hostile download). Size and SHA-256 must both match; on
/// mismatch nothing is applied and the staged file is left for
/// inspection.
pub fn verify_staged(staged: &Path, artifact: &Artifact) -> Result<()> {
    let metadata = std::fs::metadata(staged)
        .map_err(|e| UpdateError::Apply(format!("staged file {}: {e}", staged.display())))?;
    if metadata.len() != artifact.size {
        return Err(UpdateError::SizeMismatch {
            expected: artifact.size,
            actual: metadata.len(),
        });
    }
    let actual = sha256_file(staged)?;
    if actual != artifact.sha256.to_lowercase() {
        return Err(UpdateError::HashMismatch {
            expected: artifact.sha256.clone(),
            actual,
        });
    }
    Ok(())
}

/// Replace `exe` with the staged file, keeping `<exe>.old` as the
/// rollback copy. Works while `exe` is running: renaming a running
/// executable is allowed on Windows, Linux and macOS (overwriting
/// it is not, on Windows). On failure the old binary is restored.
///
/// Note for macOS `.app` bundles and distro packages: replacing the
/// bare exe inside a bundle/package breaks code-signing/package
/// ownership — those installs must use `ArtifactKind::Installer`
/// artifacts (DMG/DEB). This path is for portable/AppImage builds.
pub fn apply_replace_exe(staged: &Path, exe: &Path, artifact: &Artifact) -> Result<Applied> {
    // TOCTOU (#62): re-hash what is about to become the exe
    // before touching the current one.
    verify_staged(staged, artifact)?;
    let backup = exe.with_extension(match exe.extension() {
        Some(ext) => format!("{}.old", ext.to_string_lossy()),
        None => "old".to_string(),
    });
    // A previous update's backup may still be there (it is deleted
    // on the next successful start — see `cleanup_backup`); replace
    // it so rollback always points at the binary we just left.
    let _ = std::fs::remove_file(&backup);
    std::fs::rename(exe, &backup)
        .map_err(|e| UpdateError::Apply(format!("could not move current exe aside: {e}")))?;

    // Staging may be on another filesystem than the exe (data dir
    // vs install dir), so copy-then-rename within the exe's
    // directory instead of a bare rename.
    let exe_dir = exe.parent().unwrap_or_else(|| Path::new("."));
    let incoming = exe_dir.join(format!(
        ".{}.incoming",
        exe.file_name().unwrap_or_default().to_string_lossy()
    ));
    let install = (|| -> Result<()> {
        std::fs::copy(staged, &incoming).map_err(io_err)?;
        // Verify the copy that will actually be renamed into
        // place, closing the swap-during-copy window (#62).
        verify_staged(&incoming, artifact)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&incoming, std::fs::Permissions::from_mode(0o755))
                .map_err(io_err)?;
        }
        std::fs::rename(&incoming, exe).map_err(io_err)?;
        Ok(())
    })();
    if let Err(e) = install {
        let _ = std::fs::remove_file(&incoming);
        // Roll back: the old binary goes home again.
        let _ = std::fs::remove_file(exe);
        std::fs::rename(&backup, exe).map_err(|rollback| {
            UpdateError::Apply(format!(
                "install failed ({e}) and rollback also failed ({rollback}); \
                 previous binary is at {}",
                backup.display()
            ))
        })?;
        return Err(UpdateError::Apply(format!(
            "install failed, previous version restored: {e}"
        )));
    }
    Ok(Applied::ReplacedExe {
        exe: exe.to_path_buf(),
        backup,
    })
}

/// The app is a GUI-subsystem process with no console of its own:
/// spawning a console program without `CREATE_NO_WINDOW` makes
/// Windows allocate a brand-new visible cmd window for the child,
/// which flashes open and shut on every call.
fn no_console_window(cmd: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

/// Launch a verified OS installer. MSI/NSIS on Windows run
/// directly (the installer shows its own UI / UAC prompt); a DMG
/// is opened in Finder; a DEB is handed to the system package
/// handler via `xdg-open`. The app should exit right after so the
/// installer can replace its files.
pub fn apply_installer(staged: &Path, artifact: &Artifact) -> Result<Applied> {
    // TOCTOU (#62): re-hash immediately before launch.
    verify_staged(staged, artifact)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(staged, std::fs::Permissions::from_mode(0o755));
    }
    let mut command = if cfg!(target_os = "windows") {
        // NSIS silent-ish upgrade would be `/S`; we deliberately
        // show the installer UI so the user sees what happens.
        std::process::Command::new(staged)
    } else if cfg!(target_os = "macos") {
        let mut cmd = std::process::Command::new("open");
        cmd.arg(staged);
        cmd
    } else {
        let mut cmd = std::process::Command::new("xdg-open");
        cmd.arg(staged);
        cmd
    };
    no_console_window(&mut command);
    command
        .spawn()
        .map_err(|e| UpdateError::Apply(format!("could not launch installer: {e}")))?;
    Ok(Applied::InstallerLaunched {
        installer: staged.to_path_buf(),
    })
}

/// Apply a staged artifact. `exe` is the running executable (or
/// `$APPIMAGE` path for AppImage installs). The artifact (from
/// the verified manifest) is required so the staged bytes are
/// re-verified at apply time (issue #62) — there is deliberately
/// no apply entry point that skips verification.
pub fn apply(staged: &Path, artifact: &Artifact, exe: &Path) -> Result<Applied> {
    // An AppImage only replaces itself when this process *is* that
    // AppImage ($APPIMAGE set, and `exe` is that path). A deb /
    // tarball install that downloads the AppImage artifact launches
    // it as a hand-off instead of overwriting /usr/bin.
    if artifact.kind == ArtifactKind::AppImage && std::env::var_os("APPIMAGE").is_none() {
        return apply_installer(staged, artifact);
    }
    if artifact.kind.replaces_exe() {
        apply_replace_exe(staged, exe, artifact)
    } else {
        apply_installer(staged, artifact)
    }
}

/// The file an update should replace: `$APPIMAGE` when running as
/// an AppImage (the mounted exe path is ephemeral), else the
/// current executable.
pub fn update_target_exe() -> Result<PathBuf> {
    if let Some(appimage) = std::env::var_os("APPIMAGE")
        && !appimage.is_empty()
    {
        return Ok(PathBuf::from(appimage));
    }
    std::env::current_exe().map_err(io_err)
}

/// Spawn the (new) executable detached; the caller exits right
/// after. Environment is inherited so portable/data-dir settings
/// carry over.
pub fn restart(exe: &Path) -> Result<()> {
    let mut cmd = std::process::Command::new(exe);
    no_console_window(&mut cmd);
    cmd.spawn()
        .map_err(|e| UpdateError::Apply(format!("could not restart into new version: {e}")))?;
    Ok(())
}

/// Delete the `<exe>.old` rollback copy left by a previous update.
/// Called on startup once the new version is known to run; a
/// still-running old process on Windows may keep it locked, in
/// which case this quietly does nothing and the next start retries.
pub fn cleanup_backup(exe: &Path) {
    let backup = exe.with_extension(match exe.extension() {
        Some(ext) => format!("{}.old", ext.to_string_lossy()),
        None => "old".to_string(),
    });
    let _ = std::fs::remove_file(backup);
}

// ---------- persisted update settings ----------

/// User update preferences, persisted as `update.settings` next to
/// the vault (same hand-editable `key = value` style as
/// `appearance.settings`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateSettings {
    /// Manifest URL; empty = use the baked-in default (if any).
    pub manifest_url: String,
    pub channel: String,
    /// Check in the background shortly after launch. Download and
    /// apply always need an explicit click — never silent.
    pub auto_check: bool,
    /// Freeze/rollback high-water mark (issue #62): newest
    /// manifest version + `released_at` accepted on `seen_channel`.
    /// Written by the client after each successful check, not a
    /// user preference; hand-editing it only weakens the owner's
    /// own freeze protection, like deleting the settings file.
    pub seen_channel: Option<String>,
    pub seen_version: Option<String>,
    pub seen_released_at_unix: Option<i64>,
    // NOTE: no public-key field, by design (audit #46 item 4).
    // The verification key is compile-time pinned only
    // (`pinned_public_key`); a `public_key = …` line left in an
    // old or attacker-written settings file is ignored on parse
    // and dropped on the next save.
}

impl Default for UpdateSettings {
    fn default() -> Self {
        Self {
            manifest_url: String::new(),
            channel: "stable".to_string(),
            auto_check: true,
            seen_channel: None,
            seen_version: None,
            seen_released_at_unix: None,
        }
    }
}

impl UpdateSettings {
    pub fn effective_manifest_url(&self) -> Option<String> {
        let url = self.manifest_url.trim();
        if !url.is_empty() {
            return Some(url.to_string());
        }
        if let Ok(env) = std::env::var("VEYHOST_UPDATE_MANIFEST_URL")
            && !env.trim().is_empty()
        {
            return Some(env);
        }
        baked_manifest_url().map(str::to_string)
    }

    pub fn parse(text: &str) -> Self {
        let mut settings = Self::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "manifest_url" => settings.manifest_url = value.to_string(),
                "channel" if !value.is_empty() => settings.channel = value.to_string(),
                "auto_check" => settings.auto_check = matches!(value, "on" | "true" | "1" | "yes"),
                "seen_channel" if !value.is_empty() => {
                    settings.seen_channel = Some(value.to_string())
                }
                "seen_version" if !value.is_empty() => {
                    settings.seen_version = Some(value.to_string())
                }
                "seen_released_at" => {
                    settings.seen_released_at_unix = value.parse().ok();
                }
                // `public_key` (and anything unknown) is ignored:
                // the pinned key cannot be overridden from this
                // plaintext file (audit #46 item 4).
                _ => {}
            }
        }
        settings
    }

    pub fn serialize(&self) -> String {
        let mut out = format!(
            "# Veyhost update settings. Safe to hand-edit.\n\
             # manifest_url: signed update manifest to check (empty = build default).\n\
             # channel: stable | beta. auto_check: check on launch (never auto-installs).\n\
             # The verification public key is pinned at build time and cannot be set here.\n\
             # seen_*: newest manifest accepted (freeze/rollback protection, written by the app).\n\
             manifest_url = {}\n\
             channel = {}\n\
             auto_check = {}\n",
            self.manifest_url,
            self.channel,
            if self.auto_check { "on" } else { "off" },
        );
        if let (Some(channel), Some(version), Some(released)) = (
            &self.seen_channel,
            &self.seen_version,
            self.seen_released_at_unix,
        ) {
            out.push_str(&format!(
                "seen_channel = {channel}\nseen_version = {version}\nseen_released_at = {released}\n"
            ));
        }
        out
    }

    /// The persisted high-water mark, if complete.
    pub fn high_water(&self) -> Option<ManifestHighWater> {
        Some(ManifestHighWater {
            channel: self.seen_channel.clone()?,
            version: self.seen_version.clone()?,
            released_at_unix: self.seen_released_at_unix?,
        })
    }

    /// Record an accepted manifest as the high-water mark.
    /// Monotonic within a channel: an older manifest never lowers
    /// it. Switching channels replaces the mark (the old channel's
    /// mark would false-positive as a rollback on the new one).
    pub fn record_seen(&mut self, channel: &str, version: &str, released_at_unix: i64) {
        if let Some(seen) = self.high_water()
            && seen.channel == channel
            && (version_is_newer(&seen.version, version)
                || released_at_unix < seen.released_at_unix)
        {
            return;
        }
        self.seen_channel = Some(channel.to_string());
        self.seen_version = Some(version.to_string());
        self.seen_released_at_unix = Some(released_at_unix);
    }

    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .map(|text| Self::parse(&text))
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(io_err)?;
        }
        let tmp = path.with_extension("settings.tmp");
        std::fs::write(&tmp, self.serialize()).map_err(io_err)?;
        std::fs::rename(&tmp, path).map_err(io_err)
    }
}

pub fn settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join("update.settings")
}

/// Portable-mode detection shared with `veyhost-store`'s data-dir
/// resolution: a `veyhost.portable` marker file or a `data/`
/// directory beside the executable, or `VEYHOST_PORTABLE=1`.
pub mod portable {
    use std::path::{Path, PathBuf};

    pub const MARKER_FILE: &str = "veyhost.portable";
    pub const DATA_DIR_NAME: &str = "data";

    /// Directory containing the running executable (or `$APPIMAGE`'s
    /// directory for AppImage, whose mount point is ephemeral).
    pub fn exe_dir() -> Option<PathBuf> {
        if let Some(appimage) = std::env::var_os("APPIMAGE")
            && !appimage.is_empty()
        {
            return PathBuf::from(appimage).parent().map(Path::to_path_buf);
        }
        std::env::current_exe()
            .ok()?
            .parent()
            .map(Path::to_path_buf)
    }

    /// Portable data dir for a given exe directory, if portable
    /// mode is signalled there. Pure for testability.
    pub fn portable_data_dir_in(exe_dir: &Path, env_flag: bool) -> Option<PathBuf> {
        if env_flag || exe_dir.join(MARKER_FILE).is_file() || exe_dir.join(DATA_DIR_NAME).is_dir() {
            Some(exe_dir.join(DATA_DIR_NAME))
        } else {
            None
        }
    }

    pub fn env_flag() -> bool {
        matches!(
            std::env::var("VEYHOST_PORTABLE").as_deref(),
            Ok("1") | Ok("true") | Ok("on") | Ok("yes")
        )
    }

    pub fn portable_data_dir() -> Option<PathBuf> {
        portable_data_dir_in(&exe_dir()?, env_flag())
    }

    pub fn is_portable() -> bool {
        portable_data_dir().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_manifest() -> Manifest {
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "linux-x86_64".to_string(),
            Artifact {
                url: "https://updates.example.com/veyhost-0.2.0-linux-x86_64.tar.gz".into(),
                sha256: "a".repeat(64),
                size: 1234,
                kind: ArtifactKind::Binary,
                file_name: "veyhost-0.2.0-linux-x86_64".into(),
            },
        );
        Manifest {
            format: MANIFEST_FORMAT.into(),
            schema: MANIFEST_SCHEMA,
            version: "0.2.0".into(),
            channel: "stable".into(),
            released_at: "2026-12-28T00:00:00Z".into(),
            notes_url: None,
            artifacts,
        }
    }

    #[test]
    fn signed_manifest_round_trip_and_tamper_rejected() {
        let key = generate_signing_key();
        let signed = SignedManifest::sign(test_manifest(), &key);
        let json = serde_json::to_string(&signed).unwrap();
        let parsed: SignedManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(
            parsed.verify(&key.verifying_key()).unwrap().version,
            "0.2.0"
        );

        // Tamper with the version after signing.
        let mut tampered = parsed.clone();
        tampered.manifest.version = "9.9.9".into();
        assert!(matches!(
            tampered.verify(&key.verifying_key()),
            Err(UpdateError::BadSignature)
        ));

        // Wrong key.
        let other = generate_signing_key();
        assert!(matches!(
            parsed.verify(&other.verifying_key()),
            Err(UpdateError::BadSignature)
        ));
    }

    #[test]
    fn key_base64_round_trip() {
        let key = generate_signing_key();
        let pub_b64 = public_key_base64(&key.verifying_key());
        assert_eq!(
            parse_public_key(&pub_b64).unwrap().to_bytes(),
            key.verifying_key().to_bytes()
        );
        let priv_b64 = signing_key_base64(&key);
        assert_eq!(
            signing_key_from_base64(&priv_b64)
                .unwrap()
                .verifying_key()
                .to_bytes(),
            key.verifying_key().to_bytes()
        );
        assert!(parse_public_key("not base64!!").is_err());
        assert!(parse_public_key(&BASE64.encode([1u8; 16])).is_err());
    }

    #[test]
    fn version_precedence() {
        assert!(version_is_newer("0.2.0", "0.1.0"));
        assert!(version_is_newer("1.0.0", "0.9.9"));
        assert!(!version_is_newer("0.1.0", "0.1.0"));
        assert!(!version_is_newer("0.1.0", "0.2.0"));
        assert!(version_is_newer("0.2.0", "0.2.0-beta.1"));
        assert!(!version_is_newer("0.2.0-beta.1", "0.2.0"));
        assert!(version_is_newer("0.2.0-beta.2", "0.2.0-beta.1"));
        assert!(version_is_newer("0.2.0-beta.10", "0.2.0-beta.2"));
        assert!(version_is_newer("v0.2.0", "0.1.0"));
        assert!(!version_is_newer("garbage", "0.1.0"));
        assert!(!version_is_newer("0.2.0", "garbage"));
    }

    #[test]
    fn url_policy() {
        assert!(check_url_allowed("https://example.com/manifest.json").is_ok());
        assert!(check_url_allowed("http://127.0.0.1:8788/manifest.json").is_ok());
        assert!(check_url_allowed("http://localhost:8788/manifest.json").is_ok());
        assert!(check_url_allowed("http://[::1]:8788/manifest.json").is_ok());
        assert!(check_url_allowed("http://example.com/manifest.json").is_err());
        assert!(check_url_allowed("http://127.0.0.1.evil.com/manifest.json").is_err());
        assert!(check_url_allowed("ftp://example.com/x").is_err());
    }

    #[test]
    fn manifest_validation_rejects_unsafe_artifacts() {
        let mut manifest = test_manifest();
        manifest
            .artifacts
            .get_mut("linux-x86_64")
            .unwrap()
            .file_name = "../evil".into();
        assert!(manifest.validate().is_err());
        let mut manifest = test_manifest();
        manifest.artifacts.get_mut("linux-x86_64").unwrap().url = "http://example.com/x".into();
        assert!(manifest.validate().is_err());
        let mut manifest = test_manifest();
        manifest.schema = 99;
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn artifact_kind_preference() {
        let mut manifest = test_manifest();
        manifest.artifacts.insert(
            "linux-x86_64:appimage".into(),
            Artifact {
                url: "https://example.com/veyhost.AppImage".into(),
                sha256: "b".repeat(64),
                size: 99,
                kind: ArtifactKind::AppImage,
                file_name: "veyhost.AppImage".into(),
            },
        );
        assert_eq!(
            manifest
                .artifact_for("linux-x86_64", Some("appimage"))
                .unwrap()
                .kind,
            ArtifactKind::AppImage
        );
        assert_eq!(
            manifest.artifact_for("linux-x86_64", None).unwrap().kind,
            ArtifactKind::Binary
        );
        assert!(manifest.artifact_for("windows-x86_64", None).is_none());
    }

    #[test]
    fn apply_replace_exe_and_rollback() {
        let dir = std::env::temp_dir().join(format!("veyhost-update-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("veyhost");
        std::fs::write(&exe, b"old-binary").unwrap();
        let staged = dir.join("staged");
        std::fs::write(&staged, b"new-binary").unwrap();

        let artifact = Artifact {
            url: "https://example.com/veyhost".into(),
            sha256: sha256_hex(b"new-binary"),
            size: b"new-binary".len() as u64,
            kind: ArtifactKind::Binary,
            file_name: "staged".into(),
        };
        let applied = apply_replace_exe(&staged, &exe, &artifact).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"new-binary");
        let Applied::ReplacedExe { backup, .. } = applied else {
            panic!("expected ReplacedExe");
        };
        assert_eq!(std::fs::read(&backup).unwrap(), b"old-binary");
        cleanup_backup(&exe);
        assert!(!backup.exists());

        // Missing staged file: exe untouched.
        assert!(apply_replace_exe(&dir.join("nope"), &exe, &artifact).is_err());
        assert_eq!(std::fs::read(&exe).unwrap(), b"new-binary");

        // Issue #62 TOCTOU: staged bytes swapped after download
        // verification are refused at apply, exe untouched — for
        // both the exe-replace and installer paths.
        std::fs::write(&staged, b"evil-binary").unwrap();
        let mut evil = artifact.clone();
        evil.size = b"evil-binary".len() as u64;
        assert!(matches!(
            apply_replace_exe(&staged, &exe, &artifact),
            Err(UpdateError::HashMismatch { .. }) | Err(UpdateError::SizeMismatch { .. })
        ));
        assert!(verify_staged(&staged, &artifact).is_err());
        assert!(apply_installer(&staged, &artifact).is_err());
        assert_eq!(std::fs::read(&exe).unwrap(), b"new-binary");
        // Same-size swap: hash alone catches it.
        std::fs::write(&staged, b"new-binarX").unwrap();
        assert!(matches!(
            apply(&staged, &artifact, &exe),
            Err(UpdateError::HashMismatch { .. })
        ));
        assert_eq!(std::fs::read(&exe).unwrap(), b"new-binary");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn artifact_kind_wire_names() {
        // The manifest wire format is a contract with
        // packaging/make-manifest.py — pin it.
        assert_eq!(
            serde_json::to_string(&ArtifactKind::Binary).unwrap(),
            "\"binary\""
        );
        assert_eq!(
            serde_json::to_string(&ArtifactKind::AppImage).unwrap(),
            "\"appimage\""
        );
        assert_eq!(
            serde_json::to_string(&ArtifactKind::Installer).unwrap(),
            "\"installer\""
        );
    }

    #[test]
    fn settings_round_trip() {
        let settings = UpdateSettings {
            manifest_url: "https://example.com/manifest.json".into(),
            channel: "beta".into(),
            auto_check: false,
            seen_channel: Some("beta".into()),
            seen_version: Some("0.3.0".into()),
            seen_released_at_unix: Some(1_800_000_000),
        };
        assert_eq!(UpdateSettings::parse(&settings.serialize()), settings);
        assert_eq!(UpdateSettings::parse(""), UpdateSettings::default());
        assert_eq!(
            UpdateSettings::parse("junk line\nchannel =\n").channel,
            "stable"
        );
    }

    /// Audit #46 item 4, adversarial: neither the plaintext
    /// settings file nor the runtime environment can replace the
    /// compile-time pinned key. An attacker who writes the data
    /// directory (or sets env vars for the process) and serves a
    /// manifest signed with their own key must still be refused:
    /// verification keeps using exactly the pinned key (or, in a
    /// build with none pinned, keeps refusing to check).
    #[test]
    fn runtime_public_key_override_is_ignored() {
        let attacker = generate_signing_key();
        let attacker_b64 = public_key_base64(&attacker.verifying_key());
        let pinned_before = pinned_public_key().unwrap().map(|key| key.to_bytes());

        // 1. Settings-file override: parsed, ignored, and dropped
        //    on re-serialize (so it cannot linger or take effect).
        let settings = UpdateSettings::parse(&format!(
            "manifest_url = https://evil.example.com/manifest.json\n\
             public_key = {attacker_b64}\n"
        ));
        assert_eq!(
            settings.manifest_url,
            "https://evil.example.com/manifest.json"
        );
        assert!(
            !settings.serialize().contains(&attacker_b64),
            "attacker key must not round-trip through settings"
        );
        assert!(!settings.serialize().contains("public_key ="));

        // 2. Runtime env override: same name as the build-time
        //    variable must have no effect at runtime.
        // SAFETY: this test only sets/removes a variable that no
        // code path reads at runtime any more; parallel tests in
        // this binary do not consult it either.
        unsafe { std::env::set_var("VEYHOST_UPDATE_PUBKEY", &attacker_b64) };
        let pinned_after = pinned_public_key().unwrap().map(|key| key.to_bytes());
        unsafe { std::env::remove_var("VEYHOST_UPDATE_PUBKEY") };
        assert_eq!(
            pinned_after, pinned_before,
            "runtime env must not change the pinned key"
        );
        assert_ne!(
            pinned_after,
            Some(attacker.verifying_key().to_bytes()),
            "attacker key must never become the pinned key"
        );

        // 3. A manifest signed by the attacker key does not verify
        //    against the pinned key (when this build has one); with
        //    none pinned there is nothing to verify against and
        //    the client refuses to check at all.
        let signed = SignedManifest::sign(test_manifest(), &attacker);
        match pinned_public_key().unwrap() {
            Some(pinned) => assert!(matches!(
                signed.verify(&pinned),
                Err(UpdateError::BadSignature)
            )),
            None => assert!(pinned_before.is_none()),
        }
    }

    #[test]
    fn portable_detection() {
        let dir =
            std::env::temp_dir().join(format!("veyhost-portable-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(portable::portable_data_dir_in(&dir, false).is_none());
        assert_eq!(
            portable::portable_data_dir_in(&dir, true),
            Some(dir.join("data"))
        );
        std::fs::write(dir.join(portable::MARKER_FILE), "").unwrap();
        assert_eq!(
            portable::portable_data_dir_in(&dir, false),
            Some(dir.join("data"))
        );
        std::fs::remove_file(dir.join(portable::MARKER_FILE)).unwrap();
        std::fs::create_dir_all(dir.join("data")).unwrap();
        assert_eq!(
            portable::portable_data_dir_in(&dir, false),
            Some(dir.join("data"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn rfc3339_parse_format_round_trip() {
        for (text, unix) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2026-12-28T00:00:00Z", 1_798_416_000),
            ("2026-12-28T03:30:00+03:30", 1_798_416_000),
            ("2026-12-27T19:00:00-05:00", 1_798_416_000),
            ("2024-02-29T12:00:00.5Z", 1_709_208_000),
        ] {
            assert_eq!(parse_rfc3339_unix(text), Some(unix), "{text}");
        }
        assert_eq!(format_rfc3339_utc(1_798_416_000), "2026-12-28T00:00:00Z");
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        for bad in [
            "",
            "2026-12-28",
            "2026-02-30T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-28 00:00:00Z",
            "2026-12-28T25:00:00Z",
            "yesterday",
            "2026-12-28T00:00:00+25:00",
        ] {
            assert_eq!(parse_rfc3339_unix(bad), None, "{bad}");
        }
        // Malformed released_at fails manifest validation.
        let mut manifest = test_manifest();
        manifest.released_at = "not-a-date".into();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn manifest_freshness_freeze_and_rollback() {
        // Issue #62.
        let manifest = test_manifest(); // 0.2.0, 2026-12-28
        let released = manifest.released_at_unix().unwrap();
        // Fresh: ok.
        assert!(check_manifest_freshness(&manifest, released + 3600, None).is_ok());
        // Frozen replay: same signed manifest served >180 days
        // later is refused, not "up to date".
        assert!(matches!(
            check_manifest_freshness(&manifest, released + MAX_MANIFEST_AGE_SECS + 1, None),
            Err(UpdateError::StaleManifest(_))
        ));
        // Future-dated beyond skew: refused.
        assert!(
            check_manifest_freshness(
                &manifest,
                released - MAX_MANIFEST_FUTURE_SKEW_SECS - 1,
                None
            )
            .is_err()
        );
        // Rollback: a newer manifest was already seen.
        let seen = ManifestHighWater {
            channel: "stable".into(),
            version: "0.3.0".into(),
            released_at_unix: released + 86_400,
        };
        assert!(matches!(
            check_manifest_freshness(&manifest, released + 90_000, Some(&seen)),
            Err(UpdateError::StaleManifest(_))
        ));
        // Same version re-published fresh (new released_at) after
        // the seen mark: ok — that is how a quiet channel renews.
        let mut renewed = manifest.clone();
        renewed.released_at = format_rfc3339_utc(released + 90_000);
        let seen_same = ManifestHighWater {
            channel: "stable".into(),
            version: "0.2.0".into(),
            released_at_unix: released,
        };
        assert!(check_manifest_freshness(&renewed, released + 90_000, Some(&seen_same)).is_ok());
        // Other channel's mark does not block.
        let seen_beta = ManifestHighWater {
            channel: "beta".into(),
            ..seen.clone()
        };
        assert!(check_manifest_freshness(&manifest, released + 3600, Some(&seen_beta)).is_ok());
        // Settings high-water is monotonic.
        let mut settings = UpdateSettings::default();
        settings.record_seen("stable", "0.3.0", released + 86_400);
        settings.record_seen("stable", "0.2.0", released);
        assert_eq!(settings.high_water().unwrap().version, "0.3.0");
        let parsed = UpdateSettings::parse(&settings.serialize());
        assert_eq!(parsed.high_water(), settings.high_water());
    }
}
