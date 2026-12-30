//! Host-list derivation/caching and session-event repaint
//! gating, split out of `shell.rs` (file-size cap, issue #79).
//! `hosts()` is cached behind an `Rc` keyed by a fingerprint of
//! every input `HostInfo` derives from; stream session events
//! are coalesced by the shell loop and repaint-gated here by
//! surface visibility / window activity.

use std::rc::Rc;

use uuid::Uuid;

use crate::session::{SessionEvent, SessionState};
use crate::shell::{HostInfo, MainView, Shell, Tab, distro_from_facts};

/// High-frequency stream events: coalesced to one batch per
/// frame and repaint-gated by surface visibility.
pub(crate) fn session_event_is_stream(event: &SessionEvent) -> bool {
    matches!(
        event,
        SessionEvent::Output { .. }
            | SessionEvent::ConnectLog { .. }
            | SessionEvent::MonitorSample { .. }
            | SessionEvent::DockerLogLine { .. }
            | SessionEvent::DockerPullProgress { .. }
            | SessionEvent::OpsLogEntry { .. }
            | SessionEvent::TunnelStats { .. }
            | SessionEvent::TransferProgress { .. }
    )
}

/// Events the user must see/decide promptly, even while the
/// window is inactive.
pub(crate) fn session_event_needs_attention(event: &SessionEvent) -> bool {
    matches!(
        event,
        SessionEvent::HostKeyPrompt { .. }
            | SessionEvent::TransferConflict { .. }
            | SessionEvent::Failed { .. }
            | SessionEvent::Closed { .. }
    )
}

impl Shell {
    /// All hosts currently visible: only real records from the
    /// unlocked vault (empty while locked). Cached behind an
    /// `Rc` keyed by `hosts_fingerprint`: render asks several
    /// times per frame, and rebuilding cloned every host's
    /// strings, re-sorted and re-ran linear identity/group/tag
    /// lookups each time.
    pub fn hosts(&self) -> Rc<Vec<HostInfo>> {
        let fingerprint = self.hosts_fingerprint();
        if let Some((cached, hosts)) = &*self.hosts_cache.borrow()
            && *cached == fingerprint
        {
            return Rc::clone(hosts);
        }
        let hosts: Vec<HostInfo> = match &self.vault {
            Some(vault) => vault
                .data
                .search_hosts("")
                .into_iter()
                .map(|h| self.host_info(h))
                .collect(),
            None => Vec::new(),
        };
        let hosts = Rc::new(hosts);
        *self.hosts_cache.borrow_mut() = Some((fingerprint, Rc::clone(&hosts)));
        hosts
    }

    /// FNV-1a over every input `host_info` derives from: host
    /// fields, group/tag/identity names, team badge/edit rights,
    /// connected sessions (online) and monitor distro facts.
    /// Hashing bytes is allocation-free and far cheaper than the
    /// clone-sort-lookup rebuild it gates; any change to a
    /// displayed field changes the fingerprint.
    fn hosts_fingerprint(&self) -> u64 {
        // Word-at-a-time FNV-1a variant: the fingerprint runs on
        // every hosts() call (several per frame), so it must stay
        // far cheaper than the rebuild it gates. Chunking keeps
        // the same sensitivity — any byte change in any field
        // still changes the hash — at an eighth of the multiplies.
        fn mix(hash: &mut u64, bytes: &[u8]) {
            let mut chunks = bytes.chunks_exact(8);
            for chunk in &mut chunks {
                *hash ^= u64::from_le_bytes(chunk.try_into().expect("8-byte chunk"));
                *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
            let tail = chunks.remainder();
            if !tail.is_empty() {
                let mut last = [0u8; 8];
                last[..tail.len()].copy_from_slice(tail);
                *hash ^= u64::from_le_bytes(last) ^ (tail.len() as u64) << 56;
                *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
            *hash ^= 0xff ^ (bytes.len() as u64) << 8;
            *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        fn mix_opt(hash: &mut u64, value: Option<&[u8]>) {
            match value {
                Some(bytes) => {
                    mix(hash, &[1]);
                    mix(hash, bytes);
                }
                None => mix(hash, &[0]),
            }
        }
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        let Some(vault) = &self.vault else {
            mix(&mut hash, b"locked");
            return hash;
        };
        let data = &vault.data;
        mix(&mut hash, data.vault.id.as_bytes());
        for group in &data.groups {
            mix(&mut hash, group.id.as_bytes());
            mix(&mut hash, group.name.as_bytes());
        }
        for tag in &data.tags {
            mix(&mut hash, tag.id.as_bytes());
            mix(&mut hash, tag.name.as_bytes());
        }
        for identity in &data.identities {
            mix(&mut hash, identity.id.as_bytes());
            mix(&mut hash, identity.name.as_bytes());
            mix(&mut hash, identity.username.as_bytes());
        }
        for team in &data.team_vaults {
            mix(&mut hash, team.vault_id.as_bytes());
            mix(&mut hash, team.name.as_bytes());
            mix(&mut hash, team.role.label().as_bytes());
        }
        for host in &data.hosts {
            mix(&mut hash, host.id.as_bytes());
            mix(&mut hash, host.vault_id.as_bytes());
            mix_opt(
                &mut hash,
                host.group_id.as_ref().map(|id| id.as_bytes() as &[u8]),
            );
            mix(&mut hash, host.name.as_bytes());
            mix(&mut hash, host.hostname.as_bytes());
            mix(&mut hash, &host.port.to_le_bytes());
            mix_opt(
                &mut hash,
                host.identity_id.as_ref().map(|id| id.as_bytes() as &[u8]),
            );
            mix_opt(&mut hash, host.username.as_deref().map(str::as_bytes));
            for tag_id in &host.tag_ids {
                mix(&mut hash, tag_id.as_bytes());
            }
            mix_opt(
                &mut hash,
                host.last_connected_at
                    .map(|at| at.timestamp().to_le_bytes())
                    .as_ref()
                    .map(|bytes| bytes as &[u8]),
            );
            match &host.distro {
                Some(distro) => {
                    mix(&mut hash, &[1]);
                    mix(&mut hash, distro.id.as_bytes());
                    for token in &distro.id_like {
                        mix(&mut hash, token.as_bytes());
                    }
                    mix(&mut hash, distro.pretty_name.as_bytes());
                    mix_opt(&mut hash, distro.version_id.as_deref().map(str::as_bytes));
                }
                None => mix(&mut hash, &[0]),
            }
            let online = self
                .term_sessions
                .iter()
                .any(|t| t.host_id == host.id && t.state == SessionState::Connected);
            mix(&mut hash, &[u8::from(online)]);
            // No monitors (the common idle case) means no snapshot
            // facts: skip a hash lookup per host per fingerprint.
            match (!self.monitors.is_empty())
                .then(|| self.monitors.get(&host.id))
                .flatten()
                .and_then(|m| m.snapshot.as_ref())
            {
                Some(snapshot) => {
                    mix(&mut hash, &[1]);
                    mix(&mut hash, snapshot.host.os.as_bytes());
                    mix(&mut hash, snapshot.host.os_id.as_bytes());
                    mix(&mut hash, snapshot.host.os_id_like.as_bytes());
                    mix(&mut hash, snapshot.host.os_version.as_bytes());
                }
                None => mix(&mut hash, &[0]),
            }
        }
        hash
    }

    /// Whether a session-event batch should repaint the shell.
    /// Attention events always do; routine state events only
    /// while the window is active (activation repaints); stream
    /// events only when a surface they paint is visible.
    pub(crate) fn session_batch_should_notify(&self, batch: &[SessionEvent]) -> bool {
        if batch.iter().any(session_event_needs_attention) {
            return true;
        }
        if !self.window_active || self.gate_visible() {
            return false;
        }
        batch.iter().any(|event| match event {
            SessionEvent::Output { .. } | SessionEvent::ConnectLog { .. } => {
                self.terminal_visible()
            }
            SessionEvent::MonitorSample { .. } => {
                // Repainting the whole shell per sample rebuilt
                // the heaviest list on screen (300 service rows)
                // every 2 s. Samples paint the Monitor view and
                // the sidebar mini-bars; on heavy list tabs the
                // mini-bars refresh on the next interaction
                // instead of forcing a full rebuild per sample.
                self.tab == Tab::Monitor
                    || (!self.focus_active()
                        && !matches!(
                            self.tab,
                            Tab::Services
                                | Tab::Logs
                                | Tab::Network
                                | Tab::Docker
                                | Tab::Files
                                | Tab::Ops
                        ))
            }
            SessionEvent::DockerLogLine { .. } | SessionEvent::DockerPullProgress { .. } => {
                self.main_view == MainView::Workspace && self.nav == 0 && self.tab == Tab::Docker
            }
            SessionEvent::OpsLogEntry { .. } => {
                self.main_view == MainView::Workspace && self.nav == 0 && self.tab == Tab::Logs
            }
            SessionEvent::TunnelStats { .. } => {
                self.nav != 0 || self.main_view != MainView::Workspace
            }
            SessionEvent::TransferProgress { .. } => {
                self.main_view == MainView::Workspace && self.nav == 0 && self.tab == Tab::Files
            }
            _ => true,
        })
    }

    fn host_info(&self, h: &veyhost_core::Host) -> HostInfo {
        let vault = self.vault.as_ref().expect("host_info needs a vault");
        HostInfo {
            id: Some(h.id),
            name: h.name.clone(),
            address: h.hostname.clone(),
            port: h.port,
            username: h
                .username
                .clone()
                .or_else(|| {
                    vault
                        .data
                        .identity(h.identity_id)
                        .map(|i| i.username.clone())
                })
                .unwrap_or_default(),
            group: vault
                .data
                .group_name(h.group_id)
                .unwrap_or("Ungrouped")
                .into(),
            tags: vault.data.tag_names(h),
            identity_name: vault.data.identity(h.identity_id).map(|i| i.name.clone()),
            team_badge: vault.data.team_badge(h.vault_id),
            can_edit: vault.data.can_edit_vault(h.vault_id),
            online: self
                .term_sessions
                .iter()
                .any(|t| t.host_id == h.id && t.state == SessionState::Connected),
            last_connected_at: h.last_connected_at,
            distro: self
                .monitors
                .get(&h.id)
                .and_then(|m| m.snapshot.as_ref())
                .map(|snap| distro_from_facts(&snap.host))
                .filter(|d| !d.is_empty())
                .or_else(|| h.distro.clone()),
        }
    }

    /// Selected host's id from the cached host list: the ticker,
    /// chart refresh and render hot paths ask this every frame.
    /// It used to call `search_hosts("")` per ask — a fresh Vec,
    /// a sort, and two lowercased Strings per host — even though
    /// `hosts()` already caches exactly that ordering.
    pub fn selected_host_id(&self) -> Option<Uuid> {
        self.hosts().get(self.host).and_then(|h| h.id)
    }

    pub fn vault_unlocked(&self) -> bool {
        self.vault.is_some()
    }

    /// The gate replaces the whole shell while locked, so no
    /// real host name can render on a locked screen.
    pub fn gate_visible(&self) -> bool {
        self.vault.is_none() || self.recovery_to_show.is_some()
    }

    pub fn host(&self) -> Option<HostInfo> {
        // Clone the selected entry out of the cached list. This
        // used to re-run `search_hosts("")` (Vec + sort + two
        // lowercased Strings per host) and rebuild the HostInfo
        // (identity/group/tag lookups) on every render that asked.
        self.hosts().get(self.host).cloned()
    }
}
