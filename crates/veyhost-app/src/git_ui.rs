//! Files/Git sub-tab (issue #122): a lightweight Git UI over the
//! server's own `git`, on exec channels of the host's existing
//! SSH connection (see `veyhost_ops::git` for the scripts,
//! parsers and command builders, `session.rs` for the worker).
//!
//! Discovery finds repositories under the home folder (or the
//! SFTP folder); the snapshot shows branch/upstream, working-tree
//! status, branches, diff and recent log for the pinned folder
//! (default: following the SFTP remote pane). Pull is
//! fast-forward only; pull/push/checkout/discard confirm with the
//! consequence named (the shell's `Confirm::GitAction`); fetch,
//! stage, commit, create-branch and clone run directly. Nothing
//! is invented: git-missing, not-a-repository, no-upstream and
//! not-connected are distinct honest states, and a disconnected
//! host keeps its last snapshot labelled as such.

use gpui::{
    Context, Div, FocusHandle, FontWeight, Role, SharedString, Stateful, div, prelude::*, px, rgb,
};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_ops::git::{GitAction, GitDiscovery, GitSnapshot};

use crate::components::*;
use crate::files::FilesSubTab;
use crate::session::GitFetchKind;
use crate::shell::{Confirm, Shell};
use crate::theme::*;

/// Rows rendered per list; the snapshot itself is already capped
/// in `veyhost-ops` (status is the unbounded one).
const STATUS_RENDER_CAP: usize = 200;
const BRANCH_RENDER_CAP: usize = 100;
const REPO_RENDER_CAP: usize = 100;
const DIFF_RENDER_CAP: usize = 800;

impl Shell {
    /// The folder Git probes for this host: the pinned repo, else
    /// the SFTP remote pane's current folder.
    fn git_repo_path(&self, host_id: Uuid) -> Option<String> {
        let files = self.files.get(&host_id)?;
        files
            .git
            .repo_path
            .clone()
            .or_else(|| (!files.remote.path.is_empty()).then(|| files.remote.path.clone()))
    }

    /// Where discovery searches by default: the remote home once
    /// SFTP has resolved it.
    fn git_discover_root(&self, host_id: Uuid) -> Option<String> {
        self.files
            .get(&host_id)
            .and_then(|f| f.remote_home.clone())
            .filter(|home| !home.is_empty())
    }

    /// Make sure the Git tab's data is loading over a live owner
    /// session. Called on sub-tab open and from the ticker while
    /// the tab is shown (covers connect/host-switch/SFTP-home
    /// arriving late). No-ops when everything is loaded/loading,
    /// so the ticker cannot spam exec channels.
    pub(crate) fn ensure_git(&mut self, host_id: Uuid) {
        let showing = self
            .files
            .get(&host_id)
            .is_some_and(|f| f.sub_tab == FilesSubTab::Git);
        if !showing {
            return;
        }
        // SFTP resolves the home folder discovery needs and the
        // folder the repo path follows.
        self.ensure_files(host_id);
        let Some(owner) = self.live_shell_session(host_id) else {
            return;
        };
        if let Some(files) = self.files.get_mut(&host_id) {
            files.owner_session = Some(owner);
        }
        let (need_discover, need_snapshot) = {
            let Some(files) = self.files.get(&host_id) else {
                return;
            };
            let git = &files.git;
            let discover_root = self.git_discover_root(host_id);
            let need_discover =
                !git.discovering && discover_root.is_some() && git.discover_root != discover_root;
            let repo = self.git_repo_path(host_id);
            let need_snapshot = !git.loading
                && git.action_busy.is_none()
                && repo.is_some()
                && git.snapshot_repo != repo;
            (
                need_discover.then_some(discover_root).flatten(),
                need_snapshot.then_some(repo).flatten(),
            )
        };
        if let Some(root) = need_discover {
            self.git_discover(host_id, root);
        }
        if let Some(repo) = need_snapshot {
            self.git_fetch_snapshot(host_id, repo);
        }
    }

    fn git_send_fetch(&mut self, host_id: Uuid, kind: GitFetchKind) -> Option<u64> {
        let owner = self.live_shell_session(host_id)?;
        if let Some(files) = self.files.get_mut(&host_id) {
            files.owner_session = Some(owner);
        }
        let op = self.next_files_op();
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
            session.git_fetch(op, kind);
        }
        Some(op)
    }

    pub(crate) fn git_discover(&mut self, host_id: Uuid, root: String) {
        let Some(op) = self.git_send_fetch(host_id, GitFetchKind::Discover { root: root.clone() })
        else {
            self.status_message = Some("Not connected — connect to discover repositories".into());
            return;
        };
        if let Some(files) = self.files.get_mut(&host_id) {
            files.git.discovering = true;
            files.git.discover_op = op;
            files.git.discover_root = Some(root);
            files.git.discover_error = None;
        }
    }

    pub(crate) fn git_fetch_snapshot(&mut self, host_id: Uuid, repo: String) {
        let Some(op) = self.git_send_fetch(host_id, GitFetchKind::Snapshot { repo: repo.clone() })
        else {
            return;
        };
        if let Some(files) = self.files.get_mut(&host_id) {
            files.git.loading = true;
            files.git.load_op = op;
            files.git.snapshot_repo = Some(repo);
            files.git.error = None;
        }
    }

    /// Refresh button: re-read discovery and the snapshot.
    pub(crate) fn git_refresh(&mut self, host_id: Uuid) {
        if self.live_shell_session(host_id).is_none() {
            self.status_message = Some("Not connected — connect to refresh Git".into());
            return;
        }
        if let Some(root) = self
            .files
            .get(&host_id)
            .and_then(|f| f.git.discover_root.clone())
            .or_else(|| self.git_discover_root(host_id))
        {
            self.git_discover(host_id, root);
        }
        if let Some(repo) = self.git_repo_path(host_id) {
            self.git_fetch_snapshot(host_id, repo);
        }
    }

    /// Open a discovered repository: pin it and read it.
    pub(crate) fn git_open_repo(&mut self, host_id: Uuid, path: String) {
        if let Some(files) = self.files.get_mut(&host_id) {
            files.git.repo_path = Some(path.clone());
        }
        self.git_fetch_snapshot(host_id, path);
    }

    /// Run an action, confirming first when it is destructive
    /// (pull/push/checkout/discard). Validation errors are
    /// reported here, before any round trip.
    pub(crate) fn git_request_action(&mut self, host_id: Uuid, action: GitAction) {
        if let Err(error) = veyhost_ops::git::build_git_action_command(&action) {
            self.status_message = Some(error.to_string());
            return;
        }
        if action.needs_confirmation() {
            self.confirm = Some(Confirm::GitAction { host_id, action });
        } else {
            self.git_run_action(host_id, action);
        }
    }

    /// Execute a (confirmed or non-destructive) action. One at a
    /// time per host; the snapshot refreshes when it finishes
    /// either way, so partial effects are visible.
    pub(crate) fn git_run_action(&mut self, host_id: Uuid, action: GitAction) {
        if self.refuse_if_read_only(host_id, &action.label()) {
            return;
        }
        self.audit_destructive(host_id, &action.label());
        let Some(owner) = self.live_shell_session(host_id) else {
            self.status_message = Some("Not connected — connect before running Git actions".into());
            return;
        };
        if self
            .files
            .get(&host_id)
            .is_some_and(|f| f.git.action_busy.is_some())
        {
            self.status_message = Some("Another Git action is still running".into());
            return;
        }
        let op = self.next_files_op();
        let label = action.label();
        if let Some(files) = self.files.get_mut(&host_id) {
            files.owner_session = Some(owner);
            files.git.action_busy = Some(label.clone());
            files.git.action_op = op;
            files.git.action_result = None;
        }
        self.status_message = Some(format!("{label}…"));
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
            session.git_run(op, action);
        }
    }

    /// Commit button / Enter in the message field.
    pub(crate) fn git_commit(&mut self, host_id: Uuid) {
        let (repo, message) = {
            let Some(files) = self.files.get(&host_id) else {
                return;
            };
            (
                self.git_repo_path(host_id),
                files.git.commit_message.clone(),
            )
        };
        let Some(repo) = repo else {
            self.status_message = Some("No repository folder selected".into());
            return;
        };
        self.git_request_action(host_id, GitAction::Commit { repo, message });
    }

    /// Clone button / Enter in the URL field. Clones into the
    /// SFTP folder when one is loaded, else the home folder.
    pub(crate) fn git_clone(&mut self, host_id: Uuid) {
        let (parent, url, dir) = {
            let Some(files) = self.files.get(&host_id) else {
                return;
            };
            let parent = if !files.remote.path.is_empty() {
                Some(files.remote.path.clone())
            } else {
                files.remote_home.clone()
            };
            let dir = files.git.clone_dir.trim().to_string();
            (
                parent,
                files.git.clone_url.clone(),
                (!dir.is_empty()).then_some(dir),
            )
        };
        let Some(parent) = parent else {
            self.status_message =
                Some("Browse to a folder in SFTP first — that is where the clone lands".into());
            return;
        };
        self.git_request_action(host_id, GitAction::Clone { parent, url, dir });
    }

    /// Create-branch button / Enter in the branch field.
    pub(crate) fn git_create_branch(&mut self, host_id: Uuid) {
        let (repo, branch) = {
            let Some(files) = self.files.get(&host_id) else {
                return;
            };
            (
                self.git_repo_path(host_id),
                files.git.new_branch.trim().to_string(),
            )
        };
        let Some(repo) = repo else {
            self.status_message = Some("No repository folder selected".into());
            return;
        };
        self.git_request_action(host_id, GitAction::CreateBranch { repo, branch });
    }

    // ---------- session events ----------

    pub(crate) fn on_git_discovery(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        root: &str,
        result: Result<Box<GitDiscovery>, String>,
    ) {
        let Some(files) = self.files.get_mut(&host_id) else {
            return;
        };
        if files.owner_session != Some(session_id)
            || files.git.discover_op != op
            || files.git.discover_root.as_deref() != Some(root)
        {
            return;
        }
        files.git.discovering = false;
        match result {
            Ok(discovery) => {
                files.git.discover_error = None;
                files.git.discovery = Some(*discovery);
            }
            Err(message) => files.git.discover_error = Some(message),
        }
    }

    pub(crate) fn on_git_snapshot(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        repo: &str,
        result: Result<Box<GitSnapshot>, String>,
    ) {
        let Some(files) = self.files.get_mut(&host_id) else {
            return;
        };
        if files.owner_session != Some(session_id)
            || files.git.load_op != op
            || files.git.snapshot_repo.as_deref() != Some(repo)
        {
            return;
        }
        files.git.loading = false;
        match result {
            Ok(snapshot) => {
                files.git.error = None;
                files.git.snapshot = Some(*snapshot);
            }
            Err(message) => files.git.error = Some(message),
        }
    }

    pub(crate) fn on_git_action_done(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        action: GitAction,
        message: Result<String, String>,
    ) {
        let mut current = false;
        if let Some(files) = self.files.get_mut(&host_id)
            && files.owner_session == Some(session_id)
            && files.git.action_op == op
        {
            files.git.action_busy = None;
            current = true;
        }
        if !current {
            return;
        }
        let ok = message.is_ok();
        if let Some(files) = self.files.get_mut(&host_id) {
            files.git.action_result = Some((
                ok,
                match &message {
                    Ok(message) => message.clone(),
                    Err(message) => format!("{} failed: {message}", action.label()),
                },
            ));
        }
        self.status_message = Some(match &message {
            Ok(message) => single_line(message),
            Err(message) => single_line(&format!("{} failed: {message}", action.label())),
        });
        if ok && let Some(files) = self.files.get_mut(&host_id) {
            match &action {
                GitAction::Commit { .. } => {
                    files.git.commit_message.clear();
                    files.git.commit_cursor = 0;
                }
                GitAction::Clone { .. } => {
                    files.git.clone_url.clear();
                    files.git.clone_cursor = 0;
                    files.git.clone_dir.clear();
                    files.git.clone_dir_cursor = 0;
                }
                GitAction::CreateBranch { .. } => {
                    files.git.new_branch.clear();
                    files.git.new_branch_cursor = 0;
                }
                _ => {}
            }
        }
        // Read the state back: exit 0 only means git accepted the
        // action; the refreshed snapshot is the truth. A clone
        // opens the new repository; checkout/pull/clone also
        // change what SFTP shows.
        match &action {
            GitAction::Clone { parent, url, dir } if ok => {
                let path = cloned_path(parent, url, dir.as_deref());
                self.git_open_repo(host_id, path);
                if let Some(root) = self.git_discover_root(host_id) {
                    self.git_discover(host_id, root);
                }
            }
            _ => {
                if let Some(repo) = self.git_repo_path(host_id) {
                    self.git_fetch_snapshot(host_id, repo);
                }
            }
        }
        if matches!(
            action,
            GitAction::Clone { .. } | GitAction::Checkout { .. } | GitAction::Pull { .. }
        ) {
            self.files_refresh(host_id, crate::files::PaneSide::Remote);
        }
    }

    // ---------- view ----------

    /// The Git sub-tab (issue #122).
    pub(crate) fn files_git_view(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        host: &crate::shell::HostInfo,
    ) -> Div {
        let files = self.files.get(&host_id);
        let connected = self.live_shell_session(host_id).is_some();
        let repo_path = self.git_repo_path(host_id);
        let pinned = files.and_then(|f| f.git.repo_path.clone());
        let remote_path = files.map(|f| f.remote.path.clone()).unwrap_or_default();
        let snapshot = files.and_then(|f| f.git.snapshot.clone());
        let loading = files.is_some_and(|f| f.git.loading);
        let discovering = files.is_some_and(|f| f.git.discovering);
        let busy = files.and_then(|f| f.git.action_busy.clone());
        let error = files.and_then(|f| f.git.error.clone());
        let discover_error = files.and_then(|f| f.git.discover_error.clone());

        let mut page = div().flex().flex_col().flex_1().min_h(px(0.)).gap_3();
        // Header: title, connection, git version, folder, actions.
        let mut header = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(icon(IconName::Waypoints, 18., accent()))
            .child(
                div()
                    .text_size(px(15.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(format!("Git on {}", host.name)),
            )
            .child(if connected {
                chip("● Connected", success())
            } else {
                chip("○ Not connected", warning())
            });
        if let Some(version) = snapshot.as_ref().and_then(|s| s.git_version.clone()) {
            header = header.child(chip(version, text_muted()));
        }
        if loading {
            header = header.child(chip("Reading repository…", info()));
        }
        if discovering {
            header = header.child(chip("Discovering repositories…", info()));
        }
        if let Some(busy) = &busy {
            header = header.child(chip(format!("{busy}…"), info()));
        }
        header = header
            .child(div().flex_1())
            .child(
                tool_button("files-git-refresh", IconName::RefreshCw, "Refresh").on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.git_refresh(host_id);
                        cx.notify();
                    }),
                ),
            )
            .child(
                tool_button(
                    "files-git-open-sftp",
                    IconName::HardDriveUpload,
                    "Open SFTP",
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.files_set_sub_tab(host_id, FilesSubTab::Sftp);
                    cx.notify();
                })),
            );
        page = page.child(header);

        // Repository folder line + pin/follow controls.
        let mut folder_row = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .text_size(px(scaled(type_scale::BODY)))
            .text_color(rgb(text_secondary()))
            .child("Repository folder:")
            .child(
                div()
                    .font_family(MONO_FONT)
                    .text_size(px(12.5))
                    .text_color(rgb(text()))
                    .child(match (&repo_path, &pinned) {
                        (Some(path), Some(_)) => path.clone(),
                        (Some(path), None) => format!("{path} (following SFTP folder)"),
                        (None, _) => {
                            "— browse to a folder in SFTP, or pick a discovered repository"
                                .to_string()
                        }
                    }),
            );
        if !remote_path.is_empty() && pinned.as_deref() != Some(remote_path.as_str()) {
            let pin = remote_path.clone();
            folder_row = folder_row.child(
                tool_button("files-git-pin-folder", IconName::Folder, "Use SFTP folder").on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.git_open_repo(host_id, pin.clone());
                        cx.notify();
                    }),
                ),
            );
        }
        if pinned.is_some() {
            folder_row = folder_row.child(
                tool_button("files-git-unpin-folder", IconName::X, "Follow SFTP folder").on_click(
                    cx.listener(move |this, _, _, cx| {
                        if let Some(files) = this.files.get_mut(&host_id) {
                            files.git.repo_path = None;
                            // Force ensure_git to re-probe the
                            // folder it now follows.
                            files.git.snapshot_repo = None;
                        }
                        this.ensure_git(host_id);
                        cx.notify();
                    }),
                ),
            );
        }
        page = page.child(folder_row);

        if !connected && snapshot.is_none() {
            return page.child(
                div()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap_3()
                    .child(icon(IconName::Waypoints, 40., text_faint()))
                    .child(
                        div()
                            .text_size(px(17.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Not connected"),
                    )
                    .child(
                        div()
                            .max_w(px(540.))
                            .text_size(px(scaled(type_scale::BODY)))
                            .text_color(rgb(text_muted()))
                            .text_center()
                            .child(
                                "Git runs on the server over this host's SSH connection. \
                                 Connect to discover repositories and read status, \
                                 branches, diff and history.",
                            ),
                    )
                    .child(
                        action_button(
                            "files-git-connect",
                            IconName::SquareTerminal,
                            "Connect",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(
                            move |this, _, window, cx| {
                                this.connect_host(host_id, window, cx);
                                cx.notify();
                            },
                        )),
                    ),
            );
        }
        if !connected {
            page = page.child(banner(
                warning(),
                "Disconnected — showing the last snapshot read from the server. Actions are disabled until you reconnect.",
            ));
        }
        if let Some(error) = error {
            page = page.child(banner(danger(), &error));
        }
        if let Some(error) = discover_error {
            page = page.child(banner(danger(), &error));
        }
        if let Some((ok, result)) = files.and_then(|f| f.git.action_result.clone()) {
            page = page.child(banner(if ok { success() } else { danger() }, &result));
        }

        let enabled = connected && busy.is_none();
        let body = div()
            .flex()
            .flex_row()
            .items_start()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .w(px(340.))
                    .flex_shrink_0()
                    .child(self.git_repos_panel(cx, host_id, enabled))
                    .child(self.git_branches_panel(cx, host_id, snapshot.as_ref(), enabled))
                    .child(self.git_clone_panel(cx, host_id, enabled)),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .flex_1()
                    .min_w(px(0.))
                    .child(self.git_status_panel(
                        cx,
                        host_id,
                        snapshot.as_ref(),
                        repo_path.as_deref(),
                        enabled,
                        loading,
                    )),
            );
        page.child(scroll_area(
            &self.scroll_state("files-git-body"),
            div().flex_1().min_h(px(0.)).flex().flex_col(),
            body,
        ))
    }

    fn git_repos_panel(&self, cx: &mut Context<Self>, host_id: Uuid, enabled: bool) -> Div {
        let files = self.files.get(&host_id);
        let discovery = files.and_then(|f| f.git.discovery.clone());
        let root = files.and_then(|f| f.git.discover_root.clone());
        let current = self
            .files
            .get(&host_id)
            .and_then(|f| f.git.snapshot.as_ref().and_then(|s| s.root.clone()))
            .or_else(|| self.git_repo_path(host_id));
        let remote_path = files.map(|f| f.remote.path.clone()).unwrap_or_default();
        let home = self.git_discover_root(host_id);

        let mut panel = git_panel(IconName::FolderOpen, "Repositories on this host");
        if let Some(root) = &root {
            panel = panel.child(
                div()
                    .text_size(px(11.5))
                    .text_color(rgb(text_muted()))
                    .child(format!("Searched under {root} (depth 5)")),
            );
        }
        let mut search_row = div().flex().gap_2();
        if let Some(home) = home.clone() {
            search_row = search_row.child(
                tool_button("files-git-discover-home", IconName::House, "Search home")
                    .when(enabled, |el| {
                        el.on_click(cx.listener(move |this, _, _, cx| {
                            this.git_discover(host_id, home.clone());
                            cx.notify();
                        }))
                    })
                    .when(!enabled, |el| el.opacity(0.45)),
            );
        }
        if !remote_path.is_empty() && Some(&remote_path) != home.as_ref() {
            let root = remote_path.clone();
            search_row = search_row.child(
                tool_button(
                    "files-git-discover-sftp",
                    IconName::Folder,
                    "Search SFTP folder",
                )
                .when(enabled, |el| {
                    el.on_click(cx.listener(move |this, _, _, cx| {
                        this.git_discover(host_id, root.clone());
                        cx.notify();
                    }))
                })
                .when(!enabled, |el| el.opacity(0.45)),
            );
        }
        panel = panel.child(search_row);

        match discovery {
            None => panel.child(muted_text(
                "Discovery runs over the SSH connection once the home folder is known.",
            )),
            Some(discovery) => {
                if let Some(failure) = &discovery.failure {
                    return panel
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(failure.title()),
                        )
                        .child(muted_text(&failure.detail()));
                }
                if discovery.repos.is_empty() {
                    return panel.child(muted_text(
                        "No repositories found there. Clone one below, or browse in SFTP to the folder that holds them and search it.",
                    ));
                }
                let total = discovery.repos.len();
                for (index, repo) in discovery.repos.iter().take(REPO_RENDER_CAP).enumerate() {
                    let repo = repo.clone();
                    let selected = current.as_deref() == Some(repo.as_str());
                    let name = repo.rsplit('/').next().unwrap_or(&repo).to_string();
                    panel = panel.child(
                        div()
                            .id(("files-git-repo", index))
                            .role(Role::Button)
                            .aria_label(SharedString::from(format!("Open repository {repo}")))
                            .flex()
                            .items_center()
                            .gap_2()
                            .px_2()
                            .py(px(5.))
                            .rounded(px(7.))
                            .cursor_pointer()
                            .when(selected, |el| el.bg(tint(accent(), 0.14)))
                            .hover(|el| el.bg(rgb(raised())))
                            .child(icon(
                                IconName::Waypoints,
                                14.,
                                if selected { accent() } else { text_muted() },
                            ))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .child(div().text_size(px(12.5)).truncate().child(name))
                                    .child(
                                        div()
                                            .font_family(MONO_FONT)
                                            .text_size(px(11.))
                                            .text_color(rgb(text_muted()))
                                            .truncate()
                                            .child(repo.clone()),
                                    ),
                            )
                            .when(selected, |el| {
                                el.child(icon(IconName::Check, 14., accent()))
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.git_open_repo(host_id, repo.clone());
                                cx.notify();
                            })),
                    );
                }
                if total > REPO_RENDER_CAP || discovery.truncated {
                    panel = panel.child(muted_text(&format!(
                        "Showing {} of {total} repositories{}",
                        total.min(REPO_RENDER_CAP),
                        if discovery.truncated {
                            " (discovery capped at 200 — search a narrower folder)"
                        } else {
                            ""
                        }
                    )));
                }
                panel
            }
        }
    }

    fn git_branches_panel(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        snapshot: Option<&GitSnapshot>,
        enabled: bool,
    ) -> Div {
        let mut panel = git_panel(IconName::Waypoints, "Branches");
        let Some(snapshot) = snapshot.filter(|s| s.failure.is_none()) else {
            return panel.child(muted_text("Branches appear once a repository is read."));
        };
        let repo = snapshot
            .root
            .clone()
            .or_else(|| self.git_repo_path(host_id))
            .unwrap_or_default();
        if snapshot.branches.is_empty() {
            panel = panel.child(muted_text("No branches yet — make the first commit."));
        }
        let total = snapshot.branches.len();
        for (index, branch) in snapshot.branches.iter().take(BRANCH_RENDER_CAP).enumerate() {
            let mut row = div()
                .flex()
                .items_center()
                .gap_2()
                .px_2()
                .py(px(4.))
                .rounded(px(7.))
                .when(branch.current, |el| el.bg(tint(accent(), 0.12)))
                .child(icon(
                    if branch.current {
                        IconName::Check
                    } else {
                        IconName::Waypoints
                    },
                    13.,
                    if branch.current {
                        accent()
                    } else {
                        text_faint()
                    },
                ))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .truncate()
                        .font_family(MONO_FONT)
                        .text_size(px(12.))
                        .child(branch.name.clone()),
                )
                .child(
                    div()
                        .font_family(MONO_FONT)
                        .text_size(px(11.))
                        .text_color(rgb(text_faint()))
                        .child(branch.sha.clone()),
                );
            if branch.remote {
                row = row.child(chip("remote", text_muted()));
            }
            if !branch.current {
                let action = GitAction::Checkout {
                    repo: repo.clone(),
                    branch: branch.checkout_name().to_string(),
                };
                row = row.child(
                    row_action(
                        ("files-git-checkout", index),
                        IconName::ArrowRight,
                        &format!("Check out {}", branch.checkout_name()),
                        false,
                    )
                    .when(enabled, |el| {
                        el.on_click(cx.listener(move |this, _, _, cx| {
                            this.git_request_action(host_id, action.clone());
                            cx.notify();
                        }))
                    })
                    .when(!enabled, |el| el.opacity(0.45)),
                );
            }
            panel = panel.child(row);
        }
        if total > BRANCH_RENDER_CAP {
            panel = panel.child(muted_text(&format!(
                "Showing {BRANCH_RENDER_CAP} of {total} branches"
            )));
        }
        // New branch.
        let files = self.files.get(&host_id);
        let (value, cursor) = files
            .map(|f| (f.git.new_branch.clone(), f.git.new_branch_cursor))
            .unwrap_or_default();
        panel
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(git_text_field(
                        "files-git-new-branch",
                        &self.git_branch_focus,
                        &value,
                        "New branch name",
                        190.,
                        self.input_caret("git-branch", &value, cursor),
                    ))
                    .child(
                        tool_button("files-git-create-branch", IconName::Plus, "Create")
                            .when(enabled && !value.trim().is_empty(), |el| {
                                el.on_click(cx.listener(move |this, _, _, cx| {
                                    this.git_create_branch(host_id);
                                    cx.notify();
                                }))
                            })
                            .when(!enabled || value.trim().is_empty(), |el| el.opacity(0.45)),
                    ),
            )
            .child(muted_text(
                "Create switches to the new branch (git switch -c). Checkout asks first; git itself refuses to overwrite uncommitted changes.",
            ))
    }

    fn git_clone_panel(&self, cx: &mut Context<Self>, host_id: Uuid, enabled: bool) -> Div {
        let files = self.files.get(&host_id);
        let (url, url_cursor, dir, dir_cursor) = files
            .map(|f| {
                (
                    f.git.clone_url.clone(),
                    f.git.clone_cursor,
                    f.git.clone_dir.clone(),
                    f.git.clone_dir_cursor,
                )
            })
            .unwrap_or_default();
        let parent = files.and_then(|f| {
            if !f.remote.path.is_empty() {
                Some(f.remote.path.clone())
            } else {
                f.remote_home.clone()
            }
        });
        git_panel(IconName::Download, "Clone a repository")
            .child(muted_text(&match &parent {
                Some(parent) => format!(
                    "Clones into {parent} on the server, using the server login's git credentials."
                ),
                None => "Browse to a folder in SFTP first — that is where the clone lands.".into(),
            }))
            .child(git_text_field(
                "files-git-clone-url",
                &self.git_clone_focus,
                &url,
                "https://… or git@host:owner/repo.git",
                300.,
                self.input_caret("git-clone", &url, url_cursor),
            ))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(git_text_field(
                        "files-git-clone-dir",
                        &self.git_clone_dir_focus,
                        &dir,
                        "Folder name (optional)",
                        190.,
                        self.input_caret("git-clone-dir", &dir, dir_cursor),
                    ))
                    .child(
                        action_button(
                            "files-git-clone",
                            IconName::Download,
                            "Clone",
                            ButtonVariant::Primary,
                        )
                        .when(enabled && !url.trim().is_empty(), |el| {
                            el.on_click(cx.listener(move |this, _, _, cx| {
                                this.git_clone(host_id);
                                cx.notify();
                            }))
                        })
                        .when(!enabled || url.trim().is_empty(), |el| el.opacity(0.45)),
                    ),
            )
    }

    fn git_status_panel(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        snapshot: Option<&GitSnapshot>,
        repo_path: Option<&str>,
        enabled: bool,
        loading: bool,
    ) -> Div {
        let Some(snapshot) = snapshot else {
            return git_panel(IconName::ListChecks, "Working tree").child(muted_text(if loading {
                "Reading the repository from the server…"
            } else if repo_path.is_none() {
                "Pick a discovered repository, or browse to one in SFTP."
            } else {
                "No snapshot yet — Refresh reads the repository from the server."
            }));
        };
        if let Some(failure) = &snapshot.failure {
            return git_panel(IconName::TriangleAlert, failure.title())
                .child(muted_text(&failure.detail()))
                .child(
                    tool_button("files-git-failure-refresh", IconName::RefreshCw, "Refresh")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.git_refresh(host_id);
                            cx.notify();
                        })),
                );
        }
        let repo = snapshot
            .root
            .clone()
            .or_else(|| repo_path.map(str::to_string))
            .unwrap_or_default();
        let staged = snapshot.staged_count();
        let files = self.files.get(&host_id);
        let show_diff = files.is_some_and(|f| f.git.show_diff);
        let show_log = files.is_some_and(|f| f.git.show_log);
        let (message, message_cursor) = files
            .map(|f| (f.git.commit_message.clone(), f.git.commit_cursor))
            .unwrap_or_default();

        let mut panel = git_panel(IconName::ListChecks, "Working tree");
        // Branch / upstream / cleanliness line.
        let mut summary = div().flex().flex_wrap().items_center().gap_2();
        summary = summary.child(chip(
            match (&snapshot.branch, &snapshot.detached) {
                (Some(branch), _) => format!("⎇ {branch}"),
                (None, Some(sha)) => format!("detached at {sha}"),
                (None, None) => "no branch yet".to_string(),
            },
            accent(),
        ));
        if let Some(upstream) = &snapshot.upstream {
            summary = summary.child(chip(format!("→ {upstream}"), text_muted()));
            if snapshot.ahead > 0 {
                summary = summary.child(chip(format!("↑ {} ahead", snapshot.ahead), info()));
            }
            if snapshot.behind > 0 {
                summary = summary.child(chip(format!("↓ {} behind", snapshot.behind), warning()));
            }
            if snapshot.ahead == 0 && snapshot.behind == 0 {
                summary = summary.child(chip("up to date with upstream", success()));
            }
        } else {
            summary = summary.child(chip("no upstream", warning()));
        }
        summary = summary.child(if snapshot.is_clean() {
            chip("clean", success())
        } else {
            chip(
                format!("{} changed · {staged} staged", snapshot.status.len()),
                warning(),
            )
        });
        for remote in &snapshot.remotes {
            summary = summary.child(chip(
                format!("{}: {}", remote.name, remote.url),
                text_faint(),
            ));
        }
        panel = panel.child(summary);

        // Remote actions.
        let mut actions = div().flex().flex_wrap().gap_2();
        for (id, icon_name, label, action) in [
            (
                "files-git-fetch",
                IconName::RefreshCw,
                "Fetch",
                GitAction::Fetch { repo: repo.clone() },
            ),
            (
                "files-git-pull",
                IconName::ArrowDown,
                "Pull (fast-forward)",
                GitAction::Pull { repo: repo.clone() },
            ),
            (
                "files-git-push",
                IconName::ArrowUp,
                "Push",
                GitAction::Push { repo: repo.clone() },
            ),
            (
                "files-git-stage-all",
                IconName::ListChecks,
                "Stage all",
                GitAction::StageAll { repo: repo.clone() },
            ),
        ] {
            let usable = enabled && (id != "files-git-stage-all" || !snapshot.status.is_empty());
            actions = actions.child(
                tool_button(id, icon_name, label)
                    .when(usable, |el| {
                        el.on_click(cx.listener(move |this, _, _, cx| {
                            this.git_request_action(host_id, action.clone());
                            cx.notify();
                        }))
                    })
                    .when(!usable, |el| el.opacity(0.45)),
            );
        }
        panel = panel.child(actions);

        // Commit row.
        panel = panel.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(git_text_field(
                    "files-git-commit-message",
                    &self.git_commit_focus,
                    &message,
                    "Commit message (staged changes)",
                    340.,
                    self.input_caret("git-commit", &message, message_cursor),
                ))
                .child(
                    action_button(
                        "files-git-commit",
                        IconName::Check,
                        &format!("Commit ({staged} staged)"),
                        ButtonVariant::Primary,
                    )
                    .when(enabled && staged > 0 && !message.trim().is_empty(), |el| {
                        el.on_click(cx.listener(move |this, _, _, cx| {
                            this.git_commit(host_id);
                            cx.notify();
                        }))
                    })
                    .when(!enabled || staged == 0 || message.trim().is_empty(), |el| {
                        el.opacity(0.45)
                    }),
                ),
        );

        // Changed files.
        if snapshot.status.is_empty() {
            panel = panel.child(muted_text(
                "Working tree clean — nothing to stage or commit.",
            ));
        } else {
            let total = snapshot.status.len();
            for (index, entry) in snapshot.status.iter().take(STATUS_RENDER_CAP).enumerate() {
                let mut row = div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py(px(3.))
                    .rounded(px(7.))
                    .hover(|el| el.bg(rgb(raised())))
                    .child(chip(
                        entry.label(),
                        if entry.is_conflicted() {
                            danger()
                        } else if entry.is_staged() {
                            success()
                        } else {
                            warning()
                        },
                    ))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .font_family(MONO_FONT)
                            .text_size(px(12.))
                            .child(match &entry.orig_path {
                                Some(orig) => format!("{orig} → {}", entry.path),
                                None => entry.path.clone(),
                            }),
                    );
                if entry.is_unstaged() && !entry.is_conflicted() {
                    let action = GitAction::Stage {
                        repo: repo.clone(),
                        path: entry.path.clone(),
                    };
                    row = row.child(
                        row_action(
                            ("files-git-stage", index),
                            IconName::Plus,
                            &format!("Stage {}", entry.path),
                            false,
                        )
                        .when(enabled, |el| {
                            el.on_click(cx.listener(move |this, _, _, cx| {
                                this.git_request_action(host_id, action.clone());
                                cx.notify();
                            }))
                        })
                        .when(!enabled, |el| el.opacity(0.45)),
                    );
                }
                if entry.is_staged() {
                    let action = GitAction::Unstage {
                        repo: repo.clone(),
                        path: entry.path.clone(),
                    };
                    row = row.child(
                        row_action(
                            ("files-git-unstage", index),
                            IconName::Minus,
                            &format!("Unstage {}", entry.path),
                            false,
                        )
                        .when(enabled, |el| {
                            el.on_click(cx.listener(move |this, _, _, cx| {
                                this.git_request_action(host_id, action.clone());
                                cx.notify();
                            }))
                        })
                        .when(!enabled, |el| el.opacity(0.45)),
                    );
                }
                if entry.is_unstaged() && !entry.is_untracked() && !entry.is_conflicted() {
                    let action = GitAction::Discard {
                        repo: repo.clone(),
                        path: entry.path.clone(),
                    };
                    row = row.child(
                        row_action(
                            ("files-git-discard", index),
                            IconName::Trash,
                            &format!("Discard changes to {}", entry.path),
                            true,
                        )
                        .when(enabled, |el| {
                            el.on_click(cx.listener(move |this, _, _, cx| {
                                this.git_request_action(host_id, action.clone());
                                cx.notify();
                            }))
                        })
                        .when(!enabled, |el| el.opacity(0.45)),
                    );
                }
                panel = panel.child(row);
            }
            if total > STATUS_RENDER_CAP {
                panel = panel.child(muted_text(&format!(
                    "Showing {STATUS_RENDER_CAP} of {total} changed files"
                )));
            }
        }

        // Diff.
        panel = panel.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .pt_2()
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("Diff (unstaged + staged)"),
                )
                .child(
                    tool_button(
                        "files-git-toggle-diff",
                        if show_diff {
                            IconName::EyeOff
                        } else {
                            IconName::Eye
                        },
                        if show_diff { "Hide" } else { "Show" },
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(files) = this.files.get_mut(&host_id) {
                            files.git.show_diff = !files.git.show_diff;
                        }
                        cx.notify();
                    })),
                ),
        );
        if show_diff {
            if snapshot.diff.is_empty() {
                panel = panel.child(muted_text(
                    "No diff — untracked files have no patch until staged.",
                ));
            } else {
                if !snapshot.diff_stat.is_empty() {
                    panel = panel.child(
                        div()
                            .font_family(MONO_FONT)
                            .text_size(px(11.5))
                            .text_color(rgb(text_muted()))
                            .child(snapshot.diff_stat.clone()),
                    );
                }
                let lines: Vec<&str> = snapshot.diff.lines().collect();
                let mut diff_box = div()
                    .flex()
                    .flex_col()
                    .p_2()
                    .rounded(px(radius::CONTROL))
                    .bg(rgb(inset()))
                    .border_1()
                    .border_color(stroke());
                for line in lines.iter().take(DIFF_RENDER_CAP) {
                    let color = if line.starts_with('+') && !line.starts_with("+++") {
                        success()
                    } else if line.starts_with('-') && !line.starts_with("---") {
                        danger()
                    } else if line.starts_with("@@") {
                        info()
                    } else if line.starts_with("diff --git") {
                        text()
                    } else {
                        text_secondary()
                    };
                    diff_box = diff_box.child(
                        div()
                            .font_family(MONO_FONT)
                            .text_size(px(11.5))
                            .text_color(rgb(color))
                            .whitespace_nowrap()
                            .overflow_hidden()
                            .child(if line.is_empty() {
                                " ".to_string()
                            } else {
                                line.to_string()
                            }),
                    );
                }
                panel = panel.child(diff_box);
                if lines.len() > DIFF_RENDER_CAP || snapshot.diff_truncated {
                    panel = panel.child(muted_text(&format!(
                        "Diff truncated for display ({} lines read{}); use a terminal for the full patch.",
                        lines.len(),
                        if snapshot.diff_truncated {
                            ", snapshot cap reached"
                        } else {
                            ""
                        }
                    )));
                }
            }
        }

        // Recent log.
        panel = panel.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .pt_2()
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("Recent commits"),
                )
                .child(
                    tool_button(
                        "files-git-toggle-log",
                        if show_log {
                            IconName::EyeOff
                        } else {
                            IconName::Eye
                        },
                        if show_log { "Hide" } else { "Show" },
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(files) = this.files.get_mut(&host_id) {
                            files.git.show_log = !files.git.show_log;
                        }
                        cx.notify();
                    })),
                ),
        );
        if show_log {
            if snapshot.log.is_empty() {
                panel = panel.child(muted_text("No commits yet."));
            }
            for commit in &snapshot.log {
                panel = panel.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_2()
                        .py(px(3.))
                        .child(
                            div()
                                .font_family(MONO_FONT)
                                .text_size(px(11.5))
                                .text_color(rgb(accent()))
                                .child(commit.hash.clone()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .truncate()
                                .text_size(px(12.5))
                                .child(commit.subject.clone()),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(rgb(text_muted()))
                                .child(format!("{} · {}", commit.author, commit.date)),
                        ),
                );
            }
        }
        panel
    }
}

/// Where a clone landed: the explicit folder, else the URL's
/// last component minus `.git` (git's own rule).
fn cloned_path(parent: &str, url: &str, dir: Option<&str>) -> String {
    let name = match dir {
        Some(dir) => dir.to_string(),
        None => {
            let trimmed = url.trim().trim_end_matches('/');
            let base = trimmed
                .rsplit(['/', ':'])
                .next()
                .unwrap_or(trimmed)
                .strip_suffix(".git")
                .unwrap_or_else(|| trimmed.rsplit(['/', ':']).next().unwrap_or(trimmed));
            if base.is_empty() {
                "repository".to_string()
            } else {
                base.to_string()
            }
        }
    };
    format!("{}/{}", parent.trim_end_matches('/'), name)
}

fn git_panel(icon_name: IconName, title: &str) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded(px(radius::PANEL))
        .bg(rgb(surface()))
        .border_1()
        .border_color(stroke())
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(icon(icon_name, 15., accent()))
                .child(
                    div()
                        .text_size(px(13.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(title.to_string()),
                ),
        )
}

fn muted_text(text: &str) -> Div {
    div()
        .text_size(px(scaled(type_scale::BODY)))
        .text_color(rgb(text_muted()))
        .child(text.to_string())
}

fn banner(color: u32, message: &str) -> Div {
    div()
        .flex()
        .items_center()
        .gap_2()
        .px_3()
        .py_2()
        .rounded(px(radius::CONTROL))
        .bg(tint(color, 0.12))
        .border_1()
        .border_color(tint(color, 0.4))
        .text_size(px(scaled(type_scale::BODY)))
        .text_color(rgb(text()))
        .child(icon(IconName::TriangleAlert, 14., color))
        .child(message.to_string())
}

/// A plain text field bound to per-host Git state through the
/// shell's key router (focus handle + typing).
fn git_text_field(
    id: &'static str,
    handle: &FocusHandle,
    value: &str,
    placeholder_text: &'static str,
    width: f32,
    caret: Option<usize>,
) -> Stateful<Div> {
    focus_ring(
        div()
            .id(id)
            .role(Role::TextInput)
            .aria_label(placeholder_text)
            .flex()
            .items_center()
            .w(px(width))
            .px_3()
            .py(px(6.))
            .rounded(px(radius::CONTROL))
            .bg(rgb(inset()))
            .border_1()
            .border_color(stroke())
            .text_size(px(12.5))
            .cursor_text()
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .child(input_text(value, placeholder_text, caret)),
            ),
        handle,
    )
}

#[cfg(test)]
mod tests {
    use super::cloned_path;

    #[test]
    fn cloned_path_follows_git_naming() {
        assert_eq!(
            cloned_path("/home/u", "https://github.com/Soozism/Veyhost.git", None),
            "/home/u/Veyhost"
        );
        assert_eq!(
            cloned_path("/srv/", "git@github.com:Soozism/Veyhost.git", None),
            "/srv/Veyhost"
        );
        assert_eq!(
            cloned_path("/srv", "https://example.com/x.git", Some("mine")),
            "/srv/mine"
        );
        assert_eq!(cloned_path("/srv", "/repos/tool", None), "/srv/tool");
    }
}
