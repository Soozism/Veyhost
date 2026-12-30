//! Real Docker/Podman management (Stage E containers issue #16;
//! Stage F images/volumes/networks/Compose issues #17/#18, whose
//! sub-views live in `docker_resources.rs`).
//!
//! The daemon socket is forwarded through the host's existing SSH
//! connection (`direct-streamlocal`, see `veyhost-docker`): no
//! Docker TCP port is opened, jump hosts work unchanged, and a
//! missing daemon / permission-denied socket / refused forwarding
//! are distinct honest states. One connected shell session per
//! host owns the docker channels (like monitor/files); container
//! exec opens a terminal tab forwarded through that owner.

use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

use gpui::{Context, Div, FontWeight, Role, SharedString, Stateful, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_docker::{
    ComposeProject, ContainerAction, ContainerInspect, ContainerState, ContainerSummary, Health,
    ImageInspect, ImageSummary, LogOptions, LogStreamKind, NetworkSummary, PrefixedLogLine,
    PruneKind, PullProgress, VolumeSummary, group_compose_projects,
};

use crate::components::*;
use crate::monitor::fmt_bytes;
use crate::session::{
    DockerInspectKind, DockerInspectPayload, DockerResourceAction, DockerResources, DockerSnapshot,
    SessionState, spawn_exec_session,
};
use crate::shell::{Confirm, HostInfo, Shell, Tab};
use crate::theme::*;

/// How often the open Docker tab re-lists containers + stats.
/// 5 s (was 2 s): daemon events refresh immediately on change, so
/// the poll only bounds stats staleness; this cuts SSH channels to
/// the user's server ~2.5x (audit section 2.2).
const DOCKER_POLL: Duration = Duration::from_secs(5);
/// Render caps (audit section 2.4): GPUI builds a Div per row, so
/// huge lists/logs render a window, not everything. The footer/
/// header counts still show the true totals.
const MAX_CONTAINER_ROWS: usize = 200;
const MAX_LOG_LINES_RENDERED: usize = 300;

/// Case-insensitive contains without allocating a lowercase copy of
/// the haystack per row per render (audit section 2.8). `query` must
/// already be lowercase. ASCII fast path; Unicode falls back.
pub(crate) fn contains_ci(haystack: &str, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    if haystack.is_ascii() && query.is_ascii() {
        let (h, q) = (haystack.as_bytes(), query.as_bytes());
        return q.len() <= h.len() && h.windows(q.len()).any(|w| w.eq_ignore_ascii_case(q));
    }
    haystack.to_lowercase().contains(query)
}
/// Images/volumes/networks change rarely; 15s while their
/// sub-view is open (actions/pulls/prunes refresh immediately).
const DOCKER_RESOURCES_POLL: Duration = Duration::from_secs(15);
/// Bounded log buffer per host (lines).
const LOG_BUFFER_MAX: usize = 2000;

#[derive(Default)]
pub(crate) struct LogState {
    /// `(container_id, prefix)` targets; one empty-prefix target
    /// is a container log, several are aggregated Compose logs.
    pub targets: Vec<(String, String)>,
    pub title: String,
    pub lines: VecDeque<PrefixedLogLine>,
    pub follow: bool,
    pub tail: u32,
    pub timestamps: bool,
    pub streaming: bool,
    pub ended_error: Option<String>,
    pub op: u64,
}

impl LogState {
    pub(crate) fn new() -> Self {
        Self {
            follow: true,
            tail: 200,
            ..Default::default()
        }
    }
}

/// Docker sub-views (Stage F). Containers is the Stage E view;
/// the rest share the same daemon snapshot/resources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum DockerSubview {
    #[default]
    Containers,
    Images,
    Volumes,
    Networks,
    Compose,
}

impl DockerSubview {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            DockerSubview::Containers => "Containers",
            DockerSubview::Images => "Images",
            DockerSubview::Volumes => "Volumes",
            DockerSubview::Networks => "Networks",
            DockerSubview::Compose => "Compose",
        }
    }

    pub(crate) const ALL: [DockerSubview; 5] = [
        DockerSubview::Containers,
        DockerSubview::Images,
        DockerSubview::Volumes,
        DockerSubview::Networks,
        DockerSubview::Compose,
    ];
}

/// One pull in flight (or just finished) for the progress card.
pub(crate) struct PullState {
    pub label: String,
    pub lines: VecDeque<String>,
    pub percent: Option<f64>,
    pub busy: bool,
    pub error: Option<String>,
    pub op: u64,
}

/// Create-volume/network modal state. Fields: name, driver,
/// subnet (networks only); `internal` is a toggle row.
pub(crate) struct DockerCreateDialog {
    pub host_id: Uuid,
    pub kind: DockerCreateKind,
    pub fields: [String; 3],
    pub active: usize,
    pub cursor: usize,
    pub cursor_field: usize,
    pub internal: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DockerCreateKind {
    Volume,
    Network,
}

impl DockerCreateKind {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            DockerCreateKind::Volume => "volume",
            DockerCreateKind::Network => "network",
        }
    }
}

/// Prune preview modal: the preview itself is recomputed from
/// the current resources at render time, so it can never promise
/// a stale deletion list.
pub(crate) struct DockerPruneDialog {
    pub host_id: Uuid,
    pub kind: PruneKind,
    /// Images only: dangling-only vs every unused image.
    pub all_unused: bool,
}

/// Docker state for one real host.
pub(crate) struct HostDocker {
    pub owner_session: Option<u64>,
    pub snapshot: Option<DockerSnapshot>,
    /// Compose grouping of the current snapshot, computed once
    /// on arrival instead of every render (issue #38).
    pub projects: Vec<ComposeProject>,
    pub error: Option<String>,
    pub loading: bool,
    pub last_refresh: Option<Instant>,
    pub refresh_op: u64,
    pub selected_id: Option<String>,
    pub inspect: Option<ContainerInspect>,
    pub inspect_loading: bool,
    pub inspect_error: Option<String>,
    pub inspect_op: u64,
    pub revealed_env: HashSet<String>,
    pub logs: LogState,
    pub last_event: Option<String>,
    /// Container id with a lifecycle action in flight.
    pub action_busy: Option<String>,
    pub action_op: u64,
    // ----- Stage F -----
    pub resources: Option<DockerResources>,
    pub resources_error: Option<String>,
    pub resources_loading: bool,
    pub resources_op: u64,
    pub last_resources_refresh: Option<Instant>,
    pub selected_image: Option<String>,
    pub image_inspect: Option<ImageInspect>,
    pub selected_volume: Option<String>,
    pub volume_inspect: Option<VolumeSummary>,
    pub selected_network: Option<String>,
    pub network_inspect: Option<NetworkSummary>,
    pub resource_inspect_loading: bool,
    pub resource_inspect_error: Option<String>,
    pub resource_inspect_op: u64,
    pub revealed_image_env: HashSet<String>,
    pub selected_project: Option<String>,
    pub selected_service: Option<(String, String)>,
    pub pull: Option<PullState>,
    /// Label of the Stage F mutation in flight, if any.
    pub resource_busy: Option<String>,
    pub resource_op: u64,
    /// Last exact report (prune deletions, Compose outcomes),
    /// shown as a dismissible card — the status bar is too small
    /// for "exactly what was deleted".
    pub last_report: Option<String>,
}

impl Default for HostDocker {
    fn default() -> Self {
        Self {
            owner_session: None,
            snapshot: None,
            projects: Vec::new(),
            error: None,
            loading: false,
            last_refresh: None,
            refresh_op: 0,
            selected_id: None,
            inspect: None,
            inspect_loading: false,
            inspect_error: None,
            inspect_op: 0,
            revealed_env: HashSet::new(),
            logs: LogState::new(),
            last_event: None,
            action_busy: None,
            action_op: 0,
            resources: None,
            resources_error: None,
            resources_loading: false,
            resources_op: 0,
            last_resources_refresh: None,
            selected_image: None,
            image_inspect: None,
            selected_volume: None,
            volume_inspect: None,
            selected_network: None,
            network_inspect: None,
            resource_inspect_loading: false,
            resource_inspect_error: None,
            resource_inspect_op: 0,
            revealed_image_env: HashSet::new(),
            selected_project: None,
            selected_service: None,
            pull: None,
            resource_busy: None,
            resource_op: 0,
            last_report: None,
        }
    }
}

impl HostDocker {
    pub(crate) fn projects(&self) -> &[ComposeProject] {
        &self.projects
    }

    pub(crate) fn selected_image_summary(&self) -> Option<&ImageSummary> {
        let id = self.selected_image.as_deref()?;
        self.resources
            .as_ref()?
            .images
            .iter()
            .find(|image| image.id == id)
    }

    pub(crate) fn selected_volume_summary(&self) -> Option<&VolumeSummary> {
        let name = self.selected_volume.as_deref()?;
        self.resources
            .as_ref()?
            .volumes
            .iter()
            .find(|volume| volume.name == name)
    }

    pub(crate) fn selected_network_summary(&self) -> Option<&NetworkSummary> {
        let id = self.selected_network.as_deref()?;
        self.resources
            .as_ref()?
            .networks
            .iter()
            .find(|network| network.id == id)
    }

    pub fn selected(&self) -> Option<&ContainerSummary> {
        let snapshot = self.snapshot.as_ref()?;
        let selected = self.selected_id.as_deref()?;
        snapshot.containers.iter().find(|c| c.id == selected)
    }
}

impl Shell {
    pub(crate) fn docker_host_id(&self) -> Option<Uuid> {
        self.host().and_then(|h| h.id)
    }

    fn docker_owner(&self, host_id: Uuid) -> Option<u64> {
        self.term_sessions
            .iter()
            .find(|s| s.host_id == host_id && s.is_shell() && s.state == SessionState::Connected)
            .map(|s| s.id)
    }

    fn next_docker_op(&mut self) -> u64 {
        self.next_docker_op += 1;
        self.next_docker_op
    }

    /// Make sure the shown host's docker state is loading over a
    /// live owner session. Called from the ticker while the
    /// Docker tab is open (covers host switches and reconnects)
    /// and from tab clicks.
    pub(crate) fn ensure_docker(&mut self, host_id: Uuid) {
        let owner = self.docker_owner(host_id);
        let docker = self.docker.entry(host_id).or_default();
        if docker.owner_session != owner {
            docker.owner_session = owner;
            docker.loading = false;
            docker.logs.streaming = false;
            if owner.is_some() {
                // New connection: whatever we had is stale.
                docker.last_refresh = None;
            }
        }
        if owner.is_none() {
            return;
        }
        let stale = docker
            .last_refresh
            .is_none_or(|at| at.elapsed() >= DOCKER_POLL);
        if stale && !docker.loading {
            self.docker_refresh(host_id);
        }
        // Stage F resources: fetch once for the summary counts,
        // then keep fresh while a resource sub-view is open.
        let docker = self.docker.entry(host_id).or_default();
        let resources_stale = docker
            .last_resources_refresh
            .is_none_or(|at| at.elapsed() >= DOCKER_RESOURCES_POLL);
        let want_resources = docker.resources.is_none()
            || (self.docker_subview != DockerSubview::Containers && resources_stale);
        if want_resources && !docker.resources_loading {
            self.docker_resources_refresh(host_id);
        }
    }

    pub(crate) fn docker_refresh(&mut self, host_id: Uuid) {
        let Some(owner) = self.docker_owner(host_id) else {
            return;
        };
        let op = self.next_docker_op();
        let docker = self.docker.entry(host_id).or_default();
        docker.owner_session = Some(owner);
        docker.loading = true;
        docker.refresh_op = op;
        docker.last_refresh = Some(Instant::now());
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
            session.docker_refresh(op);
        }
    }

    /// Ticker hook: poll while the Docker tab is open; stop log
    /// streams when it closes so channels do not linger.
    pub(crate) fn docker_tick(&mut self) -> bool {
        // Background cadence (audit section 2.5): no polling while
        // the window is inactive; staleness check refreshes on return.
        if !self.window_active {
            return false;
        }
        if self.tab == Tab::Docker
            && let Some(host_id) = self.docker_host_id()
        {
            let before = self
                .docker
                .get(&host_id)
                .map(|d| (d.loading, d.snapshot.is_some()));
            self.ensure_docker(host_id);
            // Drawer left open across a tab switch: resume the
            // stream we stopped on the way out, once.
            if self.docker_logs_open && self.docker_logs_resume {
                self.docker_logs_resume = false;
                self.docker_restart_logs(host_id);
            }
            let after = self
                .docker
                .get(&host_id)
                .map(|d| (d.loading, d.snapshot.is_some()));
            return before != after;
        }
        if self.tab != Tab::Docker {
            for (host_id, docker) in self.docker.iter_mut() {
                if docker.logs.streaming {
                    docker.logs.streaming = false;
                    if self.docker_logs_open {
                        self.docker_logs_resume = true;
                    }
                    if let Some(owner) = docker.owner_session
                        && let Some(session) = self.term_sessions.iter().find(|s| s.id == owner)
                    {
                        session.docker_logs_stop();
                    }
                    let _ = host_id;
                }
            }
        }
        false
    }

    /// Open the logs drawer and (re)start the stream for the
    /// current selection. Logs only stream while the drawer is
    /// open (issue 3) — selection alone no longer holds a log
    /// channel per host.
    pub(crate) fn docker_open_logs(&mut self, host_id: Uuid) {
        self.docker_logs_open = true;
        self.docker_logs_resume = false;
        self.docker_restart_logs(host_id);
    }

    /// Close the logs drawer and stop the stream; the buffered
    /// lines stay for the next open to replace with a fresh tail.
    pub(crate) fn docker_close_logs(&mut self, host_id: Uuid) {
        self.docker_logs_open = false;
        self.docker_logs_resume = false;
        if let Some(docker) = self.docker.get_mut(&host_id) {
            docker.logs.streaming = false;
            if let Some(owner) = docker.owner_session
                && let Some(session) = self.term_sessions.iter().find(|s| s.id == owner)
            {
                session.docker_logs_stop();
            }
        }
    }

    pub(crate) fn docker_toggle_logs(&mut self, host_id: Uuid) {
        if self.docker_logs_open {
            self.docker_close_logs(host_id);
        } else {
            self.docker_open_logs(host_id);
        }
    }

    /// Keyboard path for the Docker tab (issue 3): row actions
    /// render only on the hovered/selected row, so keyboard
    /// users move the selection with the arrows — the actions
    /// follow it — and act on the selected container directly.
    /// Destructive keys (stop/restart/remove) open the same
    /// confirmation as the row buttons. Returns true when the
    /// key was claimed. Containers sub-view only, except the
    /// drawer/inspector toggles which work on every sub-view.
    pub(crate) fn docker_on_key(
        &mut self,
        key: &str,
        window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(host_id) = self.docker_host_id() else {
            return false;
        };
        match key {
            "l" => {
                self.docker_toggle_logs(host_id);
                return true;
            }
            "i" => {
                self.docker_inspector_open = !self.docker_inspector_open;
                return true;
            }
            _ => {}
        }
        if self.docker_subview != DockerSubview::Containers {
            return false;
        }
        // Filtered list, in render order, so arrows walk what
        // the user sees.
        let query = self.docker_query.to_lowercase();
        let visible: Vec<(String, String, ContainerState)> = self
            .docker
            .get(&host_id)
            .and_then(|d| d.snapshot.as_ref())
            .map(|snapshot| {
                snapshot
                    .containers
                    .iter()
                    .filter(|c| {
                        query.is_empty()
                            || contains_ci(&c.name, &query)
                            || contains_ci(&c.image, &query)
                            || c.state.label().contains(&query)
                    })
                    .map(|c| (c.id.clone(), c.name.clone(), c.state))
                    .collect()
            })
            .unwrap_or_default();
        if visible.is_empty() {
            return false;
        }
        let selected_id = self
            .docker
            .get(&host_id)
            .and_then(|d| d.selected_id.clone());
        let current = selected_id
            .as_deref()
            .and_then(|id| visible.iter().position(|(cid, _, _)| cid == id));
        match key {
            "down" | "up" => {
                let next = match (current, key) {
                    (Some(i), "down") => (i + 1).min(visible.len() - 1),
                    (Some(i), _) => i.saturating_sub(1),
                    (None, "down") => 0,
                    (None, _) => visible.len() - 1,
                };
                self.docker_select(host_id, visible[next].0.clone());
                true
            }
            "e" | "s" | "r" | "delete" => {
                let Some((id, name, state)) = current.map(|i| visible[i].clone()) else {
                    return false;
                };
                match key {
                    "e" if matches!(state, ContainerState::Running | ContainerState::Paused) => {
                        self.docker_open_exec(host_id, id, name, window, cx);
                    }
                    "s" => match state {
                        ContainerState::Created | ContainerState::Exited => {
                            self.docker_run_action(host_id, id, name, ContainerAction::Start);
                        }
                        ContainerState::Running | ContainerState::Paused => {
                            self.confirm = Some(Confirm::DockerAction {
                                host_id,
                                container_id: id,
                                container_name: name,
                                action: ContainerAction::Stop,
                            });
                        }
                        _ => return false,
                    },
                    "r" if matches!(state, ContainerState::Running | ContainerState::Paused) => {
                        self.confirm = Some(Confirm::DockerAction {
                            host_id,
                            container_id: id,
                            container_name: name,
                            action: ContainerAction::Restart,
                        });
                    }
                    "delete" => {
                        self.confirm = Some(Confirm::DockerAction {
                            host_id,
                            container_id: id,
                            container_name: name,
                            action: ContainerAction::Remove {
                                force: state.is_running(),
                            },
                        });
                    }
                    _ => return false,
                }
                true
            }
            _ => false,
        }
    }

    pub(crate) fn release_docker(&mut self, session_id: u64) {
        let host_ids: Vec<Uuid> = self
            .docker
            .iter()
            .filter(|(_, d)| d.owner_session == Some(session_id))
            .map(|(id, _)| *id)
            .collect();
        for host_id in host_ids {
            if let Some(docker) = self.docker.get_mut(&host_id) {
                docker.owner_session = None;
                docker.loading = false;
                docker.logs.streaming = false;
                docker.action_busy = None;
                docker.resources_loading = false;
                docker.resource_busy = None;
                if let Some(pull) = &mut docker.pull
                    && pull.busy
                {
                    pull.busy = false;
                    pull.error = Some("Connection closed during pull.".into());
                }
            }
            // Hand over to another live shell session if there is
            // one; otherwise the tab shows not-connected with the
            // last snapshot labelled stale by its age.
            if self.tab == Tab::Docker && self.docker_host_id() == Some(host_id) {
                self.ensure_docker(host_id);
            }
        }
    }

    // ---------- session events ----------

    pub(crate) fn on_docker_snapshot(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        result: Result<Box<DockerSnapshot>, String>,
    ) {
        let Some(docker) = self.docker.get_mut(&host_id) else {
            return;
        };
        if docker.owner_session != Some(session_id) || docker.refresh_op != op {
            return;
        }
        docker.loading = false;
        match result {
            Ok(snapshot) => {
                docker.error = None;
                // Keep the selection if the container still
                // exists; otherwise select the first container so
                // logs/inspect have a subject.
                let selected_alive = docker
                    .selected_id
                    .as_ref()
                    .is_some_and(|id| snapshot.containers.iter().any(|c| &c.id == id));
                if !selected_alive {
                    docker.selected_id = snapshot.containers.first().map(|c| c.id.clone());
                    docker.inspect = None;
                    docker.revealed_env.clear();
                }
                docker.projects = group_compose_projects(&snapshot.containers);
                docker.snapshot = Some(*snapshot);
            }
            Err(message) => {
                docker.error = Some(message);
            }
        }
        // First snapshot with a selection: load inspect + logs.
        if self.tab == Tab::Docker && self.docker_host_id() == Some(host_id) {
            if self.docker_subview == DockerSubview::Compose {
                let needs_project = self
                    .docker
                    .get(&host_id)
                    .is_some_and(|d| d.selected_project.is_none());
                if needs_project
                    && let Some(project) = self
                        .docker
                        .get(&host_id)
                        .and_then(|d| d.projects().first().map(|p| p.name.clone()))
                {
                    self.docker_select_project(host_id, project);
                }
            } else if let Some(selected) = self
                .docker
                .get(&host_id)
                .and_then(|d| d.selected_id.clone())
                && self
                    .docker
                    .get(&host_id)
                    .is_some_and(|d| d.inspect.is_none() && !d.inspect_loading)
            {
                self.docker_select(host_id, selected);
            }
        }
    }

    pub(crate) fn on_docker_action_done(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        message: Result<String, String>,
    ) {
        if let Some(docker) = self.docker.get_mut(&host_id)
            && docker.owner_session == Some(session_id)
            && docker.action_op == op
        {
            docker.action_busy = None;
        }
        self.status_message = Some(match message {
            Ok(message) => message,
            Err(message) => format!("Container action failed: {message}"),
        });
        self.docker_refresh(host_id);
    }

    pub(crate) fn on_docker_inspect(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        container_id: String,
        result: Result<Box<ContainerInspect>, String>,
    ) {
        let Some(docker) = self.docker.get_mut(&host_id) else {
            return;
        };
        if docker.owner_session != Some(session_id)
            || docker.inspect_op != op
            || docker.selected_id.as_deref() != Some(&container_id)
        {
            return;
        }
        docker.inspect_loading = false;
        match result {
            Ok(inspect) => {
                docker.inspect_error = None;
                docker.inspect = Some(*inspect);
            }
            Err(message) => {
                docker.inspect_error = Some(message);
            }
        }
    }

    pub(crate) fn on_docker_log_line(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        line: PrefixedLogLine,
    ) {
        if let Some(docker) = self.docker.get_mut(&host_id)
            && docker.owner_session == Some(session_id)
            && docker.logs.op == op
        {
            docker.logs.lines.push_back(line);
            while docker.logs.lines.len() > LOG_BUFFER_MAX {
                docker.logs.lines.pop_front();
            }
        }
    }

    pub(crate) fn on_docker_logs_ended(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        error: Option<String>,
    ) {
        if let Some(docker) = self.docker.get_mut(&host_id)
            && docker.owner_session == Some(session_id)
            && docker.logs.op == op
        {
            docker.logs.streaming = false;
            docker.logs.ended_error = error;
        }
    }

    pub(crate) fn on_docker_daemon_event(&mut self, session_id: u64, host_id: Uuid, label: String) {
        if let Some(docker) = self.docker.get_mut(&host_id)
            && docker.owner_session == Some(session_id)
        {
            docker.last_event = Some(label);
        }
        // Prompt refresh so start/die shows without waiting for
        // the poll; the poll's stale check prevents a storm.
        if self.tab == Tab::Docker && self.docker_host_id() == Some(host_id) {
            self.ensure_docker(host_id);
        }
    }

    // ---------- actions ----------

    pub(crate) fn docker_select(&mut self, host_id: Uuid, container_id: String) {
        let Some(owner) = self.docker_owner(host_id) else {
            return;
        };
        let inspect_op = self.next_docker_op();
        let logs_op = self.next_docker_op();
        let logs_open = self.docker_logs_open;
        let options = {
            let docker = self.docker.entry(host_id).or_default();
            let changed = docker.selected_id.as_deref() != Some(&container_id);
            docker.selected_id = Some(container_id.clone());
            if changed {
                docker.inspect = None;
                docker.revealed_env.clear();
                docker.logs.lines.clear();
                docker.logs.ended_error = None;
            }
            docker.inspect_loading = true;
            docker.inspect_op = inspect_op;
            let name = docker
                .selected()
                .map(|c| c.name.clone())
                .unwrap_or_default();
            docker.logs.targets = vec![(container_id.clone(), String::new())];
            docker.logs.title = name;
            docker.logs.op = logs_op;
            // The drawer owns the stream: a closed drawer means
            // selection loads inspect only, no log channel.
            docker.logs.streaming = logs_open;
            LogOptions {
                follow: docker.logs.follow,
                tail: docker.logs.tail,
                timestamps: docker.logs.timestamps,
            }
        };
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
            session.docker_inspect(inspect_op, container_id.clone());
            if logs_open {
                session.docker_logs(logs_op, vec![(container_id, String::new())], options);
            } else {
                session.docker_logs_stop();
            }
        }
    }

    pub(crate) fn docker_restart_logs(&mut self, host_id: Uuid) {
        // Clear so tail/timestamp changes are visible as a fresh
        // stream, not appended duplicates. Re-select whatever the
        // current sub-view is showing (container or Compose).
        if let Some(docker) = self.docker.get_mut(&host_id) {
            docker.logs.lines.clear();
            docker.logs.ended_error = None;
        }
        match self.docker_subview {
            DockerSubview::Compose => {
                let selection = self.docker.get(&host_id).and_then(|d| {
                    d.selected_service
                        .clone()
                        .map(|(project, service)| (Some(project), Some(service)))
                        .or_else(|| {
                            d.selected_project
                                .clone()
                                .map(|project| (Some(project), None))
                        })
                });
                if let Some((Some(project), service)) = selection {
                    match service {
                        Some(service) => self.docker_select_service(host_id, project, service),
                        None => self.docker_select_project(host_id, project),
                    }
                }
            }
            _ => {
                if let Some(selected) = self
                    .docker
                    .get(&host_id)
                    .and_then(|d| d.selected_id.clone())
                {
                    self.docker_select(host_id, selected);
                }
            }
        }
    }

    pub(crate) fn docker_run_action(
        &mut self,
        host_id: Uuid,
        container_id: String,
        container_name: String,
        action: ContainerAction,
    ) {
        let label = format!("{} container {container_name}", action.label());
        if self.refuse_if_read_only(host_id, &label) {
            return;
        }
        self.audit_destructive(host_id, &label);
        let Some(owner) = self.docker_owner(host_id) else {
            self.status_message =
                Some("Not connected — connect to the host before managing containers".into());
            return;
        };
        let op = self.next_docker_op();
        if let Some(docker) = self.docker.get_mut(&host_id) {
            docker.action_busy = Some(container_id.clone());
            docker.action_op = op;
        }
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
            session.docker_action(op, container_id, container_name, action);
        }
    }

    // ---------- Stage F handlers ----------

    pub(crate) fn on_docker_resources(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        result: Result<Box<DockerResources>, String>,
    ) {
        let Some(docker) = self.docker.get_mut(&host_id) else {
            return;
        };
        if docker.owner_session != Some(session_id) || docker.resources_op != op {
            return;
        }
        docker.resources_loading = false;
        match result {
            Ok(resources) => {
                docker.resources_error = None;
                // Keep selections that still exist; select the
                // first entry of the open sub-view otherwise so
                // the inspector has a subject.
                if docker
                    .selected_image
                    .as_ref()
                    .is_none_or(|id| !resources.images.iter().any(|i| &i.id == id))
                {
                    docker.selected_image = resources.images.first().map(|i| i.id.clone());
                    docker.image_inspect = None;
                }
                if docker
                    .selected_volume
                    .as_ref()
                    .is_none_or(|name| !resources.volumes.iter().any(|v| &v.name == name))
                {
                    docker.selected_volume = resources.volumes.first().map(|v| v.name.clone());
                    docker.volume_inspect = None;
                }
                if docker
                    .selected_network
                    .as_ref()
                    .is_none_or(|id| !resources.networks.iter().any(|n| &n.id == id))
                {
                    docker.selected_network = resources.networks.first().map(|n| n.id.clone());
                    docker.network_inspect = None;
                }
                docker.resources = Some(*resources);
            }
            Err(message) => {
                docker.resources_error = Some(message);
            }
        }
        // Load inspect for the open sub-view's selection once.
        if self.tab == Tab::Docker && self.docker_host_id() == Some(host_id) {
            let needs = self.docker.get(&host_id).is_some_and(|d| {
                !d.resource_inspect_loading
                    && match self.docker_subview {
                        DockerSubview::Images => d.image_inspect.is_none(),
                        DockerSubview::Volumes => d.volume_inspect.is_none(),
                        DockerSubview::Networks => d.network_inspect.is_none(),
                        _ => false,
                    }
            });
            if needs {
                match self.docker_subview {
                    DockerSubview::Images => {
                        if let Some(id) = self
                            .docker
                            .get(&host_id)
                            .and_then(|d| d.selected_image.clone())
                        {
                            self.docker_select_image(host_id, id);
                        }
                    }
                    DockerSubview::Volumes => {
                        if let Some(name) = self
                            .docker
                            .get(&host_id)
                            .and_then(|d| d.selected_volume.clone())
                        {
                            self.docker_select_volume(host_id, name);
                        }
                    }
                    DockerSubview::Networks => {
                        if let Some(id) = self
                            .docker
                            .get(&host_id)
                            .and_then(|d| d.selected_network.clone())
                        {
                            self.docker_select_network(host_id, id);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    pub(crate) fn on_docker_resource_done(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        message: Result<String, String>,
    ) {
        if let Some(docker) = self.docker.get_mut(&host_id)
            && docker.owner_session == Some(session_id)
            && docker.resource_op == op
        {
            docker.resource_busy = None;
            match &message {
                Ok(report) => docker.last_report = Some(report.clone()),
                Err(error) => docker.last_report = Some(format!("Failed: {error}")),
            }
        }
        self.status_message = Some(match &message {
            Ok(report) => report.lines().next().unwrap_or_default().to_string(),
            Err(error) => format!("Docker action failed: {error}"),
        });
        self.docker_refresh(host_id);
        self.docker_resources_refresh(host_id);
    }

    pub(crate) fn on_docker_inspect_resource(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        kind: DockerInspectKind,
        resource_id: String,
        result: Result<Box<DockerInspectPayload>, String>,
    ) {
        let Some(docker) = self.docker.get_mut(&host_id) else {
            return;
        };
        if docker.owner_session != Some(session_id) || docker.resource_inspect_op != op {
            return;
        }
        let still_selected = match kind {
            DockerInspectKind::Image => docker.selected_image.as_deref() == Some(&resource_id),
            DockerInspectKind::Volume => docker.selected_volume.as_deref() == Some(&resource_id),
            DockerInspectKind::Network => docker.selected_network.as_deref() == Some(&resource_id),
        };
        if !still_selected {
            return;
        }
        docker.resource_inspect_loading = false;
        match result {
            Ok(payload) => {
                docker.resource_inspect_error = None;
                match *payload {
                    DockerInspectPayload::Image(inspect) => docker.image_inspect = Some(*inspect),
                    DockerInspectPayload::Volume(volume) => docker.volume_inspect = Some(*volume),
                    DockerInspectPayload::Network(network) => {
                        docker.network_inspect = Some(*network)
                    }
                }
            }
            Err(message) => {
                docker.resource_inspect_error = Some(message);
            }
        }
    }

    pub(crate) fn on_docker_pull_progress(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        label: String,
        progress: PullProgress,
    ) {
        if let Some(docker) = self.docker.get_mut(&host_id)
            && docker.owner_session == Some(session_id)
            && let Some(pull) = &mut docker.pull
            && pull.op == op
        {
            if let Some(percent) = progress.percent() {
                pull.percent = Some(percent);
            }
            let line = if label == pull.label {
                progress.label()
            } else {
                format!("{label}: {}", progress.label())
            };
            if pull.lines.back() != Some(&line) {
                pull.lines.push_back(line);
                while pull.lines.len() > 8 {
                    pull.lines.pop_front();
                }
            }
        }
    }

    pub(crate) fn on_docker_pull_done(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        message: Result<String, String>,
    ) {
        if let Some(docker) = self.docker.get_mut(&host_id)
            && docker.owner_session == Some(session_id)
            && let Some(pull) = &mut docker.pull
            && pull.op == op
        {
            pull.busy = false;
            match &message {
                Ok(report) => {
                    pull.percent = Some(100.0);
                    docker.last_report = Some(report.clone());
                }
                Err(error) => {
                    pull.error = Some(error.clone());
                    docker.last_report = Some(format!("Pull failed: {error}"));
                }
            }
        }
        self.status_message = Some(match &message {
            Ok(report) => report.lines().next().unwrap_or_default().to_string(),
            Err(error) => format!("Pull failed: {error}"),
        });
        self.docker_refresh(host_id);
        self.docker_resources_refresh(host_id);
    }

    // ---------- Stage F actions ----------

    pub(crate) fn docker_resources_refresh(&mut self, host_id: Uuid) {
        let Some(owner) = self.docker_owner(host_id) else {
            return;
        };
        let op = self.next_docker_op();
        let docker = self.docker.entry(host_id).or_default();
        docker.owner_session = Some(owner);
        docker.resources_loading = true;
        docker.resources_op = op;
        docker.last_resources_refresh = Some(Instant::now());
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
            session.docker_resources_refresh(op);
        }
    }

    pub(crate) fn docker_run_resource_action(
        &mut self,
        host_id: Uuid,
        busy_label: String,
        action: DockerResourceAction,
    ) {
        if self.refuse_if_read_only(host_id, &busy_label) {
            return;
        }
        self.audit_destructive(host_id, &busy_label);
        let Some(owner) = self.docker_owner(host_id) else {
            self.status_message =
                Some("Not connected — connect to the host before managing Docker".into());
            return;
        };
        let op = self.next_docker_op();
        if let Some(docker) = self.docker.get_mut(&host_id) {
            docker.resource_busy = Some(busy_label);
            docker.resource_op = op;
        }
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
            session.docker_resource_action(op, action);
        }
    }

    pub(crate) fn docker_pull(&mut self, host_id: Uuid, reference: String) {
        if self.refuse_if_read_only(host_id, &format!("Pull image {reference}")) {
            return;
        }
        let Some(owner) = self.docker_owner(host_id) else {
            self.status_message =
                Some("Not connected — connect to the host before pulling images".into());
            return;
        };
        let op = self.next_docker_op();
        if let Some(docker) = self.docker.get_mut(&host_id) {
            docker.pull = Some(PullState {
                label: reference.clone(),
                lines: VecDeque::new(),
                percent: None,
                busy: true,
                error: None,
                op,
            });
        }
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
            session.docker_pull_image(op, reference);
        }
    }

    pub(crate) fn docker_compose_pull(
        &mut self,
        host_id: Uuid,
        label: String,
        containers: Vec<ContainerSummary>,
    ) {
        if self.refuse_if_read_only(host_id, &format!("Compose pull {label}")) {
            return;
        }
        let Some(owner) = self.docker_owner(host_id) else {
            self.status_message =
                Some("Not connected — connect to the host before pulling images".into());
            return;
        };
        let op = self.next_docker_op();
        if let Some(docker) = self.docker.get_mut(&host_id) {
            docker.pull = Some(PullState {
                label: label.clone(),
                lines: VecDeque::new(),
                percent: None,
                busy: true,
                error: None,
                op,
            });
        }
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
            session.docker_compose_pull(op, label, containers);
        }
    }

    fn docker_inspect_resource(&mut self, host_id: Uuid, kind: DockerInspectKind, id: String) {
        let Some(owner) = self.docker_owner(host_id) else {
            return;
        };
        let op = self.next_docker_op();
        if let Some(docker) = self.docker.get_mut(&host_id) {
            docker.resource_inspect_loading = true;
            docker.resource_inspect_error = None;
            docker.resource_inspect_op = op;
        }
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
            session.docker_inspect_resource(op, kind, id);
        }
    }

    pub(crate) fn docker_select_image(&mut self, host_id: Uuid, image_id: String) {
        if let Some(docker) = self.docker.get_mut(&host_id)
            && docker.selected_image.as_deref() != Some(&image_id)
        {
            docker.selected_image = Some(image_id.clone());
            docker.image_inspect = None;
            docker.revealed_image_env.clear();
        }
        self.docker_inspect_resource(host_id, DockerInspectKind::Image, image_id);
    }

    pub(crate) fn docker_select_volume(&mut self, host_id: Uuid, name: String) {
        if let Some(docker) = self.docker.get_mut(&host_id)
            && docker.selected_volume.as_deref() != Some(&name)
        {
            docker.selected_volume = Some(name.clone());
            docker.volume_inspect = None;
        }
        self.docker_inspect_resource(host_id, DockerInspectKind::Volume, name);
    }

    pub(crate) fn docker_select_network(&mut self, host_id: Uuid, network_id: String) {
        if let Some(docker) = self.docker.get_mut(&host_id)
            && docker.selected_network.as_deref() != Some(&network_id)
        {
            docker.selected_network = Some(network_id.clone());
            docker.network_inspect = None;
        }
        self.docker_inspect_resource(host_id, DockerInspectKind::Network, network_id);
    }

    /// Start aggregated logs for a Compose project (all services,
    /// prefixed by service name).
    pub(crate) fn docker_select_project(&mut self, host_id: Uuid, project_name: String) {
        let project = self.docker.get(&host_id).and_then(|d| {
            d.projects()
                .iter()
                .find(|p| p.name == project_name)
                .cloned()
        });
        let Some(project) = project else {
            return;
        };
        let targets: Vec<(String, String)> = project
            .services
            .iter()
            .flat_map(|service| {
                service
                    .containers
                    .iter()
                    .map(|c| (c.id.clone(), service.name.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        self.docker_start_compose_logs(host_id, format!("Compose · {}", project.name), targets);
        if let Some(docker) = self.docker.get_mut(&host_id) {
            docker.selected_project = Some(project_name);
            docker.selected_service = None;
        }
    }

    pub(crate) fn docker_select_service(
        &mut self,
        host_id: Uuid,
        project_name: String,
        service_name: String,
    ) {
        let service = self.docker.get(&host_id).and_then(|d| {
            d.projects()
                .iter()
                .find(|p| p.name == project_name)
                .and_then(|p| p.services.iter().find(|s| s.name == service_name).cloned())
        });
        let Some(service) = service else {
            return;
        };
        let targets: Vec<(String, String)> = service
            .containers
            .iter()
            .map(|c| (c.id.clone(), service.name.clone()))
            .collect();
        self.docker_start_compose_logs(
            host_id,
            format!("Compose · {project_name} / {service_name}"),
            targets,
        );
        if let Some(docker) = self.docker.get_mut(&host_id) {
            docker.selected_project = Some(project_name.clone());
            docker.selected_service = Some((project_name, service_name));
        }
    }

    fn docker_start_compose_logs(
        &mut self,
        host_id: Uuid,
        title: String,
        targets: Vec<(String, String)>,
    ) {
        let Some(owner) = self.docker_owner(host_id) else {
            return;
        };
        let logs_op = self.next_docker_op();
        let logs_open = self.docker_logs_open;
        let options = {
            let docker = self.docker.entry(host_id).or_default();
            if docker.logs.title != title {
                docker.logs.lines.clear();
                docker.logs.ended_error = None;
            }
            docker.logs.targets = targets.clone();
            docker.logs.title = title;
            docker.logs.op = logs_op;
            docker.logs.streaming = logs_open;
            LogOptions {
                follow: docker.logs.follow,
                tail: docker.logs.tail,
                timestamps: docker.logs.timestamps,
            }
        };
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
            if logs_open {
                session.docker_logs(logs_op, targets, options);
            } else {
                session.docker_logs_stop();
            }
        }
    }

    /// Switch sub-view and make sure its data/inspect/logs load.
    pub(crate) fn docker_set_subview(&mut self, host_id: Uuid, subview: DockerSubview) {
        self.docker_subview = subview;
        self.ensure_docker(host_id);
        match subview {
            DockerSubview::Images => {
                if let Some(id) = self
                    .docker
                    .get(&host_id)
                    .and_then(|d| d.selected_image.clone())
                    && self
                        .docker
                        .get(&host_id)
                        .is_some_and(|d| d.image_inspect.is_none())
                {
                    self.docker_select_image(host_id, id);
                }
            }
            DockerSubview::Volumes => {
                if let Some(name) = self
                    .docker
                    .get(&host_id)
                    .and_then(|d| d.selected_volume.clone())
                    && self
                        .docker
                        .get(&host_id)
                        .is_some_and(|d| d.volume_inspect.is_none())
                {
                    self.docker_select_volume(host_id, name);
                }
            }
            DockerSubview::Networks => {
                if let Some(id) = self
                    .docker
                    .get(&host_id)
                    .and_then(|d| d.selected_network.clone())
                    && self
                        .docker
                        .get(&host_id)
                        .is_some_and(|d| d.network_inspect.is_none())
                {
                    self.docker_select_network(host_id, id);
                }
            }
            DockerSubview::Compose => {
                let selection = self.docker.get(&host_id).and_then(|d| {
                    d.selected_service
                        .clone()
                        .map(|(p, s)| (p, Some(s)))
                        .or_else(|| d.selected_project.clone().map(|p| (p, None)))
                        .or_else(|| d.projects().first().map(|p| (p.name.clone(), None)))
                });
                if let Some((project, service)) = selection {
                    match service {
                        Some(service) => self.docker_select_service(host_id, project, service),
                        None => self.docker_select_project(host_id, project),
                    }
                }
            }
            DockerSubview::Containers => {
                if let Some(selected) = self
                    .docker
                    .get(&host_id)
                    .and_then(|d| d.selected_id.clone())
                {
                    self.docker_select(host_id, selected);
                }
            }
        }
    }

    /// Keyboard for the create-volume/network modal. Returns true
    /// when the key was claimed.
    pub(crate) fn docker_create_on_key(&mut self, key: &str, text: Option<&str>) -> bool {
        if self.docker_create.is_none() {
            return false;
        }
        match key {
            "escape" => self.docker_create = None,
            "enter" => self.docker_submit_create(),
            "tab" | "down" => {
                if let Some(dialog) = &mut self.docker_create {
                    let count = match dialog.kind {
                        DockerCreateKind::Volume => 2,
                        DockerCreateKind::Network => 3,
                    };
                    dialog.active = (dialog.active + 1) % count;
                }
            }
            "up" => {
                if let Some(dialog) = &mut self.docker_create {
                    let count = match dialog.kind {
                        DockerCreateKind::Volume => 2,
                        DockerCreateKind::Network => 3,
                    };
                    dialog.active = (dialog.active + count - 1) % count;
                }
            }
            _ => {
                if let Some(dialog) = &mut self.docker_create {
                    let active = dialog.active;
                    let mut cursor = field_caret(
                        dialog.cursor,
                        dialog.cursor_field,
                        active,
                        &dialog.fields[active],
                    );
                    text_edit(&mut dialog.fields[active], &mut cursor, key, text);
                    dialog.cursor = cursor;
                    dialog.cursor_field = active;
                }
            }
        }
        true
    }

    pub(crate) fn docker_submit_create(&mut self) {
        let Some(dialog) = self.docker_create.take() else {
            return;
        };
        let name = dialog.fields[0].trim().to_string();
        let driver = dialog.fields[1].trim().to_string();
        if name.is_empty() {
            let mut dialog = dialog;
            dialog.error = Some(format!("Give the {} a name.", dialog.kind.label()));
            dialog.active = 0;
            self.docker_create = Some(dialog);
            return;
        }
        match dialog.kind {
            DockerCreateKind::Volume => {
                let driver = if driver.is_empty() {
                    "local".to_string()
                } else {
                    driver
                };
                self.docker_run_resource_action(
                    dialog.host_id,
                    format!("Creating volume {name}…"),
                    DockerResourceAction::CreateVolume { name, driver },
                );
            }
            DockerCreateKind::Network => {
                let driver = if driver.is_empty() {
                    "bridge".to_string()
                } else {
                    driver
                };
                let subnet = dialog.fields[2].trim().to_string();
                self.docker_run_resource_action(
                    dialog.host_id,
                    format!("Creating network {name}…"),
                    DockerResourceAction::CreateNetwork {
                        name,
                        driver,
                        internal: dialog.internal,
                        subnet: if subnet.is_empty() {
                            None
                        } else {
                            Some(subnet)
                        },
                    },
                );
            }
        }
    }

    /// Open `/bin/sh` in the container as a terminal tab.
    pub(crate) fn docker_open_exec(
        &mut self,
        host_id: Uuid,
        container_id: String,
        container_name: String,
        window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        let Some(owner) = self.docker_owner(host_id) else {
            self.status_message =
                Some("Not connected — connect to the host before opening a container shell".into());
            return;
        };
        let Some(owner_session) = self.term_sessions.iter().find(|s| s.id == owner) else {
            return;
        };
        let owner_cmd_tx = owner_session.cmd_sender();
        let host_name = owner_session.host_name.clone();
        let (cols, rows) = self
            .active_session()
            .map(|s| (s.term.cols() as u32, s.term.rows() as u32))
            .unwrap_or((100, 30));
        let id = self.next_session_id;
        self.next_session_id += 1;
        let session = spawn_exec_session(
            id,
            host_id,
            host_name,
            container_id,
            container_name.clone(),
            owner_cmd_tx,
            cols,
            rows,
        );
        self.term_sessions.push(session);
        self.tab = Tab::Terminal;
        self.nav = 0;
        self.show_session(id);
        self.status_message = Some(format!("Opening shell in {container_name}…"));
        self.focus_terminal_pane(window, cx);
    }
}

pub(crate) fn state_chip(state: ContainerState) -> Div {
    let (label, color) = match state {
        ContainerState::Running => ("● Running", success()),
        ContainerState::Paused => ("◐ Paused", warning()),
        ContainerState::Restarting => ("◐ Restarting", warning()),
        ContainerState::Created => ("○ Created", info()),
        ContainerState::Exited => ("○ Exited", text_muted()),
        ContainerState::Dead => ("✕ Dead", danger()),
        ContainerState::Removing => ("◐ Removing", warning()),
        ContainerState::Unknown => ("? Unknown", text_muted()),
    };
    chip(label, color)
}

pub(crate) fn health_chip(health: Health) -> Option<Div> {
    match health {
        Health::Healthy => Some(chip("♥ Healthy", success())),
        Health::Unhealthy => Some(chip("✕ Unhealthy", danger())),
        Health::Starting => Some(chip("◐ Health starting", warning())),
        Health::None => None,
    }
}

pub(crate) fn fmt_percent(value: Option<f64>) -> String {
    // Below 1% keep two decimals: on a real daemon most
    // containers idle under 0.05%, and one decimal rendered
    // every one of them as a flat "0.0%" that looked like
    // broken stats (issue 3). The value was real — the
    // rounding hid it. Two decimals show it moving.
    value
        .map(|v| {
            if v.abs() < 1.0 {
                format!("{v:.2}%")
            } else {
                format!("{v:.1}%")
            }
        })
        .unwrap_or_else(|| "collecting…".into())
}

impl Shell {
    pub(crate) fn real_docker_view(&self, cx: &mut Context<Self>, host: &HostInfo) -> Div {
        let Some(host_id) = host.id else {
            return div().flex_1();
        };
        let connected = self.docker_owner(host_id).is_some();
        let docker = self.docker.get(&host_id);

        if !connected && docker.and_then(|d| d.snapshot.as_ref()).is_none() {
            return div()
                .flex_1()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap_3()
                .px_5()
                .pb_5()
                .child(icon(IconName::Container, 40., text_faint()))
                .child(
                    div()
                        .text_size(px(17.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("Docker containers"),
                )
                .child(
                    div()
                        .max_w(px(520.))
                        .text_size(px(scaled(type_scale::BODY)))
                        .text_color(rgb(text_muted()))
                        .text_center()
                        .child(
                            "Connect to this host and Veyhost forwards the Docker/Podman socket through the SSH connection — no Docker port is opened, and it works through jump hosts.",
                        ),
                )
                .child(
                    action_button(
                        "docker-connect",
                        IconName::SquareTerminal,
                        "Connect",
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.connect_host(host_id, window, cx);
                        cx.notify();
                    })),
                );
        }

        let Some(docker) = docker else {
            return div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb(text_muted()))
                .child("Discovering the Docker socket on this host…");
        };

        if docker.snapshot.is_none() {
            if let Some(error) = &docker.error {
                return div()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap_3()
                    .px_5()
                    .pb_5()
                    .child(icon(IconName::Container, 40., text_faint()))
                    .child(
                        div()
                            .text_size(px(17.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("No container daemon reachable"),
                    )
                    .child(
                        div()
                            .max_w(px(560.))
                            .text_size(px(scaled(type_scale::BODY)))
                            .text_color(rgb(text_muted()))
                            .text_center()
                            .child(error.clone()),
                    )
                    .child(
                        action_button(
                            "docker-retry",
                            IconName::RefreshCw,
                            "Retry",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.docker_refresh(host_id);
                            cx.notify();
                        })),
                    );
            }
            return div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb(text_muted()))
                .child("Discovering the Docker socket on this host…");
        }

        let snapshot = docker.snapshot.as_ref().expect("checked above");
        let query = self.docker_query.to_lowercase();
        let containers: Vec<(usize, &ContainerSummary)> = snapshot
            .containers
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                query.is_empty()
                    || contains_ci(&c.name, &query)
                    || contains_ci(&c.image, &query)
                    || c.state.label().contains(&query)
            })
            .collect();
        let wide = self.viewport_w >= breakpoints::XL;
        let medium = self.viewport_w >= breakpoints::MEDIUM;

        // Issue 3 calm hierarchy: no summary cards. Counts live
        // on the sub-view pills; daemon version/running/socket
        // are one muted line at the end of the switcher row
        // (full detail in its tooltip). The table below is the
        // one focal point.
        let switcher = self.docker_subview_switcher(cx, host_id, docker);
        if self.docker_subview != DockerSubview::Containers {
            return self.docker_resources_view(cx, host_id, docker, switcher);
        }

        let mut toolbar = div()
            .flex()
            .items_center()
            .gap_2()
            .px_5()
            .pb_2()
            .child(search_field(
                "docker-search-containers",
                &self.docker_search_focus_containers,
                &self.docker_query,
                "Filter containers…",
                240.,
                false,
                self.input_caret("docker", &self.docker_query, self.docker_cursor),
            ))
            .child(
                tool_button("docker-refresh", IconName::RefreshCw, "Refresh").on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.docker_refresh(host_id);
                        cx.notify();
                    }),
                ),
            )
            .when(docker.loading, |el| el.child(busy_chip("Updating…")))
            .when(!connected, |el| {
                el.child(chip("○ Disconnected — last snapshot", warning()))
            })
            .child(div().flex_1());
        if let Some(event) = &docker.last_event {
            toolbar = toolbar.child(chip(format!("Last event: {event}"), info()));
        }
        if let Some(error) = &docker.error {
            toolbar = toolbar.child(chip(format!("⚠ {error}"), danger()));
        }
        toolbar = toolbar
            .child(self.docker_logs_toggle(cx, host_id))
            .child(self.docker_details_toggle(cx));

        // Table.
        let mut cols: Vec<(&str, f32)> = vec![("Container", 0.), ("State", 150.)];
        if medium {
            cols.push(("CPU", 80.));
            cols.push(("Memory", 140.));
        }
        if wide {
            cols.push(("Ports", 150.));
        }
        cols.push(("Uptime", 100.));
        cols.push(("Actions", 230.));
        let mut table = card()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .mx_5()
            .overflow_hidden()
            .child(table_header(&cols));
        let mut rows = div().flex().flex_col();
        if containers.is_empty() {
            rows = rows.child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .py_6()
                    .text_color(rgb(text_muted()))
                    .child(if snapshot.containers.is_empty() {
                        "No containers on this daemon yet.".to_string()
                    } else {
                        format!("No containers match “{}”.", self.docker_query)
                    }),
            );
        }
        let total_containers = containers.len();
        for (index, container) in containers.into_iter().take(MAX_CONTAINER_ROWS) {
            rows = rows.child(self.docker_row(cx, host_id, index, container, docker, medium, wide));
        }
        if total_containers > MAX_CONTAINER_ROWS {
            rows = rows.child(div().px_3().py_2().text_color(rgb(text_muted())).child(
                format!("Showing first {MAX_CONTAINER_ROWS} of {total_containers} containers — filter to narrow."),
            ));
        }
        table = table.child(scroll_area(
            &self.scroll_state("docker-rows"),
            div().flex_1().min_h(px(0.)),
            rows,
        ));

        let mut view = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .child(switcher)
            .child(toolbar)
            .child(self.docker_banners(cx, host_id, docker))
            .child(table);
        // Logs are a drawer, closed by default: it only takes
        // height after an explicit Logs action (issue 3).
        if self.docker_logs_open {
            view = view.child(self.docker_logs_pane(cx, host_id, docker));
        } else {
            view = view.child(div().h(px(16.)));
        }
        view
    }

    /// Toolbar toggle for the logs drawer (containers + Compose).
    pub(crate) fn docker_logs_toggle(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
    ) -> Stateful<Div> {
        tool_button(
            "docker-logs-toggle",
            IconName::ScrollText,
            if self.docker_logs_open {
                "Hide logs (L)"
            } else {
                "Logs (L)"
            },
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            this.docker_toggle_logs(host_id);
            cx.notify();
        }))
    }

    /// Toolbar toggle for the Docker inspector, which starts
    /// closed so the table gets the width (issue 3).
    pub(crate) fn docker_details_toggle(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        tool_button(
            "docker-details-toggle",
            IconName::PanelRight,
            if self.docker_inspector_open {
                "Hide details (I)"
            } else {
                "Details (I)"
            },
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            this.docker_inspector_open = !this.docker_inspector_open;
            cx.notify();
        }))
    }

    /// Segmented sub-view switcher with live counts (Stage F).
    /// Counts come from the snapshot/resources; a missing count
    /// is shown as the plain label, never as an invented 0.
    pub(crate) fn docker_subview_switcher(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        docker: &HostDocker,
    ) -> Div {
        let counts: [Option<usize>; 5] = [
            docker.snapshot.as_ref().map(|s| s.containers.len()),
            docker.resources.as_ref().map(|r| r.images.len()),
            docker.resources.as_ref().map(|r| r.volumes.len()),
            docker.resources.as_ref().map(|r| r.networks.len()),
            docker.snapshot.as_ref().map(|_| docker.projects().len()),
        ];
        let mut row = div().flex().items_center().gap_1().px_5().pb_3();
        for (index, subview) in DockerSubview::ALL.into_iter().enumerate() {
            let selected = self.docker_subview == subview;
            let label = match counts[index] {
                Some(count) => format!("{} · {count}", subview.label()),
                None => subview.label().to_string(),
            };
            row = row.child(
                div()
                    .id(("docker-subview", index))
                    .role(Role::Tab)
                    .aria_selected(selected)
                    .aria_label(SharedString::from(format!(
                        "Docker {} view",
                        subview.label()
                    )))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(9.))
                    .py(px(4.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(12.))
                    .font_weight(if selected {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    })
                    .when(selected, |el| {
                        el.bg(tint(accent(), 0.14)).text_color(rgb(text()))
                    })
                    .when(!selected, |el| el.text_color(rgb(text_secondary())))
                    .hover(|el| el.bg(hover()))
                    .child(label)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.docker_set_subview(host_id, subview);
                        cx.notify();
                    })),
            );
        }
        if docker.resources_loading {
            row = row.child(busy_chip("Loading resources…"));
        }
        if let Some(busy) = &docker.resource_busy {
            row = row.child(busy_chip(busy.clone()));
        }
        // Slim daemon line (issue 3): what the four summary
        // cards said, in one muted line — engine + version,
        // running count (totals are on the pills), socket via
        // SSH. Everything else (API version, OS/arch, host
        // CPU/memory, dangling images) is in the tooltip.
        if let Some(snapshot) = &docker.snapshot {
            let engine = &snapshot.engine;
            let daemon = &snapshot.info;
            let dangling = docker
                .resources
                .as_ref()
                .map(|r| r.images.iter().filter(|i| i.dangling()).count())
                .unwrap_or(0);
            let mut detail = format!(
                "{} {} · API {}\n{} running · {} containers · {} images{}\n{} CPU · {} memory\nSocket {} via SSH",
                engine.kind.label(),
                engine.version,
                engine.api_version,
                daemon.running,
                daemon.containers,
                daemon.images,
                if dangling > 0 {
                    format!(" ({dangling} dangling)")
                } else {
                    String::new()
                },
                daemon.ncpu,
                fmt_bytes(daemon.mem_total),
                snapshot.socket_path,
            );
            if !engine.os.is_empty() || !engine.arch.is_empty() {
                detail.push_str(&format!("\n{} {}", engine.os, engine.arch));
            }
            row = row.child(div().flex_1()).child(
                div()
                    .id("docker-daemon-line")
                    .flex()
                    .items_center()
                    .gap_2()
                    .min_w(px(0.))
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .tooltip(tooltip_view(SharedString::from(detail)))
                    .child(icon(IconName::Container, 13., text_faint()))
                    .child(div().truncate().child(format!(
                        "{} {} · {} running · {} via SSH",
                        engine.kind.label(),
                        engine.version,
                        daemon.running,
                        snapshot.socket_path,
                    ))),
            );
        }
        row
    }

    #[allow(clippy::too_many_arguments)]
    fn docker_row(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        index: usize,
        container: &ContainerSummary,
        docker: &HostDocker,
        medium: bool,
        wide: bool,
    ) -> Stateful<Div> {
        let selected = docker.selected_id.as_deref() == Some(&container.id);
        let busy = docker.action_busy.as_deref() == Some(&container.id);
        let container_id = container.id.clone();
        let name = container.name.clone();
        let mut row = div()
            .id(("docker-row", index))
            .role(Role::Button)
            .aria_label(SharedString::from(format!(
                "Container {} ({})",
                container.name,
                container.state.label()
            )))
            .flex()
            .items_center()
            .px_4()
            .py(px(7.))
            .border_b_1()
            .border_color(stroke())
            .cursor_pointer()
            .text_size(px(12.5))
            .when(selected, |el| el.bg(tint(accent(), 0.10)))
            .hover(|el| el.bg(rgb(surface())))
            // Actions render only on the hovered/selected row
            // (issue 3); hover is shell state, not opacity, so
            // no invisible button can be clicked.
            .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
                let next = if *hovered { Some(index) } else { None };
                if this.docker_hover_row != next
                    && (*hovered || this.docker_hover_row == Some(index))
                {
                    this.docker_hover_row = next;
                    cx.notify();
                }
            }))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.docker_select(host_id, container_id.clone());
                cx.notify();
            }))
            .child(
                div()
                    .flex_1()
                    .min_w(px(150.))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .truncate()
                                    .child(container.name.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::CAPTION)))
                                    .text_color(rgb(text_faint()))
                                    .child(container.short_id().to_string()),
                            )
                            .when(busy, |el| el.child(busy_chip("Working…"))),
                    )
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::META)))
                            .text_color(rgb(text_muted()))
                            .truncate()
                            .child(container.image.clone()),
                    ),
            )
            .child(
                div()
                    .w(px(150.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap_1()
                    .child(state_chip(container.state))
                    .children(health_chip(container.health)),
            );
        if medium {
            let stats = container.stats.as_ref();
            row = row
                .child(cell(
                    if container.state == ContainerState::Running {
                        fmt_percent(stats.and_then(|s| s.cpu_percent))
                    } else {
                        "—".into()
                    },
                    80.,
                    text(),
                ))
                .child(cell(
                    match stats {
                        Some(stats) if container.state == ContainerState::Running => format!(
                            "{} · {}",
                            fmt_bytes(stats.mem_used_bytes),
                            fmt_percent(stats.mem_percent)
                        ),
                        _ => "—".into(),
                    },
                    140.,
                    text(),
                ));
        }
        if wide {
            // Ports truncate gracefully; the full list is in
            // the tooltip and the inspector (issue 3).
            let ports = container.ports_label();
            row = row.child(
                div()
                    .id(("docker-ports", index))
                    .w(px(150.))
                    .flex_shrink_0()
                    .pr_2()
                    .text_color(rgb(text_muted()))
                    .truncate()
                    .tooltip(tooltip_view(SharedString::from(ports.clone())))
                    .child(ports),
            );
        }
        row = row.child(cell(container.uptime_label(), 100., text_muted()));
        // Reserved width, empty until hover/selection: calm at
        // rest, no layout shift when the actions appear. The
        // selected row always shows them, which is also the
        // keyboard path (arrows move the selection, L/I/E/S/R/
        // Delete act on it).
        if selected || self.docker_hover_row == Some(index) {
            row.child(self.docker_row_actions(cx, host_id, index, container, name))
        } else {
            row.child(div().w(px(230.)).flex_shrink_0())
        }
    }

    fn docker_row_actions(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        index: usize,
        container: &ContainerSummary,
        name: String,
    ) -> Div {
        let id = container.id.clone();
        let mut actions = div()
            .w(px(230.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap_1();
        // (action, icon, tooltip, destructive-confirm?)
        let mut buttons: Vec<(ContainerAction, IconName, String, bool)> = Vec::new();
        match container.state {
            ContainerState::Running => {
                buttons.push((
                    ContainerAction::Pause,
                    IconName::Pause,
                    format!("Pause {name}"),
                    true,
                ));
                buttons.push((
                    ContainerAction::Restart,
                    IconName::RotateCw,
                    format!("Restart {name} (R)"),
                    true,
                ));
                buttons.push((
                    ContainerAction::Stop,
                    IconName::Square,
                    format!("Stop {name} (S)"),
                    true,
                ));
                buttons.push((
                    ContainerAction::Kill,
                    IconName::Power,
                    format!("Kill {name} (SIGKILL)"),
                    true,
                ));
            }
            ContainerState::Paused => {
                buttons.push((
                    ContainerAction::Unpause,
                    IconName::Play,
                    format!("Unpause {name}"),
                    false,
                ));
                buttons.push((
                    ContainerAction::Stop,
                    IconName::Square,
                    format!("Stop {name} (S)"),
                    true,
                ));
                buttons.push((
                    ContainerAction::Kill,
                    IconName::Power,
                    format!("Kill {name} (SIGKILL)"),
                    true,
                ));
            }
            ContainerState::Created | ContainerState::Exited => {
                buttons.push((
                    ContainerAction::Start,
                    IconName::Play,
                    format!("Start {name} (S)"),
                    false,
                ));
            }
            _ => {}
        }
        // Exec + logs for running/paused; logs for any state.
        if matches!(
            container.state,
            ContainerState::Running | ContainerState::Paused
        ) {
            let exec_id = id.clone();
            let exec_name = name.clone();
            actions = actions.child(
                row_action(
                    ("docker-exec", index),
                    IconName::SquareTerminal,
                    &format!("Open shell in {name} (E)"),
                    false,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.docker_open_exec(host_id, exec_id.clone(), exec_name.clone(), window, cx);
                    cx.notify();
                })),
            );
        }
        let logs_id = id.clone();
        actions = actions.child(
            row_action(
                ("docker-logs", index),
                IconName::ScrollText,
                &format!("Logs of {name} (L)"),
                false,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                // Explicit Logs action: select + open drawer.
                this.docker_logs_open = true;
                this.docker_select(host_id, logs_id.clone());
                cx.notify();
            })),
        );
        for (action_index, (action, ic, label, confirm)) in buttons.into_iter().enumerate() {
            let action_id = id.clone();
            let action_name = name.clone();
            actions = actions.child(
                row_action(
                    ("docker-action", index * 16 + action_index),
                    ic,
                    &label,
                    matches!(action, ContainerAction::Kill),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if confirm {
                        this.confirm = Some(Confirm::DockerAction {
                            host_id,
                            container_id: action_id.clone(),
                            container_name: action_name.clone(),
                            action,
                        });
                    } else {
                        this.docker_run_action(
                            host_id,
                            action_id.clone(),
                            action_name.clone(),
                            action,
                        );
                    }
                    cx.notify();
                })),
            );
        }
        let remove_id = id.clone();
        let remove_name = name.clone();
        let force = container.state.is_running();
        actions.child(
            row_action(
                ("docker-remove", index),
                IconName::Trash,
                &format!("Remove {name} (Delete)"),
                true,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.confirm = Some(Confirm::DockerAction {
                    host_id,
                    container_id: remove_id.clone(),
                    container_name: remove_name.clone(),
                    action: ContainerAction::Remove { force },
                });
                cx.notify();
            })),
        )
    }

    pub(crate) fn docker_logs_pane(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        docker: &HostDocker,
    ) -> Div {
        let logs = &docker.logs;
        let query = self.docker_log_query.to_lowercase();
        let mut pane = card()
            .flex()
            .flex_col()
            .mx_5()
            .mt_3()
            .mb_4()
            // Fixed drawer height: the table keeps the rest
            // (issue 3); close with the X, the toolbar toggle
            // or key L.
            .h(px(240.))
            .flex_shrink_0()
            .overflow_hidden()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .border_b_1()
                    .border_color(stroke())
                    .child(icon(IconName::ScrollText, 15., text_muted()))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px(12.5))
                            .child(if logs.title.is_empty() {
                                "Logs".to_string()
                            } else {
                                format!("Logs · {}", logs.title)
                            }),
                    )
                    .when(logs.streaming && logs.follow, |el| {
                        el.child(chip("● Following", success()))
                    })
                    .when(!logs.streaming && !logs.targets.is_empty(), |el| {
                        el.child(chip("○ Stream ended", text_muted()))
                    })
                    .child(div().flex_1())
                    .child(search_field(
                        "docker-log-search",
                        &self.docker_log_search_focus,
                        &self.docker_log_query,
                        "Search logs…",
                        190.,
                        false,
                        self.input_caret(
                            "docker-log",
                            &self.docker_log_query,
                            self.docker_log_cursor,
                        ),
                    ))
                    .child(
                        tool_button(
                            "docker-log-follow",
                            if logs.follow {
                                IconName::Pause
                            } else {
                                IconName::Play
                            },
                            if logs.follow { "Following" } else { "Follow" },
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(docker) = this.docker.get_mut(&host_id) {
                                docker.logs.follow = !docker.logs.follow;
                            }
                            this.docker_restart_logs(host_id);
                            cx.notify();
                        })),
                    )
                    .child(
                        tool_button(
                            "docker-log-tail",
                            IconName::List,
                            &format!("Tail {}", logs.tail),
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(docker) = this.docker.get_mut(&host_id) {
                                docker.logs.tail = match docker.logs.tail {
                                    50 => 200,
                                    200 => 1000,
                                    1000 => 5000,
                                    _ => 50,
                                };
                            }
                            this.docker_restart_logs(host_id);
                            cx.notify();
                        })),
                    )
                    .child(
                        tool_button(
                            "docker-log-timestamps",
                            IconName::Clock,
                            if logs.timestamps {
                                "Timestamps on"
                            } else {
                                "Timestamps"
                            },
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(docker) = this.docker.get_mut(&host_id) {
                                docker.logs.timestamps = !docker.logs.timestamps;
                            }
                            this.docker_restart_logs(host_id);
                            cx.notify();
                        })),
                    )
                    .child(
                        row_action("docker-log-close", IconName::X, "Close logs (L)", false)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.docker_close_logs(host_id);
                                cx.notify();
                            })),
                    ),
            );
        let mut lines = div()
            .flex()
            .flex_col()
            .px_3()
            .py_2()
            .font_family("monospace")
            .text_size(px(11.5));
        let visible: Vec<&PrefixedLogLine> = logs
            .lines
            .iter()
            .filter(|entry| {
                query.is_empty()
                    || contains_ci(&entry.line.text, &query)
                    || contains_ci(&entry.prefix, &query)
            })
            .collect();
        if visible.is_empty() {
            lines = lines.child(div().text_color(rgb(text_muted())).child(
                if logs.targets.is_empty() {
                    "Select a container or Compose project, then open Logs.".to_string()
                } else if !query.is_empty() {
                    format!("No log lines match “{}”.", self.docker_log_query)
                } else if logs.streaming {
                    "Waiting for log output…".to_string()
                } else {
                    "No log output.".to_string()
                },
            ));
        }
        let skip = visible.len().saturating_sub(MAX_LOG_LINES_RENDERED);
        if skip > 0 {
            lines = lines.child(div().text_color(rgb(text_muted())).child(format!(
                "… {skip} earlier lines not rendered (search to narrow)"
            )));
        }
        for entry in visible.into_iter().skip(skip) {
            let line = &entry.line;
            lines = lines.child(
                div()
                    .flex()
                    .gap_2()
                    .when(!entry.prefix.is_empty(), |el| {
                        el.child(chip(entry.prefix.clone(), info()))
                    })
                    .when(line.stream == LogStreamKind::Stderr, |el| {
                        el.child(chip("stderr", danger()))
                    })
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .text_color(rgb(if line.stream == LogStreamKind::Stderr {
                                danger()
                            } else {
                                text_secondary()
                            }))
                            .child(line.text.clone()),
                    ),
            );
        }
        if let Some(error) = &logs.ended_error {
            lines = lines.child(
                div()
                    .pt_2()
                    .text_color(rgb(danger()))
                    .child(format!("Log stream ended: {error}")),
            );
        }
        pane = pane.child(scroll_area(
            &self.scroll_state("docker-log-lines"),
            div().flex_1().min_h(px(0.)),
            lines,
        ));
        pane
    }

    /// Inspector title/subtitle/icon for the current Docker
    /// sub-view selection (used by `inspector.rs`).
    pub(crate) fn docker_inspector_title(
        &self,
        host_id: Uuid,
    ) -> Option<(String, String, IconName)> {
        let docker = self.docker.get(&host_id)?;
        match self.docker_subview {
            DockerSubview::Containers => docker
                .selected()
                .map(|c| (c.name.clone(), c.image.clone(), IconName::Container)),
            DockerSubview::Images => docker.selected_image_summary().map(|image| {
                (
                    image.display_name(),
                    format!("{} · {}", image.short_id(), fmt_bytes(image.size)),
                    IconName::Image,
                )
            }),
            DockerSubview::Volumes => docker.selected_volume_summary().map(|volume| {
                (
                    volume.name.clone(),
                    format!("{} volume", volume.driver),
                    IconName::Database,
                )
            }),
            DockerSubview::Networks => docker.selected_network_summary().map(|network| {
                (
                    network.name.clone(),
                    format!("{} network", network.driver),
                    IconName::Network,
                )
            }),
            DockerSubview::Compose => {
                let projects = docker.projects();
                if let Some((project_name, service_name)) = &docker.selected_service
                    && let Some(project) = projects.iter().find(|p| &p.name == project_name)
                    && let Some(service) = project.service(service_name)
                {
                    return Some((
                        format!("{project_name} / {service_name}"),
                        format!("{} · {}", service.image(), service.state_label()),
                        IconName::Layers,
                    ));
                }
                let project_name = docker.selected_project.as_ref()?;
                let project = projects.iter().find(|p| &p.name == project_name)?;
                Some((
                    project.name.clone(),
                    format!(
                        "Compose project · {} services · {}",
                        project.services.len(),
                        project.state_label()
                    ),
                    IconName::Layers,
                ))
            }
        }
    }

    /// Inspector content for the selected real container: inspect
    /// details with secret env masking (per-row reveal), mounts,
    /// networks, labels, ports. Rendered inside the inspector
    /// pane below the title block.
    pub(crate) fn docker_inspector(&self, cx: &mut Context<Self>, host_id: Uuid) -> Option<Div> {
        // Stage F sub-views inspect their own selection.
        match self.docker_subview {
            DockerSubview::Images => return self.docker_image_inspector(cx, host_id),
            DockerSubview::Volumes => return self.docker_volume_inspector(cx, host_id),
            DockerSubview::Networks => return self.docker_network_inspector(cx, host_id),
            DockerSubview::Compose => return self.docker_compose_inspector(cx, host_id),
            DockerSubview::Containers => {}
        }
        let docker = self.docker.get(&host_id)?;
        let selected = docker.selected()?;
        let mut panel = div().flex().flex_col().gap_3().flex_shrink_0();
        let mut meta = card().flex().flex_col().py_1().flex_shrink_0();
        let mut rows: Vec<(&str, String)> = vec![
            ("State", selected.state.label().to_string()),
            ("Status", selected.status.clone()),
            ("Image", selected.image.clone()),
            ("Ports", selected.ports_label()),
            ("Uptime", selected.uptime_label()),
        ];
        if let Some(stats) = &selected.stats {
            rows.push(("CPU", fmt_percent(stats.cpu_percent)));
            rows.push((
                "Memory",
                format!(
                    "{} / {} · {}",
                    fmt_bytes(stats.mem_used_bytes),
                    fmt_bytes(stats.mem_limit_bytes),
                    fmt_percent(stats.mem_percent)
                ),
            ));
            rows.push((
                "Network I/O",
                format!(
                    "↓ {} · ↑ {}",
                    fmt_bytes(stats.net_rx_bytes),
                    fmt_bytes(stats.net_tx_bytes)
                ),
            ));
            rows.push((
                "Block I/O",
                format!(
                    "read {} · write {}",
                    fmt_bytes(stats.block_read_bytes),
                    fmt_bytes(stats.block_write_bytes)
                ),
            ));
            rows.push(("PIDs", format!("{}", stats.pids)));
        }
        for (key, value) in rows {
            meta = meta.child(inspector_row(key, value));
        }
        panel = panel.child(meta);

        if docker.inspect_loading && docker.inspect.is_none() {
            panel = panel.child(
                div()
                    .text_size(px(12.5))
                    .text_color(rgb(text_muted()))
                    .child("Loading inspect…"),
            );
            return Some(panel);
        }
        if let Some(error) = &docker.inspect_error {
            panel = panel.child(
                div()
                    .text_size(px(12.5))
                    .text_color(rgb(danger()))
                    .child(format!("Inspect failed: {error}")),
            );
            return Some(panel);
        }
        let inspect = docker.inspect.as_ref()?;
        let mut detail = card().flex().flex_col().py_1().flex_shrink_0();
        let command = [inspect.entrypoint.join(" "), inspect.cmd.join(" ")]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        for (key, value) in [
            ("Hostname", inspect.hostname.clone()),
            (
                "User",
                if inspect.user.is_empty() {
                    "root (default)".into()
                } else {
                    inspect.user.clone()
                },
            ),
            ("Working dir", inspect.working_dir.clone()),
            ("Command", command),
            ("Restart policy", inspect.restart_policy.clone()),
            ("Network mode", inspect.network_mode.clone()),
            (
                "Privileged",
                if inspect.privileged { "yes" } else { "no" }.into(),
            ),
            (
                "Read-only rootfs",
                if inspect.read_only_rootfs {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            ),
            (
                "Started",
                if inspect.started_at.starts_with("0001-") {
                    "never".into()
                } else {
                    inspect.started_at.clone()
                },
            ),
            (
                "Exit code",
                if matches!(inspect.state, ContainerState::Exited | ContainerState::Dead) {
                    format!("{}", inspect.exit_code)
                } else {
                    "—".into()
                },
            ),
        ] {
            if !value.is_empty() {
                detail = detail.child(inspector_row(key, value));
            }
        }
        if inspect.health != Health::None {
            detail = detail.child(inspector_row(
                "Health",
                format!(
                    "{:?} · failing streak {}",
                    inspect.health, inspect.health_failing_streak
                ),
            ));
            if !inspect.health_last_output.is_empty() {
                detail = detail.child(inspector_row(
                    "Health output",
                    inspect.health_last_output.clone(),
                ));
            }
        }
        panel = panel.child(detail);

        if !inspect.port_bindings.is_empty() {
            panel = panel.child(inspector_section(
                "Port bindings",
                inspect
                    .port_bindings
                    .iter()
                    .map(|(container, host)| (container.clone(), host.clone()))
                    .collect(),
            ));
        }
        if !inspect.mounts.is_empty() {
            panel = panel.child(inspector_section(
                "Mounts",
                inspect
                    .mounts
                    .iter()
                    .map(|mount| {
                        (
                            mount.destination.clone(),
                            format!(
                                "{} · {} · {}",
                                mount.kind,
                                mount.source,
                                if mount.read_write { "rw" } else { "ro" }
                            ),
                        )
                    })
                    .collect(),
            ));
        }
        if !inspect.networks.is_empty() {
            panel = panel.child(inspector_section(
                "Networks",
                inspect
                    .networks
                    .iter()
                    .map(|network| {
                        (
                            network.name.clone(),
                            format!("{} · gw {}", network.ip, network.gateway),
                        )
                    })
                    .collect(),
            ));
        }
        if !inspect.labels.is_empty() {
            let mut labels: Vec<(String, String)> = inspect
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            labels.sort();
            panel = panel.child(inspector_section("Labels", labels));
        }
        if !inspect.env.is_empty() {
            let mut env_card = card().flex().flex_col().py_1().flex_shrink_0();
            env_card = env_card.child(
                div()
                    .px_3()
                    .pt_2()
                    .pb_1()
                    .child(caption("Environment (secrets masked)")),
            );
            for (index, env) in inspect.env.iter().enumerate() {
                let revealed = docker.revealed_env.contains(&env.key);
                let key = env.key.clone();
                let mut row = div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .px_3()
                    .py(px(4.))
                    .text_size(px(12.))
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_color(rgb(text_muted()))
                            .truncate()
                            .child(env.key.clone()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .flex()
                            .items_center()
                            .justify_end()
                            .gap_1()
                            .child(
                                div()
                                    .min_w(px(0.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .truncate()
                                    .child(env.display_value(revealed).to_string()),
                            ),
                    );
                if env.masked {
                    row = row.child(
                        row_action(
                            ("docker-env-reveal", index),
                            if revealed {
                                IconName::EyeOff
                            } else {
                                IconName::Eye
                            },
                            if revealed {
                                "Hide value"
                            } else {
                                "Reveal value"
                            },
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(docker) = this.docker.get_mut(&host_id)
                                && !docker.revealed_env.remove(&key)
                            {
                                docker.revealed_env.insert(key.clone());
                            }
                            cx.notify();
                        })),
                    );
                }
                env_card = env_card.child(row);
            }
            panel = panel.child(env_card);
        }
        Some(panel)
    }
}

pub(crate) fn inspector_row(key: &str, value: String) -> Div {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .px_3()
        .py(px(5.))
        .text_size(px(12.5))
        .child(div().text_color(rgb(text_muted())).child(key.to_string()))
        .child(
            div()
                .font_weight(FontWeight::MEDIUM)
                .text_right()
                .min_w(px(0.))
                .truncate()
                .child(value),
        )
}

pub(crate) fn inspector_section(title: &str, rows: Vec<(String, String)>) -> Div {
    let mut section = card().flex().flex_col().py_1().flex_shrink_0();
    section = section.child(div().px_3().pt_2().pb_1().child(caption(title)));
    for (key, value) in rows {
        section = section.child(inspector_row(&key, value));
    }
    section
}

#[cfg(test)]
mod tests {
    use super::fmt_percent;

    #[test]
    fn percent_keeps_idle_values_visible() {
        // Issue 3: idle containers under 0.05% must not all
        // render as a flat "0.0%" that looks like broken stats.
        assert_eq!(fmt_percent(Some(0.0)), "0.00%");
        assert_eq!(fmt_percent(Some(0.03)), "0.03%");
        assert_eq!(fmt_percent(Some(0.42)), "0.42%");
        assert_eq!(fmt_percent(Some(1.25)), "1.2%");
        assert_eq!(fmt_percent(Some(80.0)), "80.0%");
        assert_eq!(fmt_percent(None), "collecting…");
    }
}
