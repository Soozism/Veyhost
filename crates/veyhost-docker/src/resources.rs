//! Images, volumes, networks and Compose projects (Stage F,
//! issues #17/#18), on the same Engine API client as containers.
//!
//! Honest boundaries, stated once here and mirrored in the UI:
//!
//! - **Prune preview is computed from the current lists** (what is
//!   dangling / unused right now, and the size those objects
//!   report). Shared image layers mean the daemon's actual
//!   `SpaceReclaimed` can differ from the preview sum, so the
//!   preview size is labelled an estimate and the post-prune
//!   report (exactly what the daemon deleted + reclaimed) is
//!   authoritative.
//! - **Compose is discovered from container labels**
//!   (`com.docker.compose.*`), because that is all the Engine API
//!   knows. Up/down/restart/pull/logs therefore act on the
//!   containers that exist: up *starts* existing containers (in
//!   `depends_on` label order when present), down stops and
//!   removes them (and the project's networks; volumes are kept).
//!   Creating containers from a compose file — the other half of
//!   `docker compose up` — needs the compose file, interpolation,
//!   build and the Compose tool's reconciliation; the Engine API
//!   alone cannot do it, and Veyhost does not shell out to a
//!   compose CLI on the server. A project whose containers were
//!   removed disappears from discovery until Compose recreates it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::AsyncReadExt;

use super::{
    ACTION_TIMEOUT, BufferedStream, ChunkedDecoder, ContainerAction, ContainerState,
    ContainerSummary, DockerClient, DockerError, EnvVar, LineBuffer, LogLine, LogOptions,
    MAX_BODY_BYTES, REQUEST_TIMEOUT, Result, api_error, env_key_is_secret, read_body, short_id,
    str_field, string_list, u64_field, url_query_value, url_segment,
};

/// Pulls can legitimately take minutes; the header wait keeps the
/// normal request timeout, the stream itself is unbounded (the
/// user watches progress and can disconnect).
const PULL_OPEN_TIMEOUT: Duration = Duration::from_secs(60);

// ---------- images ----------

#[derive(Debug, Clone, PartialEq)]
pub struct ImageSummary {
    pub id: String,
    /// `repo:tag` entries; empty (or `<none>:<none>`) = dangling.
    pub repo_tags: Vec<String>,
    pub repo_digests: Vec<String>,
    /// Unix seconds.
    pub created: i64,
    pub size: u64,
    pub virtual_size: u64,
    pub labels: BTreeMap<String, String>,
    /// Daemon-reported container count, -1 when unknown.
    pub containers: i64,
    /// Names of containers created from this image (filled by
    /// [`mark_image_usage`]; the list endpoint alone cannot say).
    pub in_use_by: Vec<String>,
}

impl ImageSummary {
    pub fn short_id(&self) -> &str {
        let id = self.id.strip_prefix("sha256:").unwrap_or(&self.id);
        short_id(id)
    }

    pub fn dangling(&self) -> bool {
        self.repo_tags
            .iter()
            .all(|tag| tag.is_empty() || tag == "<none>:<none>")
    }

    pub fn display_name(&self) -> String {
        match self.repo_tags.iter().find(|t| *t != "<none>:<none>") {
            Some(tag) => tag.clone(),
            None => format!("<none> · {}", self.short_id()),
        }
    }

    pub fn in_use(&self) -> bool {
        !self.in_use_by.is_empty() || self.containers > 0
    }
}

/// Fill `in_use_by` from the container list: a container uses the
/// image whose id matches its `ImageID` (falling back to the tag
/// string when the daemon omits ids, e.g. some Podman versions).
pub fn mark_image_usage(images: &mut [ImageSummary], containers: &[ContainerSummary]) {
    // Index containers once: the old per-image scan of every
    // container was O(images x containers) on every resources
    // refresh (15 s poll). Indices keep names in container order.
    let mut by_id: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_tag: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, container) in containers.iter().enumerate() {
        if container.image_id.is_empty() {
            by_tag.entry(&container.image).or_default().push(index);
        } else {
            by_id.entry(&container.image_id).or_default().push(index);
        }
    }
    for image in images.iter_mut() {
        let mut indices: Vec<usize> = by_id.get(image.id.as_str()).cloned().unwrap_or_default();
        // Tag fallback (daemon omitted ids): a container counts
        // once even if the image lists its tag twice.
        indices.extend(
            image
                .repo_tags
                .iter()
                .filter_map(|tag| by_tag.get(tag.as_str()))
                .flatten()
                .copied(),
        );
        indices.sort_unstable();
        indices.dedup();
        image.in_use_by = indices
            .iter()
            .map(|&i| containers[i].name.clone())
            .collect();
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ImageInspect {
    pub id: String,
    pub repo_tags: Vec<String>,
    pub repo_digests: Vec<String>,
    pub created: String,
    pub author: String,
    pub architecture: String,
    pub os: String,
    pub size: u64,
    pub virtual_size: u64,
    pub user: String,
    pub working_dir: String,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    /// Secret-looking values masked in the model, like containers.
    pub env: Vec<EnvVar>,
    pub exposed_ports: Vec<String>,
    pub volumes: Vec<String>,
    pub labels: BTreeMap<String, String>,
    pub layers: Vec<String>,
    pub parent: String,
}

/// One line of the pull progress stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullProgress {
    /// e.g. "Pulling fs layer", "Downloading", "Pull complete",
    /// "Status: Downloaded newer image for …".
    pub status: String,
    /// Layer id the line refers to, when present.
    pub id: Option<String>,
    pub current: Option<u64>,
    pub total: Option<u64>,
    /// The daemon reports pull failures as an `error` line inside
    /// a 200 stream, not as an HTTP error — never swallow it.
    pub error: Option<String>,
}

impl PullProgress {
    pub fn percent(&self) -> Option<f64> {
        match (self.current, self.total) {
            (Some(current), Some(total)) if total > 0 => {
                Some(current as f64 / total as f64 * 100.0)
            }
            _ => None,
        }
    }

    pub fn label(&self) -> String {
        let mut label = match &self.id {
            Some(id) => format!("{id}: {}", self.status),
            None => self.status.clone(),
        };
        if let Some(percent) = self.percent() {
            label.push_str(&format!(" · {percent:.0}%"));
        }
        label
    }
}

/// Split a user-typed image reference into `(from_image, tag)` for
/// `POST /images/create`. A digest reference (`name@sha256:…`)
/// carries no tag; a missing tag means `latest`; a registry port
/// (`localhost:5000/app`) is not a tag.
pub fn split_image_reference(reference: &str) -> (String, Option<String>) {
    let reference = reference.trim();
    if let Some((name, _digest)) = reference.split_once('@') {
        return (reference.to_string(), {
            let _ = name;
            None
        });
    }
    let last_slash = reference.rfind('/').map(|i| i + 1).unwrap_or(0);
    if let Some(colon) = reference[last_slash..].find(':') {
        let split = last_slash + colon;
        let (name, tag) = reference.split_at(split);
        (name.to_string(), Some(tag[1..].to_string()))
    } else {
        (reference.to_string(), Some("latest".to_string()))
    }
}

/// Streaming pull progress (`POST /images/create` NDJSON).
pub struct PullReader {
    stream: BufferedStream,
    chunked: Option<ChunkedDecoder>,
    buffer: LineBuffer,
    read_buf: Box<[u8]>,
    eof: bool,
}

impl PullReader {
    pub async fn next_progress(&mut self) -> Option<PullProgress> {
        loop {
            if let Some(end) = self.buffer.line_end() {
                let progress = parse_pull_line(&self.buffer.buf[self.buffer.pos..end]);
                self.buffer.consume(end);
                if let Some(progress) = progress {
                    return Some(progress);
                }
                continue;
            }
            if self.eof {
                if self.buffer.pending_is_blank() {
                    return None;
                }
                let line = self.buffer.take_pending();
                return parse_pull_line(&line);
            }
            match self.stream.read(&mut self.read_buf).await {
                Ok(0) | Err(_) => self.eof = true,
                Ok(n) => match &mut self.chunked {
                    Some(decoder) => match decoder.feed(&self.read_buf[..n]) {
                        Ok(decoded) => {
                            self.buffer.extend(&decoded);
                            if decoder.done {
                                self.eof = true;
                            }
                        }
                        Err(_) => self.eof = true,
                    },
                    None => {
                        let (buffer, read_buf) = (&mut self.buffer, &self.read_buf);
                        buffer.extend(&read_buf[..n]);
                    }
                },
            }
            if self.buffer.pending_len() > MAX_BODY_BYTES {
                self.eof = true;
            }
        }
    }
}

pub fn parse_pull_line(line: &[u8]) -> Option<PullProgress> {
    let value: Value = serde_json::from_slice(line).ok()?;
    let detail = value.get("progressDetail");
    let error = value
        .get("error")
        .and_then(Value::as_str)
        .filter(|e| !e.is_empty())
        .map(str::to_string)
        .or_else(|| {
            value
                .get("errorDetail")
                .and_then(|d| d.get("message"))
                .and_then(Value::as_str)
                .filter(|e| !e.is_empty())
                .map(str::to_string)
        });
    Some(PullProgress {
        status: str_field(&value, "status").to_string(),
        id: value
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .map(str::to_string),
        current: detail
            .and_then(|d| d.get("current"))
            .and_then(Value::as_u64),
        total: detail.and_then(|d| d.get("total")).and_then(Value::as_u64),
        error,
    })
}

/// What one image removal did (untag vs delete are different
/// consequences and the UI names which happened).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageDelete {
    pub untagged: Option<String>,
    pub deleted: Option<String>,
}

// ---------- volumes ----------

#[derive(Debug, Clone, PartialEq)]
pub struct VolumeSummary {
    pub name: String,
    pub driver: String,
    pub mountpoint: String,
    pub created_at: String,
    pub scope: String,
    pub labels: BTreeMap<String, String>,
    pub options: BTreeMap<String, String>,
    /// From `UsageData` when the daemon reports it (`/system/df`
    /// or Podman); `None` = not reported, never shown as 0.
    pub size_bytes: Option<u64>,
    pub ref_count: Option<i64>,
    pub in_use_by: Vec<String>,
}

impl VolumeSummary {
    /// Anonymous volumes get a 64-hex name from the daemon.
    pub fn anonymous(&self) -> bool {
        self.name.len() == 64 && self.name.chars().all(|c| c.is_ascii_hexdigit())
    }

    pub fn in_use(&self) -> bool {
        !self.in_use_by.is_empty() || self.ref_count.is_some_and(|n| n > 0)
    }
}

pub fn mark_volume_usage(volumes: &mut [VolumeSummary], containers: &[ContainerSummary]) {
    let mut by_name: HashMap<&str, Vec<&str>> = HashMap::new();
    for container in containers {
        // A container counts once per volume even if it mounts
        // it twice.
        let mut seen: Vec<&str> = Vec::new();
        for name in &container.mount_names {
            if !seen.contains(&name.as_str()) {
                seen.push(name);
                by_name.entry(name).or_default().push(&container.name);
            }
        }
    }
    for volume in volumes.iter_mut() {
        volume.in_use_by = by_name
            .get(volume.name.as_str())
            .map(|names| names.iter().map(|name| name.to_string()).collect())
            .unwrap_or_default();
    }
}

// ---------- networks ----------

#[derive(Debug, Clone, PartialEq)]
pub struct NetworkSummary {
    pub id: String,
    pub name: String,
    pub driver: String,
    pub scope: String,
    pub internal: bool,
    pub attachable: bool,
    pub ingress: bool,
    pub enable_ipv6: bool,
    pub created: String,
    pub labels: BTreeMap<String, String>,
    /// (subnet, gateway) pairs from IPAM config.
    pub ipam: Vec<(String, String)>,
    /// (container name, ipv4) attached, from inspect/list.
    pub containers: Vec<(String, String)>,
    pub in_use_by: Vec<String>,
}

impl NetworkSummary {
    pub fn short_id(&self) -> &str {
        short_id(&self.id)
    }

    /// bridge/host/none are the daemon's own; they cannot be
    /// removed and prune never touches them. Podman's default
    /// network is "bridge" in the list endpoint but "podman" in
    /// inspect, so both names count.
    pub fn predefined(&self) -> bool {
        matches!(self.name.as_str(), "bridge" | "host" | "none" | "podman")
    }

    pub fn in_use(&self) -> bool {
        !self.in_use_by.is_empty() || !self.containers.is_empty()
    }
}

pub fn mark_network_usage(networks: &mut [NetworkSummary], containers: &[ContainerSummary]) {
    let mut by_name: HashMap<&str, Vec<&str>> = HashMap::new();
    for container in containers {
        let mut seen: Vec<&str> = Vec::new();
        for name in &container.network_names {
            if !seen.contains(&name.as_str()) {
                seen.push(name);
                by_name.entry(name).or_default().push(&container.name);
            }
        }
    }
    for network in networks.iter_mut() {
        network.in_use_by = by_name
            .get(network.name.as_str())
            .map(|names| names.iter().map(|name| name.to_string()).collect())
            .unwrap_or_default();
    }
}

// ---------- prune ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneKind {
    Images,
    Volumes,
    Networks,
}

impl PruneKind {
    pub fn label(&self) -> &'static str {
        match self {
            PruneKind::Images => "images",
            PruneKind::Volumes => "volumes",
            PruneKind::Networks => "networks",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneItem {
    pub name: String,
    pub detail: String,
    pub size_bytes: Option<u64>,
}

/// Exactly what a prune is expected to delete, computed from the
/// current lists before anything is sent to the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrunePreview {
    pub kind: PruneKind,
    pub items: Vec<PruneItem>,
    /// Sum of reported sizes; an estimate for images (shared
    /// layers), `None` when sizes are not reported at all.
    pub reclaimable_bytes: Option<u64>,
}

impl PrunePreview {
    fn from_items(kind: PruneKind, items: Vec<PruneItem>) -> Self {
        let sizes: Vec<u64> = items.iter().filter_map(|i| i.size_bytes).collect();
        let reclaimable_bytes = if sizes.is_empty() {
            None
        } else {
            Some(sizes.iter().sum())
        };
        Self {
            kind,
            items,
            reclaimable_bytes,
        }
    }
}

/// Dangling-only (the daemon default) or every unused image.
/// In-use images are never in the preview: the daemon would keep
/// them, and a preview that promises otherwise would be lying.
pub fn image_prune_preview(images: &[ImageSummary], all_unused: bool) -> PrunePreview {
    let items = images
        .iter()
        .filter(|image| !image.in_use() && (all_unused || image.dangling()))
        .map(|image| PruneItem {
            name: image.display_name(),
            detail: format!(
                "{}{}",
                image.short_id(),
                if image.dangling() { " · dangling" } else { "" }
            ),
            size_bytes: Some(image.size),
        })
        .collect();
    PrunePreview::from_items(PruneKind::Images, items)
}

/// Every unused volume (the prune call passes `all=true`, so
/// named volumes are included — the preview says so explicitly).
pub fn volume_prune_preview(volumes: &[VolumeSummary]) -> PrunePreview {
    let items = volumes
        .iter()
        .filter(|volume| !volume.in_use())
        .map(|volume| PruneItem {
            name: volume.name.clone(),
            detail: format!(
                "{}{}",
                volume.driver,
                if volume.anonymous() {
                    " · anonymous"
                } else {
                    ""
                }
            ),
            size_bytes: volume.size_bytes,
        })
        .collect();
    PrunePreview::from_items(PruneKind::Volumes, items)
}

/// Unused custom networks; predefined ones are never pruned.
pub fn network_prune_preview(networks: &[NetworkSummary]) -> PrunePreview {
    let items = networks
        .iter()
        .filter(|network| !network.in_use() && !network.predefined())
        .map(|network| PruneItem {
            name: network.name.clone(),
            detail: format!("{} · {}", network.driver, network.short_id()),
            size_bytes: None,
        })
        .collect();
    PrunePreview::from_items(PruneKind::Networks, items)
}

/// What the daemon actually deleted — the authoritative report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneReport {
    pub kind: PruneKind,
    pub deleted: Vec<String>,
    pub space_reclaimed: u64,
}

impl PruneReport {
    pub fn summary(&self, fmt_bytes: impl Fn(u64) -> String) -> String {
        if self.deleted.is_empty() {
            return format!("Prune removed no {}.", self.kind.label());
        }
        format!(
            "Pruned {} {} ({} reclaimed): {}",
            self.deleted.len(),
            self.kind.label(),
            fmt_bytes(self.space_reclaimed),
            self.deleted.join(", ")
        )
    }
}

// ---------- compose ----------

#[derive(Debug, Clone, PartialEq)]
pub struct ComposeService {
    pub name: String,
    pub containers: Vec<ContainerSummary>,
}

impl ComposeService {
    pub fn running(&self) -> usize {
        self.containers
            .iter()
            .filter(|c| c.state == ContainerState::Running)
            .count()
    }

    pub fn state_label(&self) -> String {
        let running = self.running();
        if running == self.containers.len() && running > 0 {
            "Running".into()
        } else if running > 0 {
            format!("{running}/{} running", self.containers.len())
        } else {
            "Stopped".into()
        }
    }

    pub fn image(&self) -> &str {
        self.containers
            .first()
            .map(|c| c.image.as_str())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ComposeProject {
    pub name: String,
    pub working_dir: Option<String>,
    pub config_files: Vec<String>,
    pub services: Vec<ComposeService>,
}

impl ComposeProject {
    pub fn containers(&self) -> Vec<&ContainerSummary> {
        self.services
            .iter()
            .flat_map(|service| service.containers.iter())
            .collect()
    }

    pub fn running(&self) -> usize {
        self.services.iter().map(|s| s.running()).sum()
    }

    pub fn total(&self) -> usize {
        self.services.iter().map(|s| s.containers.len()).sum()
    }

    pub fn state_label(&self) -> String {
        let (running, total) = (self.running(), self.total());
        if running == total && total > 0 {
            "Running".into()
        } else if running > 0 {
            format!("{running}/{total} running")
        } else {
            "Stopped".into()
        }
    }

    pub fn service(&self, name: &str) -> Option<&ComposeService> {
        self.services.iter().find(|s| s.name == name)
    }
}

/// Group containers into Compose projects by label. Containers
/// without `com.docker.compose.project` are not Compose-managed
/// and are excluded (they stay in the Containers view). One-off
/// containers (`compose run`, label `oneoff=True`) are included
/// under their service — they are real containers of the project.
pub fn group_compose_projects(containers: &[ContainerSummary]) -> Vec<ComposeProject> {
    let mut projects: BTreeMap<String, ComposeProject> = BTreeMap::new();
    for container in containers {
        let Some(project_name) = container.labels.get("com.docker.compose.project") else {
            continue;
        };
        if project_name.is_empty() {
            continue;
        }
        let service_name = container
            .labels
            .get("com.docker.compose.service")
            .map(String::as_str)
            .unwrap_or(&container.name);
        // Look up by &str first: `entry(project_name.clone())`
        // cloned the project name for every container on every
        // 5 s snapshot, hit or miss.
        if !projects.contains_key(project_name.as_str()) {
            projects.insert(
                project_name.clone(),
                ComposeProject {
                    name: project_name.clone(),
                    working_dir: None,
                    config_files: Vec::new(),
                    services: Vec::new(),
                },
            );
        }
        let project = projects
            .get_mut(project_name.as_str())
            .expect("just inserted");
        if project.working_dir.is_none() {
            project.working_dir = container
                .labels
                .get("com.docker.compose.project.working_dir")
                .cloned();
        }
        if project.config_files.is_empty()
            && let Some(files) = container
                .labels
                .get("com.docker.compose.project.config_files")
        {
            project.config_files = files
                .split(',')
                .map(|f| f.trim().to_string())
                .filter(|f| !f.is_empty())
                .collect();
        }
        match project.services.iter_mut().find(|s| s.name == service_name) {
            Some(service) => service.containers.push(container.clone()),
            None => project.services.push(ComposeService {
                name: service_name.to_string(),
                containers: vec![container.clone()],
            }),
        }
    }
    let mut projects: Vec<ComposeProject> = projects.into_values().collect();
    for project in &mut projects {
        project.services.sort_by(|a, b| a.name.cmp(&b.name));
        for service in &mut project.services {
            service.containers.sort_by(|a, b| a.name.cmp(&b.name));
        }
    }
    projects.sort_by(|a, b| a.name.cmp(&b.name));
    projects
}

/// Start order for a set of project containers: services named in
/// another container's `com.docker.compose.depends_on` label
/// (`db:service_started:false,redis:service_healthy:true`) come
/// first. Cycles / missing labels fall back to name order — the
/// daemon still starts everything, just without a guarantee.
pub fn compose_start_order(containers: &[ContainerSummary]) -> Vec<ContainerSummary> {
    // Precompute each container's service and dependency list
    // once. The old loop re-derived (and cloned) the service
    // name and depends_on label for every remaining container on
    // every placement round.
    let service_of: Vec<&str> = containers
        .iter()
        .map(|c| {
            c.labels
                .get("com.docker.compose.service")
                .map(String::as_str)
                .unwrap_or(&c.name)
        })
        .collect();
    let deps_of: Vec<Vec<&str>> = containers
        .iter()
        .map(|c| {
            c.labels
                .get("com.docker.compose.depends_on")
                .map(|depends| {
                    depends
                        .split(',')
                        .filter_map(|entry| entry.split(':').next())
                        .map(str::trim)
                        .filter(|dep| !dep.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect();
    // Name order is the tiebreak / cycle fallback.
    let mut remaining: Vec<usize> = (0..containers.len()).collect();
    remaining.sort_by(|&a, &b| containers[a].name.cmp(&containers[b].name));
    let mut ordered: Vec<ContainerSummary> = Vec::with_capacity(containers.len());
    let mut placed_services: HashSet<&str> = HashSet::new();
    let mut remaining_counts: HashMap<&str, usize> = HashMap::new();
    for &i in &remaining {
        *remaining_counts.entry(service_of[i]).or_default() += 1;
    }
    while !remaining.is_empty() {
        let next = remaining.iter().position(|&i| {
            deps_of[i].iter().all(|dep| {
                // Only wait for dependencies inside this set.
                remaining_counts.get(dep).copied().unwrap_or(0) == 0
                    || placed_services.contains(dep)
            })
        });
        let index = remaining.remove(next.unwrap_or(0)); // cycle: name order wins
        if let Some(count) = remaining_counts.get_mut(service_of[index]) {
            *count -= 1;
        }
        placed_services.insert(service_of[index]);
        ordered.push(containers[index].clone());
    }
    ordered
}

/// Project/service lifecycle over existing containers (see the
/// module docs for the boundary this honestly implements).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposeAction {
    /// Start existing stopped/created containers (dependency order).
    Up,
    /// Stop (reverse order) and remove containers. Volumes kept;
    /// project networks are removed by the caller when known.
    Down,
    /// Restart running containers, start stopped ones.
    Restart,
    /// Pull each distinct service image.
    Pull,
}

impl ComposeAction {
    pub fn label(&self) -> &'static str {
        match self {
            ComposeAction::Up => "Up",
            ComposeAction::Down => "Down",
            ComposeAction::Restart => "Restart",
            ComposeAction::Pull => "Pull",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeActionResult {
    pub container: String,
    pub ok: bool,
    pub message: String,
}

/// One aggregated compose log line with its service prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixedLogLine {
    /// Shared per target: cloning a String prefix for every log
    /// line was one allocation per line at flood rates.
    pub prefix: Arc<str>,
    pub line: LogLine,
}

/// Merged log reader over several containers: one daemon
/// connection per container, lines interleaved as they arrive,
/// each carrying its service prefix. Dropping the reader aborts
/// the per-container streams.
pub struct ComposeLogReader {
    rx: tokio::sync::mpsc::Receiver<PrefixedLogLine>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl ComposeLogReader {
    pub async fn next_line(&mut self) -> Option<PrefixedLogLine> {
        self.rx.recv().await
    }
}

impl Drop for ComposeLogReader {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

// ---------- client methods ----------

impl DockerClient {
    pub async fn list_images(&self) -> Result<Vec<ImageSummary>> {
        let value: Value = self.request_json("GET", "/images/json?all=0", None).await?;
        let mut images = parse_image_list(&value)?;
        images.sort_by_cached_key(|image| (image.dangling(), image.display_name()));
        Ok(images)
    }

    pub async fn inspect_image(&self, id: &str) -> Result<ImageInspect> {
        let value: Value = self
            .request_json("GET", &format!("/images/{}/json", url_segment(id)), None)
            .await?;
        Ok(parse_image_inspect(&value))
    }

    /// Open the pull progress stream. `reference` is what the user
    /// typed (`nginx`, `ghcr.io/x/api:1.2`, digest form).
    pub async fn pull_image(&self, reference: &str) -> Result<PullReader> {
        let (from_image, tag) = split_image_reference(reference);
        let mut suffix = format!("/images/create?fromImage={}", url_query_value(&from_image));
        if let Some(tag) = tag {
            suffix.push_str(&format!("&tag={}", url_query_value(&tag)));
        }
        let response = self
            .open("POST", &suffix, None, false, PULL_OPEN_TIMEOUT)
            .await?;
        if response.status != 200 {
            let status = response.status;
            let bytes = read_body(response, REQUEST_TIMEOUT).await?;
            return Err(api_error(status, &bytes));
        }
        Ok(PullReader {
            chunked: response.is_chunked().then(ChunkedDecoder::default),
            stream: BufferedStream::new(response.stream, response.rest),
            buffer: LineBuffer::default(),
            read_buf: vec![0u8; 8192].into_boxed_slice(),
            eof: false,
        })
    }

    /// Pull to completion, forwarding progress. A daemon
    /// `error` line inside the stream is a failure even though
    /// the HTTP status was 200. Same-layer progress repeats are
    /// coalesced to ~10/s: the daemon emits them far faster
    /// than any UI can paint, and each one used to become a
    /// channel event + repaint. Status/layer changes and errors
    /// always forward immediately; the caller reports completion
    /// itself, so a coalesced final percent is never the last
    /// word.
    pub async fn pull_image_to_completion(
        &self,
        reference: &str,
        mut on_progress: impl FnMut(PullProgress),
    ) -> Result<()> {
        let mut reader = self.pull_image(reference).await?;
        let mut failure: Option<String> = None;
        let mut last_sent: Option<std::time::Instant> = None;
        let mut last_key: Option<(String, Option<String>)> = None;
        while let Some(progress) = reader.next_progress().await {
            if let Some(error) = &progress.error {
                failure = Some(error.clone());
            }
            let key = (progress.status.clone(), progress.id.clone());
            let changed = last_key.as_ref() != Some(&key);
            let due = last_sent.is_none_or(|at| at.elapsed() >= Duration::from_millis(100));
            if progress.error.is_some() || changed || due {
                last_sent = Some(std::time::Instant::now());
                last_key = Some(key);
                on_progress(progress);
            }
        }
        match failure {
            Some(message) => Err(DockerError::Api {
                status: 500,
                message,
            }),
            None => Ok(()),
        }
    }

    /// Remove an image by tag (untags; data stays while other
    /// tags/containers reference it) or by id. Never forced from
    /// here — in-use protection is the caller's dialog plus the
    /// daemon's own refusal.
    pub async fn remove_image(&self, reference: &str) -> Result<Vec<ImageDelete>> {
        let (_, bytes) = self
            .request(
                "DELETE",
                &format!("/images/{}?force=0&noprune=0", url_segment(reference)),
                None,
                ACTION_TIMEOUT,
            )
            .await?;
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|e| DockerError::Protocol(format!("image delete response: {e}")))?;
        Ok(parse_image_deletes(&value))
    }

    pub async fn prune_images(&self, all_unused: bool) -> Result<PruneReport> {
        let filters = if all_unused {
            format!("?filters={}", url_query_value(r#"{"dangling":["false"]}"#))
        } else {
            String::new()
        };
        let value: Value = self
            .request_json("POST", &format!("/images/prune{filters}"), None)
            .await?;
        Ok(parse_prune_report(PruneKind::Images, &value))
    }

    pub async fn list_volumes(&self) -> Result<Vec<VolumeSummary>> {
        let value: Value = self.request_json("GET", "/volumes", None).await?;
        let mut volumes = parse_volume_list(&value);
        volumes.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(volumes)
    }

    pub async fn inspect_volume(&self, name: &str) -> Result<VolumeSummary> {
        let value: Value = self
            .request_json("GET", &format!("/volumes/{}", url_segment(name)), None)
            .await?;
        Ok(parse_volume(&value))
    }

    pub async fn create_volume(&self, name: &str, driver: &str) -> Result<VolumeSummary> {
        let value: Value = self
            .request_json(
                "POST",
                "/volumes/create",
                Some(&json!({ "Name": name, "Driver": driver })),
            )
            .await?;
        Ok(parse_volume(&value))
    }

    pub async fn remove_volume(&self, name: &str) -> Result<()> {
        self.request(
            "DELETE",
            &format!("/volumes/{}?force=0", url_segment(name)),
            None,
            ACTION_TIMEOUT,
        )
        .await?;
        Ok(())
    }

    /// Prune every unused volume (`all=true`: named included, as
    /// the preview states).
    pub async fn prune_volumes(&self) -> Result<PruneReport> {
        let filters = url_query_value(r#"{"all":["true"]}"#);
        let value: Value = self
            .request_json("POST", &format!("/volumes/prune?filters={filters}"), None)
            .await?;
        Ok(parse_prune_report(PruneKind::Volumes, &value))
    }

    pub async fn list_networks(&self) -> Result<Vec<NetworkSummary>> {
        let value: Value = self.request_json("GET", "/networks", None).await?;
        let mut networks = parse_network_list(&value)?;
        networks.sort_by(|a, b| {
            b.predefined()
                .cmp(&a.predefined())
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(networks)
    }

    pub async fn inspect_network(&self, id: &str) -> Result<NetworkSummary> {
        let value: Value = self
            .request_json("GET", &format!("/networks/{}", url_segment(id)), None)
            .await?;
        Ok(parse_network(&value))
    }

    pub async fn create_network(
        &self,
        name: &str,
        driver: &str,
        internal: bool,
        subnet: Option<&str>,
    ) -> Result<String> {
        let mut body = json!({
            "Name": name,
            "Driver": driver,
            "Internal": internal,
            "Attachable": true,
        });
        if let Some(subnet) = subnet.filter(|s| !s.trim().is_empty()) {
            body["IPAM"] = json!({ "Config": [{ "Subnet": subnet.trim() }] });
        }
        let value: Value = self
            .request_json("POST", "/networks/create", Some(&body))
            .await?;
        Ok(str_field(&value, "Id").to_string())
    }

    pub async fn remove_network(&self, id: &str) -> Result<()> {
        self.request(
            "DELETE",
            &format!("/networks/{}", url_segment(id)),
            None,
            ACTION_TIMEOUT,
        )
        .await?;
        Ok(())
    }

    pub async fn prune_networks(&self) -> Result<PruneReport> {
        let value: Value = self.request_json("POST", "/networks/prune", None).await?;
        Ok(parse_prune_report(PruneKind::Networks, &value))
    }

    /// Run a Compose lifecycle action over existing containers,
    /// sequentially in dependency order (reverse for down).
    /// Per-container results are reported, never hidden behind
    /// the first failure.
    pub async fn compose_action(
        &self,
        containers: &[ContainerSummary],
        action: ComposeAction,
    ) -> Vec<ComposeActionResult> {
        let mut ordered = compose_start_order(containers);
        if action == ComposeAction::Down {
            ordered.reverse();
        }
        let mut results = Vec::new();
        for container in &ordered {
            let step: Option<ContainerAction> = match action {
                ComposeAction::Up => match container.state {
                    ContainerState::Running => None,
                    ContainerState::Paused => Some(ContainerAction::Unpause),
                    _ => Some(ContainerAction::Start),
                },
                ComposeAction::Restart => match container.state {
                    ContainerState::Running | ContainerState::Paused => {
                        Some(ContainerAction::Restart)
                    }
                    _ => Some(ContainerAction::Start),
                },
                ComposeAction::Down => Some(ContainerAction::Remove { force: true }),
                ComposeAction::Pull => None, // handled by compose_pull
            };
            let Some(step) = step else {
                results.push(ComposeActionResult {
                    container: container.name.clone(),
                    ok: true,
                    message: "already running".into(),
                });
                continue;
            };
            match self.action(&container.id, step).await {
                Ok(status) => results.push(ComposeActionResult {
                    container: container.name.clone(),
                    ok: true,
                    message: if status == 304 {
                        "already in that state".into()
                    } else {
                        format!("{} done", step.label().to_lowercase())
                    },
                }),
                Err(error) => results.push(ComposeActionResult {
                    container: container.name.clone(),
                    ok: false,
                    message: error.user_message(),
                }),
            }
        }
        results
    }

    /// Pull each distinct image of the given containers once,
    /// sequentially, forwarding progress with the image named.
    /// Image ids (sha256:…) cannot be pulled and are reported.
    pub async fn compose_pull(
        &self,
        containers: &[ContainerSummary],
        mut on_progress: impl FnMut(String, PullProgress),
    ) -> Vec<ComposeActionResult> {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut images: Vec<String> = Vec::new();
        for container in containers {
            if seen.insert(&container.image) {
                images.push(container.image.clone());
            }
        }
        let mut results = Vec::new();
        for image in images {
            if image.starts_with("sha256:") || image.is_empty() {
                results.push(ComposeActionResult {
                    container: image.clone(),
                    ok: false,
                    message: "image is referenced by id, nothing to pull".into(),
                });
                continue;
            }
            let result = self
                .pull_image_to_completion(&image, |progress| on_progress(image.clone(), progress))
                .await;
            results.push(match result {
                Ok(()) => ComposeActionResult {
                    container: image,
                    ok: true,
                    message: "pulled".into(),
                },
                Err(error) => ComposeActionResult {
                    container: image,
                    ok: false,
                    message: error.user_message(),
                },
            });
        }
        results
    }

    /// Aggregated logs for `(container_id, prefix)` targets.
    pub async fn compose_logs(
        &self,
        targets: &[(String, String)],
        options: LogOptions,
    ) -> ComposeLogReader {
        // Bounded: a flooding container must backpressure the
        // daemon stream, not grow an unbounded queue in memory
        // while the UI is busy. 1024 lines is several screens.
        let (tx, rx) = tokio::sync::mpsc::channel(1024);
        let mut tasks = Vec::new();
        for (container_id, prefix) in targets {
            let client = self.clone();
            let container_id = container_id.clone();
            let prefix: Arc<str> = Arc::from(prefix.as_str());
            let tx = tx.clone();
            tasks.push(tokio::spawn(async move {
                match client.logs(&container_id, options).await {
                    Ok(mut reader) => {
                        while let Some(line) = reader.next_line().await {
                            if tx
                                .send(PrefixedLogLine {
                                    prefix: Arc::clone(&prefix),
                                    line,
                                })
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                    Err(error) => {
                        let _ = tx
                            .send(PrefixedLogLine {
                                prefix,
                                line: LogLine {
                                    stream: super::LogStreamKind::Stderr,
                                    text: format!("log stream failed: {}", error.user_message()),
                                },
                            })
                            .await;
                    }
                }
            }));
        }
        ComposeLogReader { rx, tasks }
    }
}

// ---------- parsers (pure, fixture-tested) ----------

fn labels_of(value: &Value, key: &str) -> BTreeMap<String, String> {
    value
        .get(key)
        .and_then(Value::as_object)
        .map(|labels| {
            labels
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_image_list(value: &Value) -> Result<Vec<ImageSummary>> {
    let items = value
        .as_array()
        .ok_or_else(|| DockerError::Protocol("image list is not an array".into()))?;
    Ok(items
        .iter()
        .map(|item| ImageSummary {
            id: str_field(item, "Id").to_string(),
            repo_tags: string_list(item.get("RepoTags"))
                .into_iter()
                .filter(|tag| !tag.is_empty())
                .collect(),
            repo_digests: string_list(item.get("RepoDigests")),
            created: item
                .get("Created")
                .and_then(Value::as_i64)
                .unwrap_or_default(),
            size: u64_field(item, "Size"),
            virtual_size: u64_field(item, "VirtualSize"),
            labels: labels_of(item, "Labels"),
            containers: item.get("Containers").and_then(Value::as_i64).unwrap_or(-1),
            in_use_by: Vec::new(),
        })
        .collect())
}

pub fn parse_image_inspect(value: &Value) -> ImageInspect {
    let config = value.get("Config").cloned().unwrap_or(Value::Null);
    let env = string_list(config.get("Env"))
        .into_iter()
        .map(|entry| {
            let (key, val) = entry.split_once('=').unwrap_or((entry.as_str(), ""));
            EnvVar {
                masked: env_key_is_secret(key),
                key: key.to_string(),
                value: val.to_string(),
            }
        })
        .collect();
    let keys_of = |obj: Option<&Value>| -> Vec<String> {
        obj.and_then(Value::as_object)
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default()
    };
    ImageInspect {
        id: str_field(value, "Id").to_string(),
        repo_tags: string_list(value.get("RepoTags")),
        repo_digests: string_list(value.get("RepoDigests")),
        created: str_field(value, "Created").to_string(),
        author: str_field(value, "Author").to_string(),
        architecture: str_field(value, "Architecture").to_string(),
        os: str_field(value, "Os").to_string(),
        size: u64_field(value, "Size"),
        virtual_size: u64_field(value, "VirtualSize"),
        user: str_field(&config, "User").to_string(),
        working_dir: str_field(&config, "WorkingDir").to_string(),
        entrypoint: string_list(config.get("Entrypoint")),
        cmd: string_list(config.get("Cmd")),
        env,
        exposed_ports: keys_of(config.get("ExposedPorts")),
        volumes: keys_of(config.get("Volumes")),
        labels: labels_of(&config, "Labels"),
        layers: value
            .get("RootFS")
            .map(|rootfs| string_list(rootfs.get("Layers")))
            .unwrap_or_default(),
        parent: str_field(value, "Parent").to_string(),
    }
}

pub fn parse_image_deletes(value: &Value) -> Vec<ImageDelete> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| ImageDelete {
                    untagged: item
                        .get("Untagged")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    deleted: item
                        .get("Deleted")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_volume(value: &Value) -> VolumeSummary {
    let usage = value.get("UsageData").cloned().unwrap_or(Value::Null);
    VolumeSummary {
        name: str_field(value, "Name").to_string(),
        driver: str_field(value, "Driver").to_string(),
        mountpoint: str_field(value, "Mountpoint").to_string(),
        created_at: str_field(value, "CreatedAt").to_string(),
        scope: str_field(value, "Scope").to_string(),
        labels: labels_of(value, "Labels"),
        options: labels_of(value, "Options"),
        size_bytes: usage
            .get("Size")
            .and_then(Value::as_i64)
            .filter(|size| *size >= 0)
            .map(|size| size as u64),
        ref_count: usage.get("RefCount").and_then(Value::as_i64),
        in_use_by: Vec::new(),
    }
}

pub fn parse_volume_list(value: &Value) -> Vec<VolumeSummary> {
    // GET /volumes wraps: {"Volumes": [...], "Warnings": [...]}.
    // A bare array is accepted too (some Podman versions).
    let items = value
        .get("Volumes")
        .and_then(Value::as_array)
        .or_else(|| value.as_array());
    items
        .map(|items| items.iter().map(parse_volume).collect())
        .unwrap_or_default()
}

pub fn parse_network(value: &Value) -> NetworkSummary {
    let ipam = value
        .get("IPAM")
        .and_then(|ipam| ipam.get("Config"))
        .and_then(Value::as_array)
        .map(|configs| {
            configs
                .iter()
                .map(|config| {
                    (
                        str_field(config, "Subnet").to_string(),
                        str_field(config, "Gateway").to_string(),
                    )
                })
                .filter(|(subnet, gateway)| !subnet.is_empty() || !gateway.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let containers = value
        .get("Containers")
        .and_then(Value::as_object)
        .map(|containers| {
            containers
                .values()
                .map(|container| {
                    (
                        str_field(container, "Name").to_string(),
                        str_field(container, "IPv4Address").to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    NetworkSummary {
        id: str_field(value, "Id").to_string(),
        name: str_field(value, "Name").to_string(),
        driver: str_field(value, "Driver").to_string(),
        scope: str_field(value, "Scope").to_string(),
        internal: value
            .get("Internal")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        attachable: value
            .get("Attachable")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        ingress: value
            .get("Ingress")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        enable_ipv6: value
            .get("EnableIPv6")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        created: str_field(value, "Created").to_string(),
        labels: labels_of(value, "Labels"),
        ipam,
        containers,
        in_use_by: Vec::new(),
    }
}

pub fn parse_network_list(value: &Value) -> Result<Vec<NetworkSummary>> {
    let items = value
        .as_array()
        .ok_or_else(|| DockerError::Protocol("network list is not an array".into()))?;
    Ok(items.iter().map(parse_network).collect())
}

pub fn parse_prune_report(kind: PruneKind, value: &Value) -> PruneReport {
    let deleted = match kind {
        PruneKind::Images => value
            .get("ImagesDeleted")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        item.get("Deleted")
                            .and_then(Value::as_str)
                            .or_else(|| item.get("Untagged").and_then(Value::as_str))
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default(),
        PruneKind::Volumes => string_list(value.get("VolumesDeleted")),
        PruneKind::Networks => string_list(value.get("NetworksDeleted")),
    };
    PruneReport {
        kind,
        deleted,
        space_reclaimed: u64_field(value, "SpaceReclaimed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn container(name: &str, labels: &[(&str, &str)]) -> ContainerSummary {
        ContainerSummary {
            id: format!("id-{name}"),
            name: name.into(),
            image: "app:1".into(),
            command: String::new(),
            created: 0,
            state: ContainerState::Exited,
            status: String::new(),
            health: super::super::Health::None,
            ports: Vec::new(),
            labels: labels
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            stats: None,
            image_id: String::new(),
            mount_names: Vec::new(),
            network_names: Vec::new(),
        }
    }

    #[test]
    fn image_list_dangling_and_usage() {
        let value: Value = serde_json::from_str(
            r#"[{"Id":"sha256:aaaabbbbccccdddd","RepoTags":["app:1"],"RepoDigests":[],"Created":1700000000,"Size":1000,"VirtualSize":2000,"Labels":{},"Containers":-1},
                {"Id":"sha256:eeeeffff00001111","RepoTags":["<none>:<none>"],"Created":1700000100,"Size":500,"VirtualSize":500,"Containers":-1},
                {"Id":"sha256:2222333344445555","RepoTags":null,"Created":1700000200,"Size":250,"VirtualSize":250,"Containers":0}]"#,
        )
        .unwrap();
        let mut images = parse_image_list(&value).unwrap();
        assert!(!images[0].dangling());
        assert!(images[1].dangling());
        assert!(images[2].dangling());
        assert_eq!(images[1].display_name(), "<none> · eeeeffff0000");
        let mut user = container("api", &[]);
        user.image_id = "sha256:aaaabbbbccccdddd".into();
        mark_image_usage(&mut images, &[user]);
        assert_eq!(images[0].in_use_by, vec!["api".to_string()]);
        assert!(images[0].in_use());
        assert!(!images[1].in_use());
    }

    #[test]
    fn mark_usage_dedupes_and_keeps_container_order() {
        // Duplicate mounts/networks/tags count a container once;
        // id-matched and tag-matched image users interleave in
        // container order.
        let mut first = container("first", &[]);
        first.image = "app:1".into(); // no image_id: tag fallback
        first.mount_names = vec!["data".into(), "data".into()];
        first.network_names = vec!["net".into(), "net".into()];
        let mut second = container("second", &[]);
        second.image_id = "sha256:aaa".into();
        second.mount_names = vec!["data".into()];
        let containers = vec![first, second];
        let mut images = parse_image_list(
            &serde_json::from_str::<Value>(
                r#"[{"Id":"sha256:aaa","RepoTags":["app:1","app:1"],"Size":1,"Containers":-1}]"#,
            )
            .unwrap(),
        )
        .unwrap();
        mark_image_usage(&mut images, &containers);
        assert_eq!(
            images[0].in_use_by,
            vec!["first".to_string(), "second".to_string()]
        );
        let mut volumes = parse_volume_list(
            &serde_json::from_str::<Value>(
                r#"{"Volumes":[{"Name":"data","Driver":"local","Mountpoint":"/data"}]}"#,
            )
            .unwrap(),
        );
        mark_volume_usage(&mut volumes, &containers);
        assert_eq!(
            volumes[0].in_use_by,
            vec!["first".to_string(), "second".to_string()]
        );
        let mut networks = parse_network_list(
            &serde_json::from_str::<Value>(
                r#"[{"Id":"n1","Name":"net","Driver":"bridge","Scope":"local"}]"#,
            )
            .unwrap(),
        )
        .unwrap();
        mark_network_usage(&mut networks, &containers);
        assert_eq!(networks[0].in_use_by, vec!["first".to_string()]);
    }

    #[test]
    fn prune_previews_exclude_in_use_and_predefined() {
        let mut images = parse_image_list(
            &serde_json::from_str::<Value>(
                r#"[{"Id":"sha256:a","RepoTags":["app:1"],"Size":100,"Containers":-1},
                    {"Id":"sha256:b","RepoTags":["<none>:<none>"],"Size":50,"Containers":-1},
                    {"Id":"sha256:c","RepoTags":["<none>:<none>"],"Size":70,"Containers":-1},
                    {"Id":"sha256:d","RepoTags":["old:1"],"Size":30,"Containers":-1}]"#,
            )
            .unwrap(),
        )
        .unwrap();
        images[2].in_use_by = vec!["api".into()];
        let dangling = image_prune_preview(&images, false);
        assert_eq!(dangling.items.len(), 1);
        assert_eq!(dangling.reclaimable_bytes, Some(50));
        let all = image_prune_preview(&images, true);
        assert_eq!(all.items.len(), 3);
        assert_eq!(all.reclaimable_bytes, Some(180));

        let volumes = parse_volume_list(
            &serde_json::from_str::<Value>(
                r#"{"Volumes":[
                    {"Name":"data","Driver":"local","Mountpoint":"/var/lib/docker/volumes/data/_data","CreatedAt":"2026-01-01T00:00:00Z","Scope":"local","Labels":{},"Options":{}},
                    {"Name":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Driver":"local"},
                    {"Name":"used","Driver":"local","UsageData":{"Size":4096,"RefCount":1}}],
                   "Warnings":null}"#,
            )
            .unwrap(),
        );
        assert!(volumes[1].anonymous());
        let preview = volume_prune_preview(&volumes);
        assert_eq!(preview.items.len(), 2);
        assert_eq!(preview.reclaimable_bytes, None);

        let networks = parse_network_list(
            &serde_json::from_str::<Value>(
                r#"[{"Id":"n1","Name":"bridge","Driver":"bridge","Scope":"local"},
                    {"Id":"n2","Name":"app_default","Driver":"bridge","Scope":"local","Internal":false,"IPAM":{"Config":[{"Subnet":"172.20.0.0/16","Gateway":"172.20.0.1"}]},"Containers":{}},
                    {"Id":"n3","Name":"busy","Driver":"bridge","Containers":{"abc":{"Name":"api","IPv4Address":"172.21.0.2/16"}}}]"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(networks[0].predefined());
        assert_eq!(networks[1].ipam[0].0, "172.20.0.0/16");
        assert!(networks[2].in_use());
        let preview = network_prune_preview(&networks);
        assert_eq!(preview.items.len(), 1);
        assert_eq!(preview.items[0].name, "app_default");
    }

    #[test]
    fn reference_splitting_and_pull_lines() {
        assert_eq!(
            split_image_reference("nginx"),
            ("nginx".into(), Some("latest".into()))
        );
        assert_eq!(
            split_image_reference("ghcr.io/x/api:1.2"),
            ("ghcr.io/x/api".into(), Some("1.2".into()))
        );
        assert_eq!(
            split_image_reference("localhost:5000/app"),
            ("localhost:5000/app".into(), Some("latest".into()))
        );
        assert_eq!(
            split_image_reference("app@sha256:abc"),
            ("app@sha256:abc".into(), None)
        );
        let line = parse_pull_line(
            br#"{"status":"Downloading","id":"layer1","progressDetail":{"current":50,"total":200}}"#,
        )
        .unwrap();
        assert_eq!(line.percent(), Some(25.0));
        assert_eq!(line.label(), "layer1: Downloading · 25%");
        let error = parse_pull_line(
            br#"{"errorDetail":{"message":"manifest unknown"},"error":"manifest unknown"}"#,
        )
        .unwrap();
        assert_eq!(error.error.as_deref(), Some("manifest unknown"));
    }

    #[test]
    fn image_inspect_masks_env() {
        let inspect = parse_image_inspect(
            &serde_json::from_str::<Value>(
                r#"{"Id":"sha256:a","RepoTags":["app:1"],"Created":"2026-01-01T00:00:00Z","Architecture":"amd64","Os":"linux","Size":100,
                    "Config":{"User":"app","WorkingDir":"/srv","Entrypoint":["/bin/app"],"Cmd":["serve"],"Env":["PATH=/usr/bin","APP_SECRET=shh"],"ExposedPorts":{"8080/tcp":{}},"Volumes":{"/data":{}},"Labels":{"team":"core"}},
                    "RootFS":{"Type":"layers","Layers":["sha256:l1","sha256:l2"]}}"#,
            )
            .unwrap(),
        );
        assert_eq!(inspect.layers.len(), 2);
        assert_eq!(inspect.exposed_ports, vec!["8080/tcp".to_string()]);
        let secret = inspect.env.iter().find(|e| e.key == "APP_SECRET").unwrap();
        assert!(secret.masked);
        assert_eq!(secret.display_value(false), "••••••••");
    }

    #[test]
    fn compose_grouping_and_dependency_order() {
        let containers = vec![
            container(
                "shop-web-1",
                &[
                    ("com.docker.compose.project", "shop"),
                    ("com.docker.compose.service", "web"),
                    (
                        "com.docker.compose.depends_on",
                        "db:service_started:false,cache:service_healthy:true",
                    ),
                    ("com.docker.compose.project.working_dir", "/srv/shop"),
                    (
                        "com.docker.compose.project.config_files",
                        "/srv/shop/compose.yaml",
                    ),
                ],
            ),
            container(
                "shop-db-1",
                &[
                    ("com.docker.compose.project", "shop"),
                    ("com.docker.compose.service", "db"),
                ],
            ),
            container(
                "shop-cache-1",
                &[
                    ("com.docker.compose.project", "shop"),
                    ("com.docker.compose.service", "cache"),
                ],
            ),
            container("loose", &[]),
            container(
                "blog-web-1",
                &[
                    ("com.docker.compose.project", "blog"),
                    ("com.docker.compose.service", "web"),
                ],
            ),
        ];
        let projects = group_compose_projects(&containers);
        assert_eq!(projects.len(), 2);
        let shop = &projects[1];
        assert_eq!(shop.name, "shop");
        assert_eq!(shop.working_dir.as_deref(), Some("/srv/shop"));
        assert_eq!(
            shop.config_files,
            vec!["/srv/shop/compose.yaml".to_string()]
        );
        assert_eq!(shop.services.len(), 3);
        assert_eq!(shop.total(), 3);
        let ordered =
            compose_start_order(&shop.containers().into_iter().cloned().collect::<Vec<_>>());
        let names: Vec<&str> = ordered.iter().map(|c| c.name.as_str()).collect();
        // web depends on db+cache, so it starts last.
        assert_eq!(names.last(), Some(&"shop-web-1"));
        assert_eq!(ordered.len(), 3);
    }

    #[test]
    fn prune_report_parsing() {
        let report = parse_prune_report(
            PruneKind::Images,
            &serde_json::from_str::<Value>(
                r#"{"ImagesDeleted":[{"Deleted":"sha256:a"},{"Untagged":"old:1"}],"SpaceReclaimed":1234}"#,
            )
            .unwrap(),
        );
        assert_eq!(report.deleted, vec!["sha256:a".to_string(), "old:1".into()]);
        assert_eq!(report.space_reclaimed, 1234);
        assert!(
            report
                .summary(|b| format!("{b} B"))
                .contains("1234 B reclaimed")
        );
        let empty = parse_prune_report(
            PruneKind::Networks,
            &serde_json::from_str::<Value>(r#"{"NetworksDeleted":null}"#).unwrap(),
        );
        assert_eq!(
            empty.summary(|b| format!("{b} B")),
            "Prune removed no networks."
        );
    }
}
