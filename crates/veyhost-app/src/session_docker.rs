//! Docker worker side of a session (Stage E/F): daemon socket
//! discovery over the SSH connection, snapshots, resource
//! actions and container exec, split out of the `session.rs`
//! god object (issue #79). Runs on the session worker task;
//! results return as `SessionEvent`s.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::channel::mpsc;
use uuid::Uuid;
use veyhost_docker::{
    BoxStream, ComposeAction, DockerClient, DockerError, StreamFactory, discover_cached,
    discovery_script, mark_image_usage, mark_network_usage, mark_volume_usage, parse_discovery,
};
use veyhost_ssh::{ExecEvent, SshConnection};

use crate::session::{DockerResourceAction, DockerResources, DockerSnapshot, SessionEvent};

/// Input forwarded from a container-exec tab to its owner worker.
pub(crate) enum ExecInput {
    Bytes(Vec<u8>),
    Resize(u32, u32),
    Close,
}

/// Stream factory that opens one `direct-streamlocal` channel to
/// `socket_path` on the existing SSH connection per request.
pub(crate) fn ssh_docker_factory(
    connection: Arc<SshConnection>,
    socket_path: String,
) -> Arc<dyn StreamFactory> {
    Arc::new(move || {
        let connection = connection.clone();
        let socket_path = socket_path.clone();
        Box::pin(async move {
            let stream = connection
                .open_streamlocal(&socket_path)
                .await
                .map_err(|e| DockerError::Transport(e.user_message()))?;
            Ok(Box::pin(stream) as BoxStream)
        }) as Pin<Box<dyn Future<Output = Result<BoxStream, DockerError>> + Send>>
    })
}

/// Per-connection Docker state shared by the refresh/action/
/// inspect/logs/exec tasks. `cached_socket_path` starts as the
/// host record's persisted path (issue #120) and tracks what the
/// shell has been told to persist, so a change is reported exactly
/// once; `client` is the verified client for this connection.
pub(crate) struct DockerState {
    pub(crate) client: Option<DockerClient>,
    /// Cached `GET /info` (audit section 2.2): daemon info changes
    /// rarely, so polls reuse it for 60 s instead of opening a
    /// fresh SSH channel for it every poll.
    pub(crate) info_cache: Option<(Instant, veyhost_docker::EngineInfo)>,
    pub(crate) cached_socket_path: Option<String>,
    pub(crate) host_id: Uuid,
    pub(crate) event_tx: mpsc::UnboundedSender<SessionEvent>,
}

pub(crate) type DockerSlot = Arc<std::sync::Mutex<DockerState>>;

impl DockerState {
    /// Drop the verified client after a failed fetch. The cached
    /// socket path is kept: the next `ensure_docker` re-verifies
    /// it with one `/version` and only re-discovers if that fails.
    pub(crate) fn invalidate_client(slot: &DockerSlot) {
        let mut state = slot.lock().unwrap();
        state.client = None;
        state.info_cache = None;
    }

    /// Record a newly discovered (or cleared) socket path in
    /// memory and tell the shell to persist it in the vault.
    /// A no-op when nothing changed, so steady-state reconnects
    /// never touch the vault.
    pub(crate) fn report_socket_path(slot: &DockerSlot, path: Option<String>) {
        let (event_tx, event) = {
            let mut state = slot.lock().unwrap();
            if state.cached_socket_path == path {
                return;
            }
            state.cached_socket_path = path.clone();
            (
                state.event_tx.clone(),
                SessionEvent::DockerSocketPath {
                    host_id: state.host_id,
                    path,
                },
            )
        };
        let _ = event_tx.unbounded_send(event);
    }
}

/// Get the Docker/Podman client for this connection, discovering
/// it on first use. The host's cached socket path (issue #120) is
/// verified with one `/version` over streamlocal and normally
/// answers, so a reconnect skips the exec-channel probe entirely;
/// the probe runs only with no cache or when the cached socket no
/// longer answers, and the path it finds (or its failure to find
/// one) is reported to the shell for the vault. Missing daemon,
/// permission denied and refused forwarding are distinct,
/// user-facing errors from `veyhost-docker`.
pub(crate) async fn ensure_docker(
    connection: &Arc<SshConnection>,
    slot: &DockerSlot,
) -> Result<DockerClient, String> {
    let cached = {
        let state = slot.lock().unwrap();
        if let Some(client) = &state.client {
            return Ok(client.clone());
        }
        state.cached_socket_path.clone()
    };
    // A cached value that is not even path-shaped (synced from
    // another device, hand-edited record) is never dialled; it is
    // treated as no cache and overwritten/cleared by the outcome.
    let cached_valid = cached
        .as_deref()
        .filter(|path| veyhost_core::valid_docker_socket_path(path));
    let probe_connection = connection.clone();
    let factory_connection = connection.clone();
    let outcome = discover_cached(
        cached_valid,
        Duration::from_secs(10),
        |path| ssh_docker_factory(factory_connection.clone(), path.to_string()),
        || async move {
            let probe_output = async {
                let mut exec = probe_connection
                    .open_exec(&discovery_script())
                    .await
                    .map_err(|e| {
                        format!(
                            "Could not probe for a Docker socket on this server: {}",
                            e.user_message()
                        )
                    })?;
                let _ = exec.eof().await;
                let mut stdout = Vec::new();
                while let Some(event) = exec.next_event().await {
                    match event {
                        ExecEvent::Data(bytes) => stdout.extend_from_slice(&bytes),
                        ExecEvent::Closed => break,
                        _ => {}
                    }
                    if stdout.len() > 64 * 1024 {
                        break;
                    }
                }
                Ok::<_, String>(stdout)
            };
            let probe_output = tokio::time::timeout(Duration::from_secs(10), probe_output)
                .await
                .map_err(|_| "Docker socket probe timed out on this server.".to_string())??;
            Ok(parse_discovery(&String::from_utf8_lossy(&probe_output)))
        },
    )
    .await;
    match outcome {
        Ok(found) => {
            if !found.from_cache {
                DockerState::report_socket_path(slot, Some(found.socket_path.clone()));
            }
            slot.lock().unwrap().client = Some(found.client.clone());
            Ok(found.client)
        }
        Err(failure) => {
            // Clear the persisted cache when re-discovery proved
            // it stale, or when it was malformed to begin with. A
            // probe that could not run keeps a well-formed cache.
            if failure.clear_cached_path || cached_valid.is_none() && cached.is_some() {
                DockerState::report_socket_path(slot, None);
            }
            Err(failure.message)
        }
    }
}

pub(crate) async fn docker_snapshot(
    connection: &Arc<SshConnection>,
    slot: &DockerSlot,
) -> Result<Box<DockerSnapshot>, String> {
    let client = ensure_docker(connection, slot).await?;
    let cached_info = {
        let state = slot.lock().unwrap();
        state
            .info_cache
            .as_ref()
            .filter(|(at, _)| at.elapsed() < Duration::from_secs(60))
            .map(|(_, info)| info.clone())
    };
    let result = async {
        match cached_info {
            Some(info) => {
                let containers = client.list_with_stats().await?;
                Ok::<_, DockerError>((info, containers))
            }
            None => {
                // Concurrent: one round-trip of latency, not two.
                let (info, containers) = tokio::join!(client.info(), client.list_with_stats());
                Ok((info?, containers?))
            }
        }
    }
    .await;
    if let Ok((info, _)) = &result {
        slot.lock().unwrap().info_cache = Some((Instant::now(), info.clone()));
    }
    match result {
        Ok((info, containers)) => Ok(Box::new(DockerSnapshot {
            engine: client
                .engine()
                .cloned()
                .unwrap_or_else(|| veyhost_docker::EngineVersion {
                    kind: veyhost_docker::EngineKind::Docker,
                    version: String::new(),
                    api_version: String::new(),
                    os: String::new(),
                    arch: String::new(),
                }),
            socket_path: client.socket_path().to_string(),
            info,
            containers,
        })),
        Err(e) => {
            // Daemon may have restarted or the socket moved;
            // re-verify (and if needed re-discover) on the next
            // refresh instead of failing forever on a stale client.
            DockerState::invalidate_client(slot);
            Err(e.user_message())
        }
    }
}

/// Images + volumes + networks with in-use marking from a fresh
/// container list (Stage F). Any failure fails the whole fetch:
/// a half-marked list would misstate what prune would delete.
pub(crate) async fn docker_resources(
    connection: &Arc<SshConnection>,
    slot: &DockerSlot,
) -> Result<Box<DockerResources>, String> {
    let client = ensure_docker(connection, slot).await?;
    let result = async {
        // Concurrent: four independent list calls were four
        // sequential SSH round-trips on every resources refresh.
        let (containers, images, volumes, networks) = tokio::join!(
            client.list_containers(),
            client.list_images(),
            client.list_volumes(),
            client.list_networks()
        );
        let containers = containers?;
        let mut images = images?;
        let mut volumes = volumes?;
        let mut networks = networks?;
        mark_image_usage(&mut images, &containers);
        mark_volume_usage(&mut volumes, &containers);
        mark_network_usage(&mut networks, &containers);
        Ok::<_, DockerError>(Box::new(DockerResources {
            images,
            volumes,
            networks,
        }))
    }
    .await;
    match result {
        Ok(resources) => Ok(resources),
        Err(e) => {
            DockerState::invalidate_client(slot);
            Err(e.user_message())
        }
    }
}

pub(crate) fn compose_results_summary(
    title: &str,
    results: &[veyhost_docker::ComposeActionResult],
) -> String {
    if results.is_empty() {
        return format!("{title}: nothing to do (no containers).");
    }
    let mut lines = vec![format!("{title}:")];
    for result in results {
        lines.push(format!(
            "{} {} — {}",
            if result.ok { "✓" } else { "✕" },
            result.container,
            result.message
        ));
    }
    lines.join("\n")
}

/// Execute one Stage F mutation; the returned message is the
/// exact report shown to the user (prune lists what the daemon
/// deleted, Compose lists every container's outcome).
pub(crate) async fn run_docker_resource_action(
    client: &DockerClient,
    action: DockerResourceAction,
) -> Result<String, String> {
    let fmt = crate::monitor::fmt_bytes;
    match action {
        DockerResourceAction::RemoveImage { reference, label } => {
            let deleted = client
                .remove_image(&reference)
                .await
                .map_err(|e| e.user_message())?;
            let mut parts = Vec::new();
            for entry in &deleted {
                if let Some(untagged) = &entry.untagged {
                    parts.push(format!("untagged {untagged}"));
                }
                if let Some(id) = &entry.deleted {
                    let short: String = id.chars().take(19).collect();
                    parts.push(format!("deleted {short}"));
                }
            }
            Ok(format!(
                "Removed image {label}: {}",
                if parts.is_empty() {
                    "done".into()
                } else {
                    parts.join(", ")
                }
            ))
        }
        DockerResourceAction::PruneImages { all_unused } => {
            let report = client
                .prune_images(all_unused)
                .await
                .map_err(|e| e.user_message())?;
            Ok(report.summary(fmt))
        }
        DockerResourceAction::CreateVolume { name, driver } => {
            let volume = client
                .create_volume(&name, &driver)
                .await
                .map_err(|e| e.user_message())?;
            Ok(format!(
                "Created volume {} ({}) at {}",
                volume.name, volume.driver, volume.mountpoint
            ))
        }
        DockerResourceAction::RemoveVolume { name } => {
            client
                .remove_volume(&name)
                .await
                .map_err(|e| e.user_message())?;
            Ok(format!("Removed volume {name} and its data"))
        }
        DockerResourceAction::PruneVolumes => {
            let report = client.prune_volumes().await.map_err(|e| e.user_message())?;
            Ok(report.summary(fmt))
        }
        DockerResourceAction::CreateNetwork {
            name,
            driver,
            internal,
            subnet,
        } => {
            let id = client
                .create_network(&name, &driver, internal, subnet.as_deref())
                .await
                .map_err(|e| e.user_message())?;
            let short: String = id.chars().take(12).collect();
            Ok(format!(
                "Created network {name} ({driver}{}) · {short}",
                if internal { ", internal" } else { "" }
            ))
        }
        DockerResourceAction::RemoveNetwork { id, name } => {
            client
                .remove_network(&id)
                .await
                .map_err(|e| e.user_message())?;
            Ok(format!("Removed network {name}"))
        }
        DockerResourceAction::PruneNetworks => {
            let report = client
                .prune_networks()
                .await
                .map_err(|e| e.user_message())?;
            Ok(report.summary(fmt))
        }
        DockerResourceAction::Compose {
            label,
            containers,
            action,
            project_networks,
        } => {
            let results = client.compose_action(&containers, action).await;
            let mut summary =
                compose_results_summary(&format!("{} {label}", action.label()), &results);
            if action == ComposeAction::Down {
                // Project networks go with down (compose semantics);
                // volumes never do. A network still in use by
                // something else is reported, not forced.
                for (id, name) in project_networks {
                    match client.remove_network(&id).await {
                        Ok(()) => summary.push_str(&format!("\n✓ network {name} — removed")),
                        Err(e) => summary
                            .push_str(&format!("\n✕ network {name} — kept: {}", e.user_message())),
                    }
                }
                summary.push_str("\nVolumes were kept.");
            }
            Ok(summary)
        }
    }
}

/// One container exec session: hijacked stream <-> terminal tab
/// events. Resize goes through the Engine API; close drops the
/// stream, which ends the exec on the daemon.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_container_exec(
    exec_session: u64,
    container_id: String,
    container_name: String,
    cols: u32,
    rows: u32,
    connection: Arc<SshConnection>,
    slot: DockerSlot,
    mut input_rx: mpsc::UnboundedReceiver<ExecInput>,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) {
    use futures::StreamExt as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let opened = async {
        let client = ensure_docker(&connection, &slot).await?;
        let (exec_id, stream) = client
            .exec_shell(&container_id, cols, rows)
            .await
            .map_err(|e| {
                format!(
                    "Could not open a shell in {container_name}: {}. The container may have no /bin/sh (distroless/scratch image) or may have stopped.",
                    e.user_message()
                )
            })?;
        Ok::<_, String>((client, exec_id, stream))
    }
    .await;
    let (client, exec_id, mut stream) = match opened {
        Ok(opened) => opened,
        Err(message) => {
            let _ = event_tx.unbounded_send(SessionEvent::Failed {
                id: exec_session,
                message,
            });
            return;
        }
    };
    let _ = event_tx.unbounded_send(SessionEvent::Connected { id: exec_session });
    let mut buf = [0u8; 8192];
    let reason = loop {
        tokio::select! {
            read = stream.read(&mut buf) => match read {
                Ok(0) | Err(_) => break Some(format!("Shell in {container_name} exited.")),
                Ok(n) => {
                    if event_tx
                        .unbounded_send(SessionEvent::Output {
                            id: exec_session,
                            bytes: buf[..n].to_vec(),
                        })
                        .is_err()
                    {
                        break None;
                    }
                }
            },
            input = input_rx.next() => match input {
                Some(ExecInput::Bytes(bytes)) => {
                    if stream.write_all(&bytes).await.is_err() {
                        break Some(format!("Shell in {container_name} exited."));
                    }
                    let _ = stream.flush().await;
                }
                Some(ExecInput::Resize(cols, rows)) => {
                    let client = client.clone();
                    let exec_id = exec_id.clone();
                    tokio::spawn(async move {
                        let _ = client.exec_resize(&exec_id, cols, rows).await;
                    });
                }
                Some(ExecInput::Close) | None => break None,
            },
        }
    };
    let _ = stream.shutdown().await;
    let _ = event_tx.unbounded_send(SessionEvent::Closed {
        id: exec_session,
        reason,
    });
}
