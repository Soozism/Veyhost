//! Integration tests against a faithful fake Engine API daemon:
//! version/info/list/stats/inspect/actions/logs/exec/events over
//! real HTTP framing (content-length, chunked, multiplexed log
//! frames, exec hijack), Stage F images/volumes/networks/prune/
//! pull/Compose over the same framing, then the same client
//! through a real SSH `direct-streamlocal` channel (in-process
//! russh server splicing to a Unix socket), including through a
//! jump host. The app is additionally verified against a real
//! Podman daemon over OpenSSH (docs/design.md, Stages E/F).
//!
//! Unix-only: the fake daemon listens on a Unix socket
//! (`tokio::net::UnixListener`), which does not exist on
//! Windows. The client code under test is platform-independent
//! and is exercised on Windows through the app itself.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use veyhost_docker::{
    BoxStream, ComposeAction, ContainerAction, ContainerState, DockerError, EngineKind, LogOptions,
    LogStreamKind, SocketCandidate, StreamFactory, discover, discover_cached,
    group_compose_projects, image_prune_preview, mark_image_usage, mark_network_usage,
    mark_volume_usage, network_prune_preview, volume_prune_preview,
};

#[derive(Clone)]
struct FakeContainer {
    id: String,
    name: String,
    image: String,
    image_id: String,
    state: String,
    labels: BTreeMap<String, String>,
    mounts: Vec<String>,
    networks: Vec<String>,
}

#[derive(Clone)]
struct FakeImage {
    id: String,
    tags: Vec<String>,
    size: u64,
}

#[derive(Clone)]
struct FakeState {
    containers: Vec<FakeContainer>,
    images: Vec<FakeImage>,
    volumes: Vec<String>,
    networks: Vec<(String, String, String)>, // id, name, driver
    /// "container-id:action" in order.
    actions: Vec<String>,
    /// "METHOD path?query" in order, for asserting request shape.
    requests: Vec<String>,
}

type SharedState = Arc<Mutex<FakeState>>;

fn compose_labels(project: &str, service: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("com.docker.compose.project".into(), project.into()),
        ("com.docker.compose.service".into(), service.into()),
        (
            "com.docker.compose.project.working_dir".into(),
            format!("/srv/{project}"),
        ),
        (
            "com.docker.compose.project.config_files".into(),
            format!("/srv/{project}/compose.yaml"),
        ),
    ])
}

fn initial_state() -> FakeState {
    let mut web_labels = compose_labels("shop", "web");
    web_labels.insert(
        "com.docker.compose.depends_on".into(),
        "db:service_started:false".into(),
    );
    FakeState {
        containers: vec![
            FakeContainer {
                id: "abc123".into(),
                name: "api".into(),
                image: "api:1".into(),
                image_id: "sha256:imgapi".into(),
                state: "running".into(),
                labels: BTreeMap::new(),
                mounts: vec!["api-data".into()],
                networks: vec!["bridge".into()],
            },
            FakeContainer {
                id: "def456".into(),
                name: "old".into(),
                image: "alpine:latest".into(),
                image_id: "sha256:imgalpine".into(),
                state: "exited".into(),
                labels: BTreeMap::new(),
                mounts: vec![],
                networks: vec!["bridge".into()],
            },
            FakeContainer {
                id: "shopweb".into(),
                name: "shop-web-1".into(),
                image: "shop-web:2".into(),
                image_id: "sha256:imgweb".into(),
                state: "running".into(),
                labels: web_labels,
                mounts: vec![],
                networks: vec!["shop_default".into()],
            },
            FakeContainer {
                id: "shopdb".into(),
                name: "shop-db-1".into(),
                image: "postgres:16".into(),
                image_id: "sha256:imgdb".into(),
                state: "exited".into(),
                labels: compose_labels("shop", "db"),
                mounts: vec!["shop_db-data".into()],
                networks: vec!["shop_default".into()],
            },
        ],
        images: vec![
            FakeImage {
                id: "sha256:imgapi".into(),
                tags: vec!["api:1".into()],
                size: 1000,
            },
            FakeImage {
                id: "sha256:imgalpine".into(),
                tags: vec!["alpine:latest".into()],
                size: 800,
            },
            FakeImage {
                id: "sha256:imgweb".into(),
                tags: vec!["shop-web:2".into()],
                size: 2000,
            },
            FakeImage {
                id: "sha256:imgdb".into(),
                tags: vec!["postgres:16".into()],
                size: 3000,
            },
            FakeImage {
                id: "sha256:imgdangling".into(),
                tags: vec!["<none>:<none>".into()],
                size: 500,
            },
            FakeImage {
                id: "sha256:imgold".into(),
                tags: vec!["old:1".into()],
                size: 300,
            },
        ],
        volumes: vec!["api-data".into(), "shop_db-data".into(), "scratch".into()],
        networks: vec![
            ("netbridge".into(), "bridge".into(), "bridge".into()),
            ("nethost".into(), "host".into(), "host".into()),
            ("netshop".into(), "shop_default".into(), "bridge".into()),
            ("netunused".into(), "unused-net".into(), "bridge".into()),
        ],
        actions: Vec::new(),
        requests: Vec::new(),
    }
}

fn json_response(status: u16, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn chunked_response(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.raw-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
            .to_vec();
    for frame in frames {
        out.extend_from_slice(format!("{:x}\r\n", frame.len()).as_bytes());
        out.extend_from_slice(frame);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn log_frame(kind: u8, text: &str) -> Vec<u8> {
    let mut bytes = vec![kind, 0, 0, 0];
    bytes.extend_from_slice(&(text.len() as u32).to_be_bytes());
    bytes.extend_from_slice(text.as_bytes());
    bytes
}

fn container_json(container: &FakeContainer) -> Value {
    let status = match container.state.as_str() {
        "running" => {
            if container.id == "abc123" {
                "Up 2 hours (healthy)"
            } else {
                "Up 2 hours"
            }
        }
        "paused" => "Up 2 hours (Paused)",
        _ => "Exited (0) 1 hour ago",
    };
    json!({
        "Id": container.id,
        "Names": [format!("/{}", container.name)],
        "Image": container.image,
        "ImageID": container.image_id,
        "Command": "serve",
        "Created": 1700000000,
        "State": container.state,
        "Status": status,
        "Ports": if container.id == "abc123" {
            json!([{"IP":"0.0.0.0","PrivatePort":8080,"PublicPort":18080,"Type":"tcp"}])
        } else {
            json!([])
        },
        "Labels": container.labels,
        "Mounts": container.mounts.iter().map(|name| json!({
            "Type": "volume", "Name": name,
            "Source": format!("/var/lib/docker/volumes/{name}/_data"),
            "Destination": "/data", "RW": true,
        })).collect::<Vec<_>>(),
        "NetworkSettings": {
            "Networks": container.networks.iter()
                .map(|name| (name.clone(), json!({})))
                .collect::<serde_json::Map<String, Value>>(),
        },
    })
}

fn volume_json(name: &str) -> Value {
    json!({
        "Name": name,
        "Driver": "local",
        "Mountpoint": format!("/var/lib/docker/volumes/{name}/_data"),
        "CreatedAt": "2026-01-01T00:00:00Z",
        "Scope": "local",
        "Labels": {},
        "Options": {},
    })
}

fn network_json(id: &str, name: &str, driver: &str, state: &FakeState) -> Value {
    let containers: serde_json::Map<String, Value> = state
        .containers
        .iter()
        .filter(|c| c.networks.iter().any(|n| n == name))
        .map(|c| {
            (
                c.id.clone(),
                json!({"Name": c.name, "IPv4Address": "172.20.0.2/16"}),
            )
        })
        .collect();
    json!({
        "Id": id,
        "Name": name,
        "Driver": driver,
        "Scope": "local",
        "Internal": false,
        "Attachable": true,
        "EnableIPv6": false,
        "Created": "2026-01-01T00:00:00Z",
        "Labels": if name == "shop_default" {
            json!({"com.docker.compose.project": "shop", "com.docker.compose.network": "default"})
        } else {
            json!({})
        },
        "IPAM": {"Config": [{"Subnet": "172.20.0.0/16", "Gateway": "172.20.0.1"}]},
        "Containers": containers,
    })
}

/// Serve one fake-daemon connection: one request, like the real
/// client opens one channel per request (exec hijack excepted).
async fn serve_fake<S>(mut stream: S, state: SharedState)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let raw_path = parts.next().unwrap_or_default().to_string();
    let content_length: usize = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < head_end + content_length {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let body: Value =
        serde_json::from_slice(&buf[head_end..head_end + content_length]).unwrap_or(Value::Null);
    // Strip the /vX.YZ version prefix the client negotiates.
    let path = if raw_path.starts_with("/v") {
        raw_path
            .splitn(3, '/')
            .nth(2)
            .map(|rest| format!("/{rest}"))
            .unwrap_or(raw_path.clone())
    } else {
        raw_path.clone()
    };
    let (route, query) = match path.split_once('?') {
        Some((route, query)) => (route.to_string(), query.to_string()),
        None => (path.clone(), String::new()),
    };
    state
        .lock()
        .unwrap()
        .requests
        .push(format!("{method} {path}"));

    let response: Vec<u8> = {
        let mut state = state.lock().unwrap();
        route_request(&method, &route, &query, &body, &mut state)
    };
    // Exec hijack is handled inside route_request via a marker:
    // it cannot write to the stream from there, so the start
    // route returns the greeting and we echo one input line.
    if route == "/exec/exec42/start" {
        let _ = stream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\nfake-shell$ ")
            .await;
        let mut input = [0u8; 1024];
        if let Ok(n) = stream.read(&mut input).await
            && n > 0
        {
            let text = String::from_utf8_lossy(&input[..n]).into_owned();
            let _ = stream
                .write_all(format!("ran: {}\r\nfake-shell$ ", text.trim()).as_bytes())
                .await;
        }
        return;
    }
    let _ = stream.write_all(&response).await;
    let _ = stream.flush().await;
}

fn route_request(
    method: &str,
    route: &str,
    query: &str,
    body: &Value,
    state: &mut FakeState,
) -> Vec<u8> {
    let segments: Vec<&str> = route.trim_start_matches('/').split('/').collect();
    match (method, segments.as_slice()) {
        ("GET", ["version"]) => json_response(
            200,
            r#"{"Version":"27.0.3","ApiVersion":"1.46","Os":"linux","Arch":"amd64","Platform":{"Name":"Docker Engine - Community"}}"#,
        ),
        ("GET", ["info"]) => json_response(
            200,
            &json!({
                "Containers": state.containers.len(),
                "ContainersRunning": state.containers.iter().filter(|c| c.state == "running").count(),
                "ContainersPaused": 0,
                "ContainersStopped": state.containers.iter().filter(|c| c.state != "running").count(),
                "Images": state.images.len(),
                "ServerVersion": "27.0.3",
                "OperatingSystem": "Ubuntu 24.04",
                "Architecture": "x86_64",
                "NCPU": 4,
                "MemTotal": 8000000000u64,
                "Driver": "overlay2",
                "Name": "fakehost",
            })
            .to_string(),
        ),
        ("GET", ["containers", "json"]) => json_response(
            200,
            &Value::Array(state.containers.iter().map(container_json).collect()).to_string(),
        ),
        ("GET", ["containers", id, "stats"]) => {
            let _ = id;
            json_response(
                200,
                r#"{"cpu_stats":{"cpu_usage":{"total_usage":300},"system_cpu_usage":2000,"online_cpus":4},"precpu_stats":{"cpu_usage":{"total_usage":100},"system_cpu_usage":1000},"memory_stats":{"usage":600,"limit":1000,"stats":{"inactive_file":100}},"networks":{"eth0":{"rx_bytes":10,"tx_bytes":20}},"pids_stats":{"current":7}}"#,
            )
        }
        ("GET", ["containers", "abc123", "json"]) => json_response(
            200,
            r#"{"Id":"abc123","Name":"/api","Image":"sha256:imgapi","State":{"Status":"running","Running":true,"StartedAt":"2026-01-01T01:00:00Z","Health":{"Status":"healthy","FailingStreak":0,"Log":[]}},"Config":{"Image":"api:1","Env":["APP_SECRET=shh","PLAIN=visible"],"Labels":{}},"HostConfig":{"RestartPolicy":{"Name":"unless-stopped"},"NetworkMode":"bridge"},"Mounts":[{"Type":"volume","Name":"api-data","Source":"/var/lib/docker/volumes/api-data/_data","Destination":"/data","RW":true}],"NetworkSettings":{"Networks":{"bridge":{"IPAddress":"172.17.0.2","Gateway":"172.17.0.1"}},"Ports":{"8080/tcp":[{"HostIp":"0.0.0.0","HostPort":"18080"}]}}}"#,
        ),
        ("GET", ["containers", id, "logs"]) => {
            let name = state
                .containers
                .iter()
                .find(|c| c.id == *id)
                .map(|c| c.name.clone())
                .unwrap_or_else(|| id.to_string());
            chunked_response(&[
                log_frame(1, &format!("2026-01-01T01:00:01Z hello from {name}\n")),
                log_frame(2, &format!("2026-01-01T01:00:02Z a warning from {name}\n")),
                log_frame(1, &format!("2026-01-01T01:00:03Z ready {name}\n")),
            ])
        }
        ("POST", ["containers", id, "exec"]) => {
            let _ = id;
            json_response(201, r#"{"Id":"exec42"}"#)
        }
        ("POST", ["exec", "exec42", "start"]) => Vec::new(), // hijack, see serve_fake
        ("POST", ["exec", "exec42", "resize"]) => json_response(200, "{}"),
        ("GET", ["events"]) => chunked_response(&[
            br#"{"Type":"container","Action":"start","Actor":{"ID":"abc123","Attributes":{"name":"api"}}}"#.to_vec(),
            b"\n".to_vec(),
        ]),
        ("POST", ["containers", id, action]) => {
            let action = action.to_string();
            state.actions.push(format!("{id}:{action}"));
            if let Some(container) = state.containers.iter_mut().find(|c| c.id == *id) {
                container.state = match action.as_str() {
                    "start" | "restart" | "unpause" => "running".into(),
                    "pause" => "paused".into(),
                    _ => "exited".into(),
                };
            }
            json_response(204, "")
        }
        ("DELETE", ["containers", id]) => {
            state.actions.push(format!("{id}:remove"));
            state.containers.retain(|c| c.id != *id);
            json_response(204, "")
        }

        // ----- images (Stage F) -----
        ("GET", ["images", "json"]) => json_response(
            200,
            &Value::Array(
                state
                    .images
                    .iter()
                    .map(|image| {
                        json!({
                            "Id": image.id,
                            "RepoTags": image.tags,
                            "RepoDigests": [],
                            "Created": 1700000000,
                            "Size": image.size,
                            "VirtualSize": image.size,
                            "Labels": {},
                            "Containers": -1,
                        })
                    })
                    .collect(),
            )
            .to_string(),
        ),
        ("GET", ["images", id, "json"]) => {
            let id = &percent_decode(id);
            let image = state
                .images
                .iter()
                .find(|image| &image.id == id || image.tags.iter().any(|t| t == id));
            match image {
                Some(image) => json_response(
                    200,
                    &json!({
                        "Id": image.id,
                        "RepoTags": image.tags,
                        "RepoDigests": [],
                        "Created": "2026-01-01T00:00:00Z",
                        "Architecture": "amd64",
                        "Os": "linux",
                        "Size": image.size,
                        "VirtualSize": image.size,
                        "Config": {
                            "User": "app",
                            "WorkingDir": "/srv",
                            "Entrypoint": ["/bin/app"],
                            "Cmd": ["serve"],
                            "Env": ["PATH=/usr/bin", "APP_SECRET=shh"],
                            "ExposedPorts": {"8080/tcp": {}},
                            "Volumes": {"/data": {}},
                            "Labels": {"team": "core"},
                        },
                        "RootFS": {"Type": "layers", "Layers": ["sha256:l1", "sha256:l2"]},
                    })
                    .to_string(),
                ),
                None => json_response(404, r#"{"message":"No such image"}"#),
            }
        }
        ("POST", ["images", "create"]) => {
            // Pull: NDJSON progress in a chunked 200 stream;
            // failures arrive as an error line, like the daemon.
            if query.contains("missing") {
                chunked_response(&[
                    br#"{"status":"Pulling from library/missing"}"#.to_vec(),
                    b"\n".to_vec(),
                    br#"{"errorDetail":{"message":"manifest unknown"},"error":"manifest unknown"}"#.to_vec(),
                    b"\n".to_vec(),
                ])
            } else {
                chunked_response(&[
                    br#"{"status":"Pulling from library/app","id":"latest"}"#.to_vec(),
                    b"\n".to_vec(),
                    br#"{"status":"Pulling fs layer","id":"layer1"}"#.to_vec(),
                    b"\n".to_vec(),
                    br#"{"status":"Downloading","id":"layer1","progressDetail":{"current":50,"total":200}}"#.to_vec(),
                    b"\n".to_vec(),
                    br#"{"status":"Downloading","id":"layer1","progressDetail":{"current":200,"total":200}}"#.to_vec(),
                    b"\n".to_vec(),
                    br#"{"status":"Pull complete","id":"layer1"}"#.to_vec(),
                    b"\n".to_vec(),
                    br#"{"status":"Status: Downloaded newer image"}"#.to_vec(),
                    b"\n".to_vec(),
                ])
            }
        }
        ("DELETE", ["images", reference]) => {
            let reference = percent_decode(reference);
            let in_use = state.containers.iter().any(|c| {
                c.image_id == reference || c.image == reference
            });
            if in_use {
                return json_response(
                    409,
                    &json!({"message": format!("conflict: unable to remove repository reference \"{reference}\" (must force) - container is using its referenced image")}).to_string(),
                );
            }
            let position = state
                .images
                .iter()
                .position(|image| image.id == reference || image.tags.contains(&reference));
            match position {
                Some(index) => {
                    let image = state.images[index].clone();
                    if image.tags.len() > 1 && image.tags.contains(&reference) {
                        state.images[index].tags.retain(|t| t != &reference);
                        json_response(
                            200,
                            &json!([{"Untagged": reference}]).to_string(),
                        )
                    } else {
                        state.images.remove(index);
                        json_response(
                            200,
                            &json!([{"Untagged": reference}, {"Deleted": image.id}]).to_string(),
                        )
                    }
                }
                None => json_response(404, r#"{"message":"No such image"}"#),
            }
        }
        ("POST", ["images", "prune"]) => {
            let all_unused = query.contains("dangling") && query.contains("false");
            let used_ids: Vec<String> = state
                .containers
                .iter()
                .map(|c| c.image_id.clone())
                .collect();
            let mut deleted = Vec::new();
            let mut reclaimed = 0u64;
            state.images.retain(|image| {
                let dangling = image
                    .tags
                    .iter()
                    .all(|t| t.is_empty() || t == "<none>:<none>");
                let prune = !used_ids.contains(&image.id) && (all_unused || dangling);
                if prune {
                    deleted.push(json!({"Deleted": image.id}));
                    reclaimed += image.size;
                }
                !prune
            });
            json_response(
                200,
                &json!({"ImagesDeleted": deleted, "SpaceReclaimed": reclaimed}).to_string(),
            )
        }

        // ----- volumes (Stage F) -----
        ("GET", ["volumes"]) => json_response(
            200,
            &json!({
                "Volumes": state.volumes.iter().map(|name| volume_json(name)).collect::<Vec<_>>(),
                "Warnings": null,
            })
            .to_string(),
        ),
        ("POST", ["volumes", "create"]) => {
            let name = body
                .get("Name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if !state.volumes.contains(&name) {
                state.volumes.push(name.clone());
            }
            json_response(201, &volume_json(&name).to_string())
        }
        ("GET", ["volumes", name]) => {
            if state.volumes.iter().any(|v| v == name) {
                json_response(200, &volume_json(name).to_string())
            } else {
                json_response(404, r#"{"message":"No such volume"}"#)
            }
        }
        ("DELETE", ["volumes", name]) => {
            if state
                .containers
                .iter()
                .any(|c| c.mounts.iter().any(|m| m == name))
            {
                json_response(
                    409,
                    &json!({"message": format!("remove {name}: volume is in use")}).to_string(),
                )
            } else if state.volumes.iter().any(|v| v == name) {
                state.volumes.retain(|v| v != name);
                json_response(204, "")
            } else {
                json_response(404, r#"{"message":"No such volume"}"#)
            }
        }
        ("POST", ["volumes", "prune"]) => {
            let used: Vec<String> = state
                .containers
                .iter()
                .flat_map(|c| c.mounts.clone())
                .collect();
            let mut deleted = Vec::new();
            state.volumes.retain(|name| {
                let prune = !used.contains(name);
                if prune {
                    deleted.push(name.clone());
                }
                !prune
            });
            json_response(
                200,
                &json!({"VolumesDeleted": deleted, "SpaceReclaimed": 4096}).to_string(),
            )
        }

        // ----- networks (Stage F) -----
        ("GET", ["networks"]) => json_response(
            200,
            &Value::Array(
                state
                    .networks
                    .iter()
                    .map(|(id, name, driver)| network_json(id, name, driver, state))
                    .collect(),
            )
            .to_string(),
        ),
        ("POST", ["networks", "create"]) => {
            let name = body
                .get("Name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let driver = body
                .get("Driver")
                .and_then(Value::as_str)
                .unwrap_or("bridge")
                .to_string();
            let id = format!("net-{name}");
            state.networks.push((id.clone(), name, driver));
            json_response(201, &json!({"Id": id, "Warning": ""}).to_string())
        }
        ("GET", ["networks", id]) => {
            match state
                .networks
                .iter()
                .find(|(net_id, name, _)| net_id == id || name == id)
                .cloned()
            {
                Some((net_id, name, driver)) => {
                    json_response(200, &network_json(&net_id, &name, &driver, state).to_string())
                }
                None => json_response(404, r#"{"message":"No such network"}"#),
            }
        }
        ("DELETE", ["networks", id]) => {
            let found = state
                .networks
                .iter()
                .find(|(net_id, name, _)| net_id == id || name == id)
                .cloned();
            match found {
                Some((_, name, _)) if matches!(name.as_str(), "bridge" | "host" | "none") => {
                    json_response(
                        403,
                        &json!({"message": format!("{name} is a pre-defined network and cannot be removed")}).to_string(),
                    )
                }
                Some((net_id, name, _))
                    if state
                        .containers
                        .iter()
                        .any(|c| c.networks.iter().any(|n| n == &name)) =>
                {
                    let _ = net_id;
                    json_response(
                        409,
                        &json!({"message": format!("network {name} has active endpoints")}).to_string(),
                    )
                }
                Some((net_id, _, _)) => {
                    state.networks.retain(|(existing, _, _)| existing != &net_id);
                    json_response(204, "")
                }
                None => json_response(404, r#"{"message":"No such network"}"#),
            }
        }
        ("POST", ["networks", "prune"]) => {
            let used: Vec<String> = state
                .containers
                .iter()
                .flat_map(|c| c.networks.clone())
                .collect();
            let mut deleted = Vec::new();
            state.networks.retain(|(_, name, _)| {
                let prune = !used.contains(name)
                    && !matches!(name.as_str(), "bridge" | "host" | "none");
                if prune {
                    deleted.push(name.clone());
                }
                !prune
            });
            json_response(
                200,
                &json!({"NetworksDeleted": deleted}).to_string(),
            )
        }

        _ => json_response(404, r#"{"message":"No such container: nope"}"#),
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(byte) = u8::from_str_radix(&value[i + 1..i + 3], 16)
        {
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn start_fake_tcp() -> (u16, SharedState) {
    let state = Arc::new(Mutex::new(initial_state()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = state.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve_fake(stream, serve_state.clone()));
        }
    });
    (port, state)
}

fn tcp_factory(port: u16) -> Arc<dyn StreamFactory> {
    Arc::new(move || {
        Box::pin(async move {
            let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .map_err(|e| DockerError::Transport(e.to_string()))?;
            Ok(Box::pin(stream) as BoxStream)
        }) as Pin<Box<dyn Future<Output = Result<BoxStream, DockerError>> + Send>>
    })
}

async fn fake_client() -> (veyhost_docker::DockerClient, SharedState) {
    let (port, state) = start_fake_tcp().await;
    let candidates = vec![SocketCandidate {
        path: "/var/run/docker.sock".into(),
        accessible: true,
    }];
    let client = discover(&candidates, |_| tcp_factory(port)).await.unwrap();
    (client, state)
}

#[tokio::test]
async fn fake_daemon_full_container_workflow() {
    let (client, state) = fake_client().await;
    assert_eq!(client.engine().unwrap().kind, EngineKind::Docker);
    assert_eq!(client.engine().unwrap().api_version, "1.46");

    let info = client.info().await.unwrap();
    assert_eq!(info.running, 2);
    assert_eq!(info.images, 6);

    let containers = client.list_with_stats().await.unwrap();
    assert_eq!(containers.len(), 4);
    let api = containers.iter().find(|c| c.name == "api").unwrap();
    assert_eq!(api.state, ContainerState::Running);
    assert_eq!(api.stats.unwrap().cpu_percent, Some(80.0));
    assert_eq!(api.mount_names, vec!["api-data".to_string()]);
    assert_eq!(api.network_names, vec!["bridge".to_string()]);

    let inspect = client.inspect("abc123").await.unwrap();
    assert!(inspect.env[0].masked);
    assert_eq!(inspect.env[0].display_value(false), "••••••••");

    // Logs: demuxed, timestamped, stderr separated.
    let mut logs = client
        .logs(
            "abc123",
            LogOptions {
                follow: false,
                tail: 200,
                timestamps: true,
            },
        )
        .await
        .unwrap();
    let mut lines = Vec::new();
    while let Some(line) = logs.next_line().await {
        lines.push(line);
    }
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0].stream, LogStreamKind::Stdout);
    assert!(lines[0].text.contains("hello from api"));
    assert_eq!(lines[1].stream, LogStreamKind::Stderr);

    // Exec hijack round-trip.
    let (exec_id, mut stream) = client.exec_shell("abc123", 100, 30).await.unwrap();
    assert_eq!(exec_id, "exec42");
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("fake-shell$"));
    stream.write_all(b"whoami\n").await.unwrap();
    let n = stream.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("ran: whoami"));
    client.exec_resize(&exec_id, 120, 40).await.unwrap();
    drop(stream);

    // Events.
    let mut events = client.events().await.unwrap();
    let event = events.next_event().await.unwrap();
    assert_eq!(event.label(), "container start · api");

    // Actions mutate daemon state; list reflects it.
    client
        .action("abc123", ContainerAction::Stop)
        .await
        .unwrap();
    let containers = client.list_containers().await.unwrap();
    let api = containers.iter().find(|c| c.name == "api").unwrap();
    assert_eq!(api.state, ContainerState::Exited);
    client
        .action("abc123", ContainerAction::Start)
        .await
        .unwrap();
    client
        .action("abc123", ContainerAction::Remove { force: true })
        .await
        .unwrap();
    assert_eq!(
        state.lock().unwrap().actions,
        vec!["abc123:stop", "abc123:start", "abc123:remove"]
    );

    // Daemon error message surfaces honestly.
    let error = client.inspect("nope").await.unwrap_err();
    assert!(error.is_not_found());
    assert!(error.user_message().contains("No such container"));
}

#[tokio::test]
async fn fake_daemon_images_volumes_networks_prune() {
    let (client, state) = fake_client().await;
    let containers = client.list_containers().await.unwrap();

    // Images: list, dangling, in-use marking, inspect masking.
    let mut images = client.list_images().await.unwrap();
    assert_eq!(images.len(), 6);
    mark_image_usage(&mut images, &containers);
    let api_image = images.iter().find(|i| i.display_name() == "api:1").unwrap();
    assert_eq!(api_image.in_use_by, vec!["api".to_string()]);
    let dangling: Vec<_> = images.iter().filter(|i| i.dangling()).collect();
    assert_eq!(dangling.len(), 1);
    assert_eq!(dangling[0].size, 500);
    let inspect = client.inspect_image("sha256:imgapi").await.unwrap();
    assert_eq!(inspect.layers.len(), 2);
    assert!(
        inspect
            .env
            .iter()
            .any(|e| e.key == "APP_SECRET" && e.masked)
    );

    // Pull with progress; failure line inside a 200 stream errors.
    let mut progress = Vec::new();
    client
        .pull_image_to_completion("app:2", |line| progress.push(line))
        .await
        .unwrap();
    assert!(progress.iter().any(|p| p.percent() == Some(25.0)));
    assert!(progress.iter().any(|p| p.status.contains("Downloaded")));
    assert!(
        state
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|r| r == "POST /images/create?fromImage=app&tag=2")
    );
    let error = client
        .pull_image_to_completion("missing:latest", |_| {})
        .await
        .unwrap_err();
    assert!(error.user_message().contains("manifest unknown"));

    // In-use protection: the daemon refuses, message surfaces.
    let error = client.remove_image("api:1").await.unwrap_err();
    assert!(error.user_message().contains("must force"));
    // Removing an unused tagged image untags and deletes.
    let deleted = client.remove_image("old:1").await.unwrap();
    assert_eq!(deleted[0].untagged.as_deref(), Some("old:1"));
    assert_eq!(deleted[1].deleted.as_deref(), Some("sha256:imgold"));

    // Prune preview (dangling) matches exactly what prune removes.
    let mut images = client.list_images().await.unwrap();
    mark_image_usage(&mut images, &containers);
    let preview = image_prune_preview(&images, false);
    assert_eq!(preview.items.len(), 1);
    assert_eq!(preview.reclaimable_bytes, Some(500));
    let report = client.prune_images(false).await.unwrap();
    assert_eq!(report.deleted, vec!["sha256:imgdangling".to_string()]);
    assert_eq!(report.space_reclaimed, 500);
    // All-unused preview now: only in-use images remain, so empty.
    let mut images = client.list_images().await.unwrap();
    mark_image_usage(&mut images, &containers);
    assert!(image_prune_preview(&images, true).items.is_empty());

    // Volumes: list/usage/inspect/create/remove/prune.
    let mut volumes = client.list_volumes().await.unwrap();
    mark_volume_usage(&mut volumes, &containers);
    let api_data = volumes.iter().find(|v| v.name == "api-data").unwrap();
    assert_eq!(api_data.in_use_by, vec!["api".to_string()]);
    let inspected = client.inspect_volume("api-data").await.unwrap();
    assert_eq!(inspected.driver, "local");
    assert!(inspected.mountpoint.contains("api-data"));
    let created = client.create_volume("backups", "local").await.unwrap();
    assert_eq!(created.name, "backups");
    let error = client.remove_volume("api-data").await.unwrap_err();
    assert!(error.user_message().contains("volume is in use"));
    client.remove_volume("backups").await.unwrap();
    let mut volumes = client.list_volumes().await.unwrap();
    mark_volume_usage(&mut volumes, &containers);
    let preview = volume_prune_preview(&volumes);
    assert_eq!(
        preview
            .items
            .iter()
            .map(|i| i.name.as_str())
            .collect::<Vec<_>>(),
        vec!["scratch"]
    );
    let report = client.prune_volumes().await.unwrap();
    assert_eq!(report.deleted, vec!["scratch".to_string()]);
    assert_eq!(report.space_reclaimed, 4096);
    assert!(
        state
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|r| r.starts_with("POST /volumes/prune?filters=") && r.contains("all"))
    );

    // Networks: list/usage/inspect/create/remove/prune.
    let mut networks = client.list_networks().await.unwrap();
    mark_network_usage(&mut networks, &containers);
    let shop = networks.iter().find(|n| n.name == "shop_default").unwrap();
    assert_eq!(shop.in_use_by.len(), 2);
    assert_eq!(shop.ipam[0].0, "172.20.0.0/16");
    assert_eq!(shop.containers.len(), 2);
    assert!(
        networks
            .iter()
            .find(|n| n.name == "bridge")
            .unwrap()
            .predefined()
    );
    let inspected = client.inspect_network("netshop").await.unwrap();
    assert_eq!(inspected.name, "shop_default");
    let id = client
        .create_network("metrics", "bridge", true, Some("172.30.0.0/16"))
        .await
        .unwrap();
    assert_eq!(id, "net-metrics");
    let error = client.remove_network("netbridge").await.unwrap_err();
    assert!(error.user_message().contains("pre-defined"));
    let error = client.remove_network("netshop").await.unwrap_err();
    assert!(error.user_message().contains("active endpoints"));
    client.remove_network("net-metrics").await.unwrap();
    let mut networks = client.list_networks().await.unwrap();
    mark_network_usage(&mut networks, &containers);
    let preview = network_prune_preview(&networks);
    assert_eq!(
        preview
            .items
            .iter()
            .map(|i| i.name.as_str())
            .collect::<Vec<_>>(),
        vec!["unused-net"]
    );
    let report = client.prune_networks().await.unwrap();
    assert_eq!(report.deleted, vec!["unused-net".to_string()]);
}

#[tokio::test]
async fn fake_daemon_compose_project_lifecycle() {
    let (client, state) = fake_client().await;
    let containers = client.list_containers().await.unwrap();
    let projects = group_compose_projects(&containers);
    assert_eq!(projects.len(), 1);
    let shop = &projects[0];
    assert_eq!(shop.name, "shop");
    assert_eq!(shop.services.len(), 2);
    assert_eq!(shop.running(), 1);
    assert_eq!(shop.total(), 2);
    assert_eq!(shop.working_dir.as_deref(), Some("/srv/shop"));
    let shop_containers: Vec<_> = shop.containers().into_iter().cloned().collect();

    // Aggregated logs: interleaved with service prefixes.
    let mut reader = client
        .compose_logs(
            &[
                ("shopweb".into(), "web".into()),
                ("shopdb".into(), "db".into()),
            ],
            LogOptions {
                follow: false,
                tail: 200,
                timestamps: false,
            },
        )
        .await;
    let mut lines = Vec::new();
    while let Some(line) = reader.next_line().await {
        lines.push(line);
    }
    assert_eq!(lines.len(), 6);
    assert!(
        lines
            .iter()
            .any(|l| l.prefix == "web" && l.line.text.contains("shop-web-1"))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.prefix == "db" && l.line.text.contains("shop-db-1"))
    );

    // Up: starts the stopped db (dependency), web already running.
    let results = client
        .compose_action(&shop_containers, ComposeAction::Up)
        .await;
    assert!(results.iter().all(|r| r.ok), "{results:?}");
    assert_eq!(state.lock().unwrap().actions, vec!["shopdb:start"]);
    let containers = client.list_containers().await.unwrap();
    let projects = group_compose_projects(&containers);
    assert_eq!(projects[0].running(), 2);

    // Restart per service.
    let web = projects[0].service("web").unwrap().containers.clone();
    let results = client.compose_action(&web, ComposeAction::Restart).await;
    assert!(results.iter().all(|r| r.ok));
    assert_eq!(
        state.lock().unwrap().actions,
        vec!["shopdb:start", "shopweb:restart"]
    );

    // Pull per project: each distinct image once, with progress.
    let shop_containers: Vec<_> = projects[0].containers().into_iter().cloned().collect();
    let mut pulled = Vec::new();
    let results = client
        .compose_pull(&shop_containers, |image, _| pulled.push(image))
        .await;
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|r| r.ok));
    assert!(pulled.iter().any(|image| image == "postgres:16"));

    // Down: reverse dependency order, containers removed, then
    // the project network can be removed; volumes stay.
    let results = client
        .compose_action(&shop_containers, ComposeAction::Down)
        .await;
    assert!(results.iter().all(|r| r.ok), "{results:?}");
    let actions = state.lock().unwrap().actions.clone();
    assert_eq!(
        actions[actions.len() - 2..],
        ["shopweb:remove", "shopdb:remove"]
    );
    client.remove_network("netshop").await.unwrap();
    let containers = client.list_containers().await.unwrap();
    assert!(group_compose_projects(&containers).is_empty());
    let volumes = client.list_volumes().await.unwrap();
    assert!(volumes.iter().any(|v| v.name == "shop_db-data"));
}

#[tokio::test]
async fn discovery_classifies_missing_and_denied() {
    let missing = discover(&[], |_| tcp_factory(1)).await.unwrap_err();
    assert!(matches!(missing, DockerError::NotInstalled));
    let denied = discover(
        &[SocketCandidate {
            path: "/var/run/docker.sock".into(),
            accessible: false,
        }],
        |_| tcp_factory(1),
    )
    .await
    .unwrap_err();
    assert!(matches!(denied, DockerError::PermissionDenied { .. }));
    // Accessible per probe but nothing answers: forwarding refused.
    let refused = discover(
        &[SocketCandidate {
            path: "/var/run/docker.sock".into(),
            accessible: true,
        }],
        |_| tcp_factory(1),
    )
    .await
    .unwrap_err();
    assert!(matches!(refused, DockerError::ForwardingRefused { .. }));
}

// ---------- cached discovery (issue #120) ----------

use std::sync::atomic::{AtomicUsize, Ordering};

fn candidate(path: &str) -> SocketCandidate {
    SocketCandidate {
        path: path.into(),
        accessible: true,
    }
}

#[tokio::test]
async fn cached_socket_answers_without_probing() {
    // The reconnect fast path: one /version to the remembered
    // socket, the exec-channel probe never runs.
    let (port, _state) = start_fake_tcp().await;
    let probes = Arc::new(AtomicUsize::new(0));
    let probe_count = probes.clone();
    let found = discover_cached(
        Some("/var/run/docker.sock"),
        Duration::from_secs(5),
        |_| tcp_factory(port),
        || async move {
            probe_count.fetch_add(1, Ordering::SeqCst);
            Ok(vec![candidate("/run/podman/podman.sock")])
        },
    )
    .await
    .unwrap();
    assert!(found.from_cache);
    assert_eq!(found.socket_path, "/var/run/docker.sock");
    assert_eq!(found.client.socket_path(), "/var/run/docker.sock");
    // Engine identity is still read fresh from /version.
    assert_eq!(found.client.engine().unwrap().api_version, "1.46");
    assert_eq!(probes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn stale_cached_socket_falls_back_to_probe_and_recaches() {
    // Socket moved (rootless -> system): cached path refuses, the
    // probe runs once and the new path is what gets persisted.
    let (port, _state) = start_fake_tcp().await;
    let probes = Arc::new(AtomicUsize::new(0));
    let probe_count = probes.clone();
    let found = discover_cached(
        Some("/run/user/1000/docker.sock"),
        Duration::from_secs(5),
        |path| {
            if path == "/var/run/docker.sock" {
                tcp_factory(port)
            } else {
                tcp_factory(1) // nothing listening: refused
            }
        },
        || async move {
            probe_count.fetch_add(1, Ordering::SeqCst);
            Ok(vec![candidate("/var/run/docker.sock")])
        },
    )
    .await
    .unwrap();
    assert!(!found.from_cache);
    assert_eq!(found.socket_path, "/var/run/docker.sock");
    assert_eq!(probes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn no_cache_probes_and_nothing_answering_clears_cache() {
    let (port, _state) = start_fake_tcp().await;
    // First ever connect: no cache, probe finds the socket.
    let found = discover_cached(
        None,
        Duration::from_secs(5),
        |_| tcp_factory(port),
        || async { Ok(vec![candidate("/var/run/docker.sock")]) },
    )
    .await
    .unwrap();
    assert!(!found.from_cache);
    assert_eq!(found.socket_path, "/var/run/docker.sock");

    // Daemon uninstalled since caching: probe runs, finds no
    // socket, and the stale cache must be cleared.
    let failure = discover_cached(
        Some("/var/run/docker.sock"),
        Duration::from_secs(5),
        |_| tcp_factory(1),
        || async { Ok(Vec::new()) },
    )
    .await
    .unwrap_err();
    assert!(failure.clear_cached_path);
    assert!(!failure.message.is_empty());
}

#[tokio::test]
async fn probe_failure_keeps_the_cache() {
    // The probe itself could not run (SSH hiccup): that says
    // nothing about the socket, so the cache survives for the
    // next reconnect instead of being thrown away.
    let failure = discover_cached(
        Some("/var/run/docker.sock"),
        Duration::from_secs(5),
        |_| tcp_factory(1),
        || async { Err("Could not probe for a Docker socket on this server.".to_string()) },
    )
    .await
    .unwrap_err();
    assert!(!failure.clear_cached_path);
    assert!(failure.message.contains("Could not probe"));
}

#[tokio::test]
async fn hanging_cached_socket_times_out_into_rediscovery() {
    // A socket that accepts but never answers must not stall the
    // reconnect for a full request timeout.
    let (port, _state) = start_fake_tcp().await;
    let hang = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_port = hang.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = hang.accept().await {
            held.push(stream); // accept, never answer
        }
    });
    let started = std::time::Instant::now();
    let found = discover_cached(
        Some("/var/run/docker.sock"),
        Duration::from_millis(150),
        |path| {
            if path == "/run/podman/podman.sock" {
                tcp_factory(port)
            } else {
                tcp_factory(hang_port)
            }
        },
        || async { Ok(vec![candidate("/run/podman/podman.sock")]) },
    )
    .await
    .unwrap();
    assert!(!found.from_cache);
    assert_eq!(found.socket_path, "/run/podman/podman.sock");
    assert!(started.elapsed() < Duration::from_secs(5));
}

// ---------- through real SSH streamlocal (and a jump host) ----------

use russh::Channel;
use russh::server::{Auth, Config as ServerConfig, Handler as ServerHandler, Msg, Session};
use ssh_key::PrivateKey;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use veyhost_ssh::{ConnectParams, SshAuth, SshConnection, TrustAllKeys};
use zeroize::Zeroizing;

/// SSH server that forwards direct-streamlocal to the fake daemon's
/// Unix socket (only the Docker path) and direct-tcpip like a jump
/// host. Password auth: deploy / correct-horse-battery.
struct ForwardingServer {
    docker_socket: std::path::PathBuf,
}

impl ServerHandler for ForwardingServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "deploy" && password == "correct-horse-battery" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        channel: Channel<Msg>,
        socket_path: &str,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if socket_path != "/var/run/docker.sock" {
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        }
        match tokio::net::UnixStream::connect(&self.docker_socket).await {
            Ok(mut unix) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut unix).await;
                });
            }
            Err(_) => {
                reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            }
        }
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let target = format!("{host_to_connect}:{port_to_connect}");
        match tokio::net::TcpStream::connect(&target).await {
            Ok(mut tcp) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
                });
            }
            Err(_) => {
                reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            }
        }
        Ok(())
    }
}

async fn start_ssh_server(docker_socket: std::path::PathBuf, seed: u8) -> u16 {
    let host_key = PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[seed; 32])),
        "host",
    )
    .unwrap();
    let mut config = ServerConfig::default();
    config.keys.push(host_key);
    config.auth_rejection_time = Duration::from_millis(10);
    config.auth_rejection_time_initial = Some(Duration::from_millis(10));
    let config = Arc::new(config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let config = config.clone();
            let handler = ForwardingServer {
                docker_socket: docker_socket.clone(),
            };
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    port
}

fn ssh_params(port: u16) -> ConnectParams {
    ConnectParams {
        hostname: "127.0.0.1".into(),
        port,
        username: "deploy".into(),
        auth: SshAuth::Password(Zeroizing::new("correct-horse-battery".into())),
        previously_trusted: None,
        keepalive_secs: Some(30),
        connect_timeout: Duration::from_secs(5),
        auth_timeout: Duration::from_secs(10),
    }
}

fn ssh_factory(connection: Arc<SshConnection>) -> Arc<dyn StreamFactory> {
    Arc::new(move || {
        let connection = connection.clone();
        Box::pin(async move {
            let stream = connection
                .open_streamlocal("/var/run/docker.sock")
                .await
                .map_err(|e| DockerError::Transport(e.user_message()))?;
            Ok(Box::pin(stream) as BoxStream)
        }) as Pin<Box<dyn Future<Output = Result<BoxStream, DockerError>> + Send>>
    })
}

#[tokio::test]
async fn docker_over_ssh_streamlocal_and_jump_host() {
    // Fake daemon on a Unix socket, like /var/run/docker.sock.
    let dir = std::env::temp_dir().join(format!("veyhost-docker-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket_path = dir.join("docker.sock");
    let state = Arc::new(Mutex::new(initial_state()));
    let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
    let serve_state = state.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve_fake(stream, serve_state.clone()));
        }
    });

    let candidates = vec![SocketCandidate {
        path: "/var/run/docker.sock".into(),
        accessible: true,
    }];

    // Direct: SSH -> streamlocal -> daemon socket.
    let target_port = start_ssh_server(socket_path.clone(), 7).await;
    let connection = SshConnection::connect(ssh_params(target_port), Arc::new(TrustAllKeys))
        .await
        .unwrap();
    let connection = Arc::new(connection);
    let client = discover(&candidates, |_| ssh_factory(connection.clone()))
        .await
        .unwrap();
    let containers = client.list_with_stats().await.unwrap();
    assert_eq!(containers[0].name, "api");
    assert_eq!(containers[0].stats.unwrap().cpu_percent, Some(80.0));

    // Through a jump host: the streamlocal channel is opened on
    // the final hop, so Docker works behind a bastion unchanged.
    let jump_port = start_ssh_server(socket_path.clone(), 8).await;
    let jump = SshConnection::connect(ssh_params(jump_port), Arc::new(TrustAllKeys))
        .await
        .unwrap();
    let via_jump =
        SshConnection::connect_via_jump(jump, ssh_params(target_port), Arc::new(TrustAllKeys))
            .await
            .unwrap();
    let via_jump = Arc::new(via_jump);
    let client = discover(&candidates, |_| ssh_factory(via_jump.clone()))
        .await
        .unwrap();
    client
        .action("abc123", ContainerAction::Stop)
        .await
        .unwrap();
    assert_eq!(state.lock().unwrap().actions, vec!["abc123:stop"]);
    let _ = std::fs::remove_dir_all(&dir);
}
