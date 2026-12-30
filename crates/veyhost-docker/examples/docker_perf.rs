//! Repeatable Docker hot-path measurements.
//! Run: cargo run --release -p veyhost-docker --example docker_perf

use std::collections::BTreeMap;
use std::time::Instant;

use veyhost_docker::{
    ContainerState, ContainerSummary, Health, ImageSummary, LogDemuxer, NetworkSummary,
    VolumeSummary, compose_start_order, group_compose_projects, mark_image_usage,
    mark_network_usage, mark_volume_usage,
};

fn container(i: usize) -> ContainerSummary {
    let mut labels = BTreeMap::new();
    labels.insert(
        "com.docker.compose.project".into(),
        format!("project-{}", i % 100),
    );
    labels.insert(
        "com.docker.compose.service".into(),
        format!("service-{}", i % 20),
    );
    labels.insert(
        "com.docker.compose.depends_on".into(),
        format!("service-{}:service_started:false", (i + 19) % 20),
    );
    ContainerSummary {
        id: format!("{i:064x}"),
        name: format!("container-{i:05}"),
        image: format!("registry.example/app-{}:latest", i % 2000),
        command: "/bin/server --serve".into(),
        created: 1_700_000_000,
        state: ContainerState::Running,
        status: "Up 3 days".into(),
        health: Health::None,
        ports: Vec::new(),
        labels,
        stats: None,
        image_id: format!("sha256:{i:064x}"),
        mount_names: vec![format!("volume-{}", i % 2000)],
        network_names: vec![format!("network-{}", i % 2000)],
    }
}

fn main() {
    // Multiplexed log flood: ~90-byte lines in 8 KiB reads (the
    // LogReader chunk size), 8 MiB total.
    let payload_line =
        b"2026-12-30T12:00:00Z INFO worker request handled in 3ms path=/api/v1/hosts status=200\n";
    let mut payload = Vec::new();
    while payload.len() < 8 * 1024 * 1024 {
        payload.push(1u8);
        payload.extend_from_slice(&[0, 0, 0]);
        payload.extend_from_slice(&(payload_line.len() as u32).to_be_bytes());
        payload.extend_from_slice(payload_line);
    }
    let start = Instant::now();
    let mut demuxer = LogDemuxer::default();
    let mut lines = 0usize;
    for chunk in payload.chunks(8192) {
        lines += demuxer.feed(chunk).len();
    }
    let elapsed = start.elapsed();
    println!(
        "log_demux_mib_s={:.1} lines={lines}",
        payload.len() as f64 / 1_048_576.0 / elapsed.as_secs_f64()
    );

    let containers: Vec<_> = (0..2000).map(container).collect();
    let mut images: Vec<_> = (0..2000)
        .map(|i| ImageSummary {
            id: format!("sha256:{i:064x}"),
            repo_tags: vec![format!("registry.example/app-{i}:latest")],
            repo_digests: Vec::new(),
            created: 1_700_000_000,
            size: 1024,
            virtual_size: 1024,
            labels: BTreeMap::new(),
            containers: -1,
            in_use_by: Vec::new(),
        })
        .collect();
    let mut volumes: Vec<_> = (0..2000)
        .map(|i| VolumeSummary {
            name: format!("volume-{i}"),
            driver: "local".into(),
            mountpoint: format!("/var/lib/docker/volumes/volume-{i}/_data"),
            created_at: String::new(),
            scope: "local".into(),
            labels: BTreeMap::new(),
            options: BTreeMap::new(),
            size_bytes: None,
            ref_count: None,
            in_use_by: Vec::new(),
        })
        .collect();
    let mut networks: Vec<_> = (0..2000)
        .map(|i| NetworkSummary {
            id: format!("{i:064x}"),
            name: format!("network-{i}"),
            driver: "bridge".into(),
            scope: "local".into(),
            internal: false,
            attachable: false,
            ingress: false,
            enable_ipv6: false,
            created: String::new(),
            labels: BTreeMap::new(),
            ipam: Vec::new(),
            containers: Vec::new(),
            in_use_by: Vec::new(),
        })
        .collect();
    let start = Instant::now();
    for _ in 0..20 {
        mark_image_usage(&mut images, &containers);
        mark_volume_usage(&mut volumes, &containers);
        mark_network_usage(&mut networks, &containers);
        std::hint::black_box((&images, &volumes, &networks));
    }
    println!(
        "mark_usage_2000x3_ms={:.2}",
        start.elapsed().as_secs_f64() * 1e3 / 20.0
    );

    let start = Instant::now();
    for _ in 0..50 {
        std::hint::black_box(group_compose_projects(&containers));
    }
    println!(
        "group_compose_2000_ms={:.2}",
        start.elapsed().as_secs_f64() * 1e3 / 50.0
    );

    let start = Instant::now();
    for _ in 0..20 {
        std::hint::black_box(compose_start_order(&containers[..500]));
    }
    println!(
        "compose_start_order_500_ms={:.2}",
        start.elapsed().as_secs_f64() * 1e3 / 20.0
    );
}
