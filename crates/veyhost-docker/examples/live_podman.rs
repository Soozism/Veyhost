//! Live check of the Stage F client surface against a real
//! Docker/Podman daemon socket (no SSH): list + in-use marking,
//! prune previews, create/remove volume+network, pull progress,
//! Compose discovery. Only resources named `veyhost-live-check-*`
//! are created and removed; prune is previewed, never executed.
//!
//! Usage: `cargo run -p veyhost-docker --example live_podman -- \
//!   [/run/podman/podman.sock] [image-to-pull]`
//!
//! The pull reference defaults to the first local image tag
//! (a daemon with no registry access will report that honestly
//! through the progress stream instead of succeeding).

#[cfg(unix)]
use std::future::Future;
#[cfg(unix)]
use std::pin::Pin;
#[cfg(unix)]
use std::sync::Arc;

#[cfg(unix)]
use veyhost_docker::{
    BoxStream, DockerError, SocketCandidate, StreamFactory, discover, group_compose_projects,
    image_prune_preview, mark_image_usage, mark_network_usage, mark_volume_usage,
    network_prune_preview, volume_prune_preview,
};

/// The daemon socket is a Unix socket; on Windows there is
/// nothing to connect to directly (the app reaches Docker over
/// SSH `direct-streamlocal` instead).
#[cfg(not(unix))]
fn main() {
    eprintln!("live_podman requires a Unix daemon socket; not supported on this platform");
    std::process::exit(2);
}

#[cfg(unix)]
#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let socket = args
        .first()
        .cloned()
        .unwrap_or_else(|| "/run/podman/podman.sock".into());
    let pull_reference = args.get(1).cloned();

    let factory_socket = socket.clone();
    let factory: Arc<dyn StreamFactory> = Arc::new(move || {
        let socket = factory_socket.clone();
        Box::pin(async move {
            let stream = tokio::net::UnixStream::connect(&socket)
                .await
                .map_err(|e| DockerError::Transport(e.to_string()))?;
            Ok(Box::pin(stream) as BoxStream)
        }) as Pin<Box<dyn Future<Output = Result<BoxStream, DockerError>> + Send>>
    });
    let candidates = vec![SocketCandidate {
        path: socket.clone(),
        accessible: true,
    }];
    let client = discover(&candidates, |_| factory.clone())
        .await
        .expect("discover daemon");
    let engine = client.engine().expect("engine version");
    println!(
        "engine: {} {} (api {}) on {socket}",
        engine.kind.label(),
        engine.version,
        engine.api_version
    );

    let containers = client.list_containers().await.expect("list containers");
    println!("containers: {}", containers.len());
    for container in &containers {
        println!(
            "  {} [{}] image={} mounts={:?} networks={:?}",
            container.name,
            container.state.label(),
            container.image,
            container.mount_names,
            container.network_names
        );
    }

    let mut images = client.list_images().await.expect("list images");
    mark_image_usage(&mut images, &containers);
    println!("images: {}", images.len());
    for image in &images {
        println!(
            "  {} id={} size={} dangling={} in_use_by={:?}",
            image.display_name(),
            image.short_id(),
            image.size,
            image.dangling(),
            image.in_use_by
        );
    }
    if let Some(image) = images.first() {
        let inspect = client
            .inspect_image(&image.id)
            .await
            .expect("inspect image");
        println!(
            "inspect {}: layers={} env={} (masked: {})",
            image.display_name(),
            inspect.layers.len(),
            inspect.env.len(),
            inspect.env.iter().filter(|e| e.masked).count()
        );
    }
    let preview = image_prune_preview(&images, false);
    println!(
        "image prune preview (dangling): {} item(s), reclaimable={:?}",
        preview.items.len(),
        preview.reclaimable_bytes
    );
    for item in &preview.items {
        println!("  would delete {} ({})", item.name, item.detail);
    }

    let mut volumes = client.list_volumes().await.expect("list volumes");
    mark_volume_usage(&mut volumes, &containers);
    println!("volumes: {}", volumes.len());
    for volume in &volumes {
        println!(
            "  {} driver={} in_use_by={:?} mountpoint={}",
            volume.name, volume.driver, volume.in_use_by, volume.mountpoint
        );
    }
    let preview = volume_prune_preview(&volumes);
    println!(
        "volume prune preview: {} item(s) {:?}",
        preview.items.len(),
        preview
            .items
            .iter()
            .map(|i| i.name.as_str())
            .collect::<Vec<_>>()
    );

    let mut networks = client.list_networks().await.expect("list networks");
    mark_network_usage(&mut networks, &containers);
    println!("networks: {}", networks.len());
    for network in &networks {
        println!(
            "  {} driver={} predefined={} in_use_by={:?} ipam={:?}",
            network.name,
            network.driver,
            network.predefined(),
            network.in_use_by,
            network.ipam
        );
    }
    let preview = network_prune_preview(&networks);
    println!(
        "network prune preview: {} item(s) {:?}",
        preview.items.len(),
        preview
            .items
            .iter()
            .map(|i| i.name.as_str())
            .collect::<Vec<_>>()
    );

    // Create + inspect + remove our own volume/network.
    let volume = client
        .create_volume("veyhost-live-check-vol", "local")
        .await
        .expect("create volume");
    println!("created volume {} at {}", volume.name, volume.mountpoint);
    let inspected = client
        .inspect_volume("veyhost-live-check-vol")
        .await
        .expect("inspect volume");
    println!(
        "inspected volume {} driver={}",
        inspected.name, inspected.driver
    );
    client
        .remove_volume("veyhost-live-check-vol")
        .await
        .expect("remove volume");
    println!("removed volume veyhost-live-check-vol");

    let network_id = client
        .create_network("veyhost-live-check-net", "bridge", false, None)
        .await
        .expect("create network");
    println!("created network veyhost-live-check-net id={network_id}");
    let inspected = client
        .inspect_network(&network_id)
        .await
        .expect("inspect network");
    println!(
        "inspected network {} driver={} ipam={:?}",
        inspected.name, inspected.driver, inspected.ipam
    );
    client
        .remove_network(&network_id)
        .await
        .expect("remove network");
    println!("removed network veyhost-live-check-net");

    // Compose discovery from labels.
    let projects = group_compose_projects(&containers);
    println!("compose projects: {}", projects.len());
    for project in &projects {
        println!(
            "  {} services={:?} state={} working_dir={:?}",
            project.name,
            project
                .services
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            project.state_label(),
            project.working_dir
        );
    }

    // Pull with progress (honest failure when no registry).
    let reference = pull_reference.or_else(|| {
        images
            .iter()
            .find(|image| !image.dangling())
            .map(|image| image.display_name())
    });
    if let Some(reference) = reference {
        println!("pull {reference}:");
        let result = client
            .pull_image_to_completion(&reference, |progress| {
                println!("  {}", progress.label());
            })
            .await;
        match result {
            Ok(()) => println!("pull {reference}: ok"),
            Err(error) => println!(
                "pull {reference}: failed honestly: {}",
                error.user_message()
            ),
        }
    }
    println!("live check done");
}
