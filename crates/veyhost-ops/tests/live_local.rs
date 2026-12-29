//! Live sanity checks against the machine running the tests: feed
//! the real scripts to a local `sh` (the same bytes and stdin route
//! the SSH exec channel uses) and parse what comes back. Ignored by
//! default — CI machines may lack systemd/iproute2 — run explicitly:
//!
//! `cargo test -p veyhost-ops --test live_local -- --ignored --nocapture`

use std::io::Write;
use std::process::{Command, Stdio};

use veyhost_ops::logs::{LogQuery, build_log_command, classify_log_result, parse_log_lines};
use veyhost_ops::network::{network_script_bytes, parse_network_output};
use veyhost_ops::services::{parse_services_output, services_script_bytes};

fn run_script(script: &[u8]) -> String {
    let mut child = Command::new("sh")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("sh exists");
    child.stdin.take().unwrap().write_all(script).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "script exit: {:?}", output.status);
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
#[ignore = "runs the network script against the local machine"]
fn network_script_parses_locally() {
    let snapshot = parse_network_output(&run_script(&network_script_bytes()));
    println!(
        "listening={} connections={} interfaces={:?} firewalls={:?} errors={:?}",
        snapshot.listening.len(),
        snapshot.connections.len(),
        snapshot
            .interfaces
            .iter()
            .map(|i| (i.name.as_str(), i.state.as_str(), i.addresses.len()))
            .collect::<Vec<_>>(),
        snapshot.firewalls,
        snapshot.errors,
    );
    // lo exists on every Linux box; firewall state is always reported
    // one way or another, never empty.
    assert!(snapshot.interfaces.iter().any(|i| i.name == "lo"));
    assert!(!snapshot.firewalls.is_empty());
}

#[test]
#[ignore = "runs the services script against the local machine"]
fn services_script_parses_locally() {
    let snapshot = parse_services_output(&run_script(&services_script_bytes()));
    println!(
        "services={} timers={} failure={:?}",
        snapshot.services.len(),
        snapshot.timers.len(),
        snapshot.failure,
    );
    if snapshot.failure.is_none() {
        assert!(!snapshot.services.is_empty());
        assert!(snapshot.services.iter().all(|s| s.name.contains('.')));
    }
}

#[test]
#[ignore = "runs journalctl against the local machine"]
fn journal_command_parses_locally() {
    let command = build_log_command(&LogQuery {
        lines: 5,
        ..Default::default()
    })
    .unwrap();
    let output = Command::new("sh")
        .arg("-c")
        .arg(&command)
        .output()
        .expect("sh exists");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let parse = parse_log_lines(&stdout);
    println!(
        "entries={} skipped={} classify={:?}",
        parse.entries.len(),
        parse.skipped,
        classify_log_result(&stdout, &stderr, output.status.code()),
    );
    assert_eq!(parse.skipped, 0);
}
