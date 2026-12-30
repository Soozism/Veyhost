//! Deterministic fuzzing of the ops parsers and validators
//! (issue #83). These consume output from a server the user
//! connected to — which may be hostile — and build shell commands
//! from user input. Invariants: parsers never panic; validators
//! that accept a value produce a command where the value cannot
//! break out of its quoting.

use std::collections::HashMap;

use veyhost_ops::git::{
    parse_discover_output, parse_snapshot_output, parse_status, validate_branch_name,
    validate_clone_dir, validate_clone_url, validate_commit_message, validate_rel_path,
    validate_repo_path,
};
use veyhost_ops::logs::{parse_log_line, parse_log_lines};
use veyhost_ops::network::{
    parse_ip_addr, parse_ip_json, parse_iptables_s, parse_iptables_summary, parse_network_output,
    parse_nft_ruleset, parse_nft_summary, parse_ss, parse_ufw_status, socket_port,
};
use veyhost_ops::services::{
    parse_services_output, parse_systemctl_units, parse_timers, parse_unit_files,
};
use veyhost_ops::snippets::{expand, extract_variables};
use veyhost_ops::{shell_escape, split_sections, validate_unit_name};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn iterations() -> usize {
    std::env::var("VEYHOST_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_000)
}

fn fuzz_text(rng: &mut Rng) -> String {
    const TOKENS: &[&str] = &[
        "LISTEN",
        "ESTAB",
        "tcp",
        "udp",
        "0.0.0.0:22",
        "[::]:443",
        "users:((\"sshd\",pid=1,fd=3))",
        "active",
        "failed",
        "loaded",
        "enabled",
        "ssh.service",
        "timer",
        "Mon",
        "2026-01-01",
        "Status: active",
        "ufw",
        "Chain INPUT",
        "policy DROP",
        "table inet filter",
        "accept",
        "drop",
        "##",
        "branch",
        " M file.rs",
        "?? new.txt",
        "origin/main",
        "https://",
        "git@",
        "..",
        "/",
        "~",
        "'",
        "\"",
        ";",
        "&&",
        "|",
        "$(",
        "`",
        "\\",
        "\n",
        "\t",
        " ",
        "123",
        "-1",
        "99999999999999999999",
        "é",
        "\u{0}",
        "{{host}}",
        "{{x=1}}",
        "=",
        ":",
        "%",
        "Jan 01 00:00:00",
        "host sshd[1]:",
        "priority",
        "3",
        "kernel:",
        "[",
        "]",
        "{",
        "}",
    ];
    let mut out = String::new();
    for _ in 0..rng.below(60) {
        out.push_str(TOKENS[rng.below(TOKENS.len())]);
        if rng.below(3) == 0 {
            out.push(' ');
        }
        if rng.below(7) == 0 {
            out.push('\n');
        }
    }
    out
}

#[test]
fn ops_parsers_never_panic_on_fuzzed_input() {
    let mut rng = Rng(0x095_0083);
    for _ in 0..iterations() {
        let input = fuzz_text(&mut rng);
        let _ = parse_status(&input);
        let _ = parse_snapshot_output(&input, &input);
        let _ = parse_discover_output(&input);
        let _ = parse_log_line(&input);
        let _ = parse_log_lines(&input);
        let _ = parse_ss(&input);
        let _ = parse_ip_json(&input);
        let _ = parse_ip_addr(&input);
        let _ = parse_ufw_status(&input);
        let _ = parse_nft_summary(&input);
        let _ = parse_nft_ruleset(&input);
        let _ = parse_iptables_summary(&input);
        let _ = parse_iptables_s(&input);
        let _ = parse_network_output(&input);
        let _ = socket_port(&input);
        let _ = parse_systemctl_units(&input);
        let _ = parse_unit_files(&input);
        let _ = parse_timers(&input);
        let _ = parse_services_output(&input);
        let _ = split_sections(&input);
        let _ = extract_variables(&input);
        let values: HashMap<String, String> = [("host".into(), input.clone())].into();
        let _ = expand(&input, &values);
    }
}

#[test]
fn validators_and_shell_escape_contain_fuzzed_input() {
    let mut rng = Rng(0x0a11_d000);
    for _ in 0..iterations() {
        let input = fuzz_text(&mut rng);
        // shell_escape: the result is one single-quoted word; the
        // only single quotes inside are the '\'' escape sequence.
        let escaped = shell_escape(&input);
        assert!(
            escaped.starts_with('\'') && escaped.ends_with('\''),
            "{escaped}"
        );
        let inner = &escaped[1..escaped.len() - 1];
        assert_eq!(
            inner.replace("'\\''", "").matches('\'').count(),
            0,
            "unescaped quote in {escaped}"
        );
        // The unit-name validator is an allowlist: an accepted
        // value contains no shell metacharacters at all. (Branch
        // names, paths and clone dirs may legitimately contain
        // some of these characters; their call sites shell-escape,
        // which the assertion above covers.)
        for accepted in [validate_unit_name(&input).ok()].into_iter().flatten() {
            for meta in [
                ';', '|', '&', '$', '`', '\n', '\r', '\'', '"', '(', ')', '<', '>',
            ] {
                assert!(
                    !accepted.contains(meta),
                    "validator accepted {accepted:?} containing {meta:?}"
                );
            }
        }
        let _ = validate_branch_name(&input);
        let _ = validate_rel_path(&input);
        let _ = validate_clone_dir(&input);
        let _ = validate_repo_path(&input);
        let _ = validate_clone_url(&input);
        let _ = validate_commit_message(&input);
    }
}

#[test]
fn git_status_parser_survives_multibyte_status_columns() {
    // Regression (issue #83 fuzz): byte-offset slicing panicked
    // when the status columns were multi-byte characters.
    let entries = parse_status("éé path.rs\n M normal.rs\n");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].path, "normal.rs");
}
