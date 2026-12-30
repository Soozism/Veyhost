//! Deterministic fuzzing of core parsers/validators (issue #83):
//! os-release, snippet placeholders, docker socket path shape and
//! host validation over mutated records. Seeded, dependency-free;
//! longer runs via `VEYHOST_FUZZ_ITERS`.

use uuid::Uuid;
use veyhost_core::{
    Host, Proxy, extract_snippet_variables, normalize_snippet_tags, parse_os_release,
    valid_docker_socket_path, valid_env_name,
};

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
        "ID=",
        "ID_LIKE=",
        "PRETTY_NAME=",
        "VERSION_ID=",
        "ubuntu",
        "debian",
        "\"",
        "'",
        "=",
        "\n",
        "\r\n",
        "#",
        " ",
        "{{",
        "}}",
        "{{host}}",
        "{{x=default}}",
        "{{",
        "}}",
        "{",
        "}",
        "/",
        "/run/docker.sock",
        "..",
        "\u{0}",
        "é",
        "a",
        "_",
        "1",
        "-",
        ";",
        "$(rm)",
        "`id`",
    ];
    let mut out = String::new();
    for _ in 0..rng.below(50) {
        out.push_str(TOKENS[rng.below(TOKENS.len())]);
    }
    out
}

#[test]
fn core_parsers_never_panic_on_fuzzed_input() {
    let mut rng = Rng(0xc0de_0083);
    for _ in 0..iterations() {
        let input = fuzz_text(&mut rng);
        if let Some(info) = parse_os_release(&input) {
            // Invariant: a parsed distro is never "empty".
            assert!(!info.is_empty(), "{input:?} -> {info:?}");
            let _ = info.family();
        }
        if let Ok(vars) = extract_snippet_variables(&input) {
            // Invariant: variable names are unique and well-formed.
            let mut names: Vec<&str> = vars.iter().map(|v| v.name.as_str()).collect();
            names.sort_unstable();
            names.dedup();
            assert_eq!(names.len(), vars.len(), "{input:?}");
            for var in &vars {
                // Documented grammar: [A-Za-z_][A-Za-z0-9_-]*
                // (hyphens allowed, unlike env names).
                let mut chars = var.name.chars();
                assert!(
                    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
                        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
                    "{var:?}"
                );
            }
        }
        let _ = valid_docker_socket_path(&input);
        let _ = valid_env_name(&input);
        let tags = normalize_snippet_tags([input.clone(), input.to_uppercase()]);
        assert!(tags.len() <= 1, "case-insensitive dedup: {tags:?}");
    }
}

#[test]
fn host_validation_never_panics_on_mutated_records() {
    // A host record can arrive via sync from another device or a
    // team member; validation is the gate before dialling.
    let mut rng = Rng(0x1105_7000);
    for _ in 0..iterations() {
        let mut host = Host::new(Uuid::new_v4(), "web", "example.com", 22).unwrap();
        host.hostname = fuzz_text(&mut rng);
        host.port = rng.next() as u16;
        host.proxy = Some(Proxy::Socks5 {
            host: fuzz_text(&mut rng),
            port: rng.next() as u16,
            username: Some(fuzz_text(&mut rng)),
            // Unique marker: a fuzzed password could legitimately
            // appear inside the fuzzed host/username fields.
            password: Some(format!("proxy-secret-marker-{}", rng.next())),
        });
        host.environment = vec![(fuzz_text(&mut rng), fuzz_text(&mut rng))];
        host.startup_command = Some(fuzz_text(&mut rng));
        let _ = host.validate();
        // Debug must never leak the proxy password, whatever it is.
        let debug = format!("{:?}", host.proxy);
        if let Some(Proxy::Socks5 {
            password: Some(password),
            ..
        }) = &host.proxy
            && password.len() > 8
        {
            assert!(
                !debug.contains(password.as_str()),
                "proxy password in Debug"
            );
        }
    }
}
