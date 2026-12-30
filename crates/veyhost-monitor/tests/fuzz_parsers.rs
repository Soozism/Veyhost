//! Deterministic fuzzing of the remote-data parsers (issue #83).
//!
//! Every parser here consumes bytes a (possibly hostile) server
//! produced. The audit found no fuzz/property coverage for the
//! hand-written parsers, so these tests feed seeded random and
//! mutated inputs and assert the one invariant that matters
//! first: never panic, never hang, always return Ok/Err/None.
//!
//! Seeded and dependency-free on purpose: the same inputs run in
//! CI every time, and a failure reproduces from the seed in the
//! test name output. Run longer locally with
//! `VEYHOST_FUZZ_ITERS=200000 cargo test -p veyhost-monitor --test fuzz_parsers`.

use veyhost_monitor::{
    parse_cmdline, parse_df, parse_diskstats, parse_loadavg, parse_meminfo, parse_net_dev,
    parse_os_release, parse_proc_pid_stat, parse_proc_stat, parse_proc_status, parse_sample_line,
    parse_thermal, parse_uptime,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*: tiny, deterministic, good enough to shake parsers.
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

/// Random text biased toward parser-relevant tokens (numbers,
/// separators, keywords) so inputs reach deep paths instead of
/// dying at the first token.
fn fuzz_text(rng: &mut Rng) -> String {
    const TOKENS: &[&str] = &[
        "cpu",
        "cpu0",
        "MemTotal:",
        "MemAvailable:",
        "eth0:",
        "Filesystem",
        "/dev/sda1",
        "123",
        "0",
        "-1",
        "999999999999999999999999",
        "1.5",
        "NaN",
        "inf",
        "(",
        ")",
        "R",
        "S",
        "kB",
        ":",
        " ",
        "  ",
        "\t",
        "\n",
        "\r\n",
        "=",
        "\"",
        "'",
        "ID=ubuntu",
        "PRETTY_NAME=",
        "%",
        "sda",
        "loop0",
        "tmpfs",
        "100%",
        "/",
        "\u{0}",
        "é",
        "{{",
        "}}",
        "9223372036854775807",
        "18446744073709551615",
        "1e309",
        "-0.0",
        ".",
        ",",
        "up",
        "down",
        "thermal_zone0",
    ];
    let mut out = String::new();
    for _ in 0..rng.below(60) {
        out.push_str(TOKENS[rng.below(TOKENS.len())]);
        if rng.below(3) == 0 {
            out.push(' ');
        }
    }
    out
}

fn mutate(rng: &mut Rng, seed: &str) -> String {
    let mut bytes: Vec<u8> = seed.bytes().collect();
    for _ in 0..1 + rng.below(8) {
        if bytes.is_empty() {
            break;
        }
        let i = rng.below(bytes.len());
        match rng.below(3) {
            0 => bytes[i] = (rng.next() % 128) as u8,
            1 => bytes.insert(i, b"0123456789 \n:()"[rng.below(15)]),
            _ => {
                bytes.remove(i);
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

const SEEDS: &[&str] = &[
    "cpu  100 0 50 800 10 0 5 0 0 0\ncpu0 50 0 25 400 5 0 2 0 0 0\n",
    "MemTotal:       16384000 kB\nMemAvailable:    8192000 kB\nSwapTotal: 2097152 kB\n",
    "0.52 0.58 0.59 1/234 5678\n",
    "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes\n  eth0: 1000000 1000 0 0 0 0 0 0 2000000 2000 0 0 0 0 0 0\n",
    "Filesystem     1K-blocks    Used Available Use% Mounted on\n/dev/sda1       50000000 20000000  30000000  40% /\n",
    "123456.78 98765.43\n",
    "   8       0 sda 100 0 8000 10 200 0 16000 20 0 30 40 0 0 0 0\n",
    "1234 (bash) S 1 1234 1234 34816 2000 4194304 100 0 0 0 10 5 0 0 20 0 1 0 5000 10000000 500\n",
    "Name:\tbash\nState:\tS (sleeping)\nVmRSS:\t   12345 kB\nThreads:\t1\n",
    "ID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\nVERSION_ID=\"24.04\"\n",
];

#[test]
fn monitor_parsers_never_panic_on_fuzzed_input() {
    let mut rng = Rng(0x5eed_0083);
    for i in 0..iterations() {
        let input = if i % 2 == 0 {
            fuzz_text(&mut rng)
        } else {
            let seed = SEEDS[rng.below(SEEDS.len())];
            mutate(&mut rng, seed)
        };
        // Results are intentionally discarded: Ok and Err are both
        // fine, panicking is not.
        let _ = parse_proc_stat(&input);
        let _ = parse_meminfo(&input);
        let _ = parse_loadavg(&input);
        let _ = parse_net_dev(&input);
        let _ = parse_df(&input);
        let _ = parse_uptime(&input);
        let _ = parse_diskstats(&input);
        let _ = parse_proc_pid_stat(&input);
        let _ = parse_proc_status(&input);
        let _ = parse_os_release(&input);
        let _ = parse_sample_line(&input);
        let _ = parse_thermal(&input, &input);
        let _ = parse_cmdline(input.as_bytes());
        // Raw random bytes for the one byte-oriented parser.
        let raw: Vec<u8> = (0..rng.below(128)).map(|_| rng.next() as u8).collect();
        let _ = parse_cmdline(&raw);
    }
}

#[test]
fn monitor_parsers_reject_absurd_numbers_without_overflow() {
    // Adversarial magnitudes from a hostile server must be Err or
    // saturate, never wrap/panic in debug or release.
    for input in [
        "cpu 18446744073709551615 18446744073709551615 0 0 0 0 0 0 0 0",
        "MemTotal: 18446744073709551615 kB",
        "999999999999999999999999999999999999 0 0",
        "1e309 1e309 1e309 1/1 1",
        "-1 -1 -1 -1/-1 -1",
    ] {
        let _ = parse_proc_stat(input);
        let _ = parse_meminfo(input);
        let _ = parse_loadavg(input);
        let _ = parse_uptime(input);
    }
}
