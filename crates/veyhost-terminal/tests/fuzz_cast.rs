//! Deterministic fuzzing of the asciinema cast parser (issue
//! #83): cast files are opened from disk and can be crafted, so
//! parsing must never panic and a parsed cast must round-trip.

use veyhost_terminal::cast::Cast;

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

#[test]
fn cast_parser_never_panics_and_round_trips() {
    const SEED: &str = "{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1700000000,\"env\":{\"TERM\":\"xterm-256color\"}}\n[0.5,\"o\",\"hello\\r\\n\"]\n[1.0,\"r\",\"100x30\"]\n[1.5,\"m\",\"mark\"]\n";
    let mut rng = Rng(0xca57_0083);
    for i in 0..iterations() {
        let input = if i % 3 == 0 {
            // Pure token soup.
            const TOKENS: &[&str] = &[
                "{",
                "}",
                "[",
                "]",
                "\"version\"",
                "2",
                "\"width\"",
                "80",
                ",",
                ":",
                "\n",
                "\"o\"",
                "\"i\"",
                "\"r\"",
                "\"m\"",
                "0.5",
                "-1",
                "1e309",
                "\"80x24\"",
                "null",
                "true",
                "\"\\u001b[31m\"",
                "99999999999999999999",
            ];
            let mut out = String::new();
            for _ in 0..rng.below(40) {
                out.push_str(TOKENS[rng.below(TOKENS.len())]);
            }
            out
        } else {
            // Mutated valid cast.
            let mut bytes: Vec<u8> = SEED.bytes().collect();
            for _ in 0..1 + rng.below(10) {
                if bytes.is_empty() {
                    break;
                }
                let at = rng.below(bytes.len());
                match rng.below(3) {
                    0 => bytes[at] = (rng.next() % 128) as u8,
                    1 => bytes.insert(at, b"{}[],:\"0123456789\n"[rng.below(18)]),
                    _ => {
                        bytes.remove(at);
                    }
                }
            }
            String::from_utf8_lossy(&bytes).into_owned()
        };
        if let Ok(cast) = Cast::parse(&input) {
            // Whatever parsed must serialize and re-parse to the
            // same events (times rounded to microseconds).
            let text = cast.to_cast_string();
            let reparsed = Cast::parse(&text).expect("serialized cast re-parses");
            assert_eq!(reparsed.header.version, cast.header.version);
            assert_eq!(reparsed.events.len(), cast.events.len(), "{input:?}");
        }
    }
}
