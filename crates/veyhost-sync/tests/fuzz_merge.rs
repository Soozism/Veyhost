//! Deterministic property fuzzing of the sync field merge
//! (issue #83). The merge decides what survives when two devices
//! edit one record offline; a hostile or buggy peer controls the
//! remote JSON, so merge must never panic and must keep its
//! contract: disjoint changes merge, same-field divergence is a
//! reported conflict keeping the local value, nothing is silently
//! dropped.

use serde_json::{Map, Value, json};
use veyhost_sync::merge_json_fields;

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

fn fuzz_value(rng: &mut Rng, depth: usize) -> Value {
    match rng.below(if depth > 2 { 5 } else { 8 }) {
        0 => Value::Null,
        1 => json!(rng.below(2) == 0),
        2 => json!(rng.next() as i64),
        3 => json!(format!("s{}", rng.below(5))),
        4 => json!(rng.below(1000) as f64 / 7.0),
        5 => Value::Array(
            (0..rng.below(4))
                .map(|_| fuzz_value(rng, depth + 1))
                .collect(),
        ),
        _ => {
            let mut map = Map::new();
            for _ in 0..rng.below(4) {
                map.insert(format!("k{}", rng.below(5)), fuzz_value(rng, depth + 1));
            }
            Value::Object(map)
        }
    }
}

fn fuzz_record(rng: &mut Rng) -> Value {
    let mut map = Map::new();
    for key in ["name", "hostname", "port", "username", "tags", "proxy"] {
        if rng.below(4) > 0 {
            map.insert(key.into(), fuzz_value(rng, 0));
        }
    }
    Value::Object(map)
}

#[test]
fn merge_never_panics_and_keeps_its_contract() {
    let mut rng = Rng(0x5eed_51c0);
    for _ in 0..iterations() {
        let base = fuzz_record(&mut rng);
        let local = fuzz_record(&mut rng);
        let remote = fuzz_record(&mut rng);
        let (merged, conflicts) = merge_json_fields(&base, &local, &remote);
        let merged = merged
            .as_object()
            .expect("object records merge to an object");
        // Every merged field comes from local or remote, and a
        // field only one side changed takes that side's value.
        for (key, value) in merged {
            let b = base.get(key);
            let l = local.get(key);
            let r = remote.get(key);
            assert!(
                Some(value) == l || Some(value) == r,
                "merged {key} invented a value"
            );
            if l == b && r != b {
                assert_eq!(Some(value), r, "remote-only change to {key} lost");
            }
            if r == b && l != b {
                assert_eq!(Some(value), l, "local-only change to {key} lost");
            }
            if l != b && r != b && l != r {
                assert!(conflicts.contains(key), "divergent {key} not reported");
                assert_eq!(Some(value), l, "conflict on {key} must keep local");
            }
        }
        // Identical sides merge to themselves with no conflicts.
        let (same, no_conflicts) = merge_json_fields(&base, &local, &local);
        assert_eq!(same, local);
        assert!(no_conflicts.is_empty());
        // Non-object records cannot field-merge: local wins and
        // the conflict is reported, never a panic.
        for non_object in [Value::Null, json!(42), json!("x"), json!([1, 2])] {
            let (kept, reported) = merge_json_fields(&base, &local, &non_object);
            assert_eq!(kept, local);
            assert_eq!(reported, vec!["<record>".to_string()]);
        }
    }
}
