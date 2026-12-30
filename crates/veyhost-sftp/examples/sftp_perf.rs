//! Repeatable Files/SFTP hot-path measurements.
//! Run: cargo run --release -p veyhost-sftp --example sftp_perf

use std::time::Instant;
use veyhost_sftp::{EntryKind, FileEntry, SortKey, sort_entries};

fn main() {
    let base: Vec<_> = (0..10_000)
        .map(|i| FileEntry {
            name: format!("File-{:05}.TXT", (i * 7919) % 10_000),
            path: format!("/home/user/project/File-{:05}.TXT", (i * 7919) % 10_000),
            kind: if i % 10 == 0 {
                EntryKind::Dir
            } else {
                EntryKind::File
            },
            link_to_dir: false,
            link_target: None,
            size: (i * 104729 % 1_000_000) as u64,
            modified_unix: Some(1_700_000_000 + i as i64),
            mode: Some(0o100644),
            uid: Some(1000),
            gid: Some(1000),
        })
        .collect();
    for (label, key) in [("name", SortKey::Name), ("size", SortKey::Size)] {
        let start = Instant::now();
        for _ in 0..50 {
            let mut entries = base.clone();
            sort_entries(&mut entries, key, false);
            std::hint::black_box(&entries);
        }
        println!(
            "sort_10000_{label}_ms={:.2}",
            start.elapsed().as_secs_f64() * 1e3 / 50.0
        );
    }
}
