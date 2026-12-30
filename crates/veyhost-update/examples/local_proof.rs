//! Manual end-to-end proof driver (Stage 5): check a signed
//! manifest, download + verify the artifact, apply it over a copy
//! of an "installed" binary. Used against a loopback test server
//! with the real built artifacts; see docs/packaging.md.
//!
//! ```text
//! cargo run -p veyhost-update --example local_proof -- \
//!   http://127.0.0.1:8791/manifest.json <public-key-base64> \
//!   0.1.0 /tmp/proof/veyhost /tmp/proof/staging
//! ```

use std::path::PathBuf;

use veyhost_update::{
    CheckOutcome, apply_replace_exe, check, current_platform, download, parse_public_key,
};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [url, pubkey, current, exe, staging] = args.as_slice() else {
        eprintln!(
            "usage: local_proof <manifest-url> <public-key-base64> <current-version> <exe-to-replace> <staging-dir>"
        );
        std::process::exit(2);
    };
    let key = parse_public_key(pubkey).expect("public key");
    let outcome = check(
        url,
        "stable",
        current,
        &current_platform(),
        Some("portable"),
        &key,
        None,
    )
    .await
    .expect("check");
    let CheckOutcome::Available(update) = outcome else {
        println!("up to date");
        return;
    };
    println!(
        "available: {} ({} bytes, {:?})",
        update.version, update.artifact.size, update.artifact.kind
    );
    let staged = download(&update.artifact, &PathBuf::from(staging), |done, total| {
        if done == total {
            println!("downloaded {done}/{total} bytes, SHA-256 verified");
        }
    })
    .await
    .expect("download+verify");
    let applied = apply_replace_exe(&staged, &PathBuf::from(exe), &update.artifact).expect("apply");
    println!("applied: {applied:?}");
}
