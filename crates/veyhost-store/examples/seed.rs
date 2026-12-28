//! Dev/screenshot seed: create a throwaway vault with sample *real* records
//! (hosts/groups/tags/identities) so the app's real data path can be
//! screenshot-verified without touching a user's vault.
//!
//! Usage: `cargo run -p veyhost-store --example seed -- <data-dir> <password>`
//! The hosts are documentation-range addresses (203.0.113.0/24); nothing
//! here connects anywhere.

use std::path::PathBuf;

use veyhost_store::{
    HostDraft, IdentityAuthDraft, IdentityDraft, VAULT_FILE_NAME, create_vault, generate_ed25519,
};

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = PathBuf::from(args.next().expect("usage: seed <data-dir> <password>"));
    let password = args.next().expect("usage: seed <data-dir> <password>");
    let path = dir.join(VAULT_FILE_NAME);
    let (mut vault, recovery) = create_vault(&path, &password).expect("create vault");

    let generated = generate_ed25519("deploy@veyhost", None).expect("generate key");
    let key_identity = vault
        .data
        .add_identity(&IdentityDraft {
            name: "deploy key".into(),
            username: "deploy".into(),
            auth: IdentityAuthDraft::PrivateKey {
                key_pem: generated.private_pem.to_string(),
                passphrase: None,
            },
        })
        .expect("key identity");
    let password_identity = vault
        .data
        .add_identity(&IdentityDraft {
            name: "root password".into(),
            username: "root".into(),
            auth: IdentityAuthDraft::Password {
                password: "seed-only-password".into(),
            },
        })
        .expect("password identity");

    let mut seeded_ids = Vec::new();
    for (name, hostname, port, user, group, tags, identity) in [
        (
            "api-prod-01",
            "203.0.113.10",
            "22",
            "deploy",
            "Production",
            "web, eu-central",
            Some(key_identity),
        ),
        (
            "api-prod-02",
            "203.0.113.11",
            "22",
            "deploy",
            "Production",
            "web, eu-central",
            Some(key_identity),
        ),
        (
            "db-prod-01",
            "203.0.113.20",
            "2222",
            "root",
            "Production",
            "postgres",
            Some(password_identity),
        ),
        (
            "home-nas",
            "192.168.1.50",
            "22",
            "sooz",
            "Home lab",
            "storage",
            None,
        ),
        (
            "staging-vps",
            "staging.example.com",
            "22",
            "deploy",
            "Staging",
            "web",
            Some(key_identity),
        ),
    ] {
        let id = vault
            .data
            .add_host(&HostDraft {
                name: name.into(),
                hostname: hostname.into(),
                port: port.into(),
                username: user.into(),
                group: group.into(),
                tags: tags.into(),
                identity_id: identity,
            })
            .expect("seed host");
        seeded_ids.push(id);
    }
    // Staggered connection history so the new-tab page's Recent
    // connections list screenshot-verifies with real ordering
    // (most recent first); the last host stays never-connected.
    let now = chrono::Utc::now();
    for (id, hours_ago) in seeded_ids.iter().zip([2, 26, 5, 74]) {
        vault
            .data
            .record_connection(*id, now - chrono::Duration::hours(hours_ago));
    }
    vault.save().expect("save vault");
    println!("seeded {} (recovery key: {recovery})", path.display());
}
