//! Dev/live-test seed: create a throwaway vault whose hosts point at a
//! real local SSH server, for screenshot verification of the terminal
//! (Stage B). Throwaway credentials only — never a real vault.
//!
//! Usage: `cargo run -p veyhost-store --example seed_live -- \
//!   <data-dir> <vault-password> <port> <username> <login-password> \
//!   <key-file> <passphrase-key-file> <key-passphrase>`
//!
//! Creates hosts on 127.0.0.1:<port>: `live-key` (plain key),
//! `live-passphrase` (passphrase-protected key), `live-password`, and
//! `live-jump` (same server through `live-key` as jump host).

use std::path::PathBuf;

use veyhost_store::{
    HostDraft, IdentityAuthDraft, IdentityDraft, VAULT_FILE_NAME, create_vault,
    import_private_key_file,
};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    assert_eq!(
        args.len(),
        8,
        "usage: seed_live <data-dir> <vault-password> <port> <username> \
         <login-password> <key-file> <passphrase-key-file> <key-passphrase>"
    );
    let dir = PathBuf::from(&args[0]);
    let path = dir.join(VAULT_FILE_NAME);
    let (mut vault, recovery) = create_vault(&path, &args[1]).expect("create vault");
    let port = &args[2];
    let username = &args[3];

    let key_pem =
        import_private_key_file(PathBuf::from(&args[5]).as_path(), None).expect("import plain key");
    let key_identity = vault
        .data
        .add_identity(&IdentityDraft {
            name: "live key".into(),
            username: username.clone(),
            auth: IdentityAuthDraft::PrivateKey {
                key_pem: key_pem.to_string(),
                passphrase: None,
            },
        })
        .expect("key identity");

    let pass_pem = import_private_key_file(PathBuf::from(&args[6]).as_path(), Some(&args[7]))
        .expect("import passphrase key");
    let pass_identity = vault
        .data
        .add_identity(&IdentityDraft {
            name: "live passphrase key".into(),
            username: username.clone(),
            auth: IdentityAuthDraft::PrivateKey {
                key_pem: pass_pem.to_string(),
                passphrase: Some(args[7].clone()),
            },
        })
        .expect("passphrase identity");

    let password_identity = vault
        .data
        .add_identity(&IdentityDraft {
            name: "live password".into(),
            username: username.clone(),
            auth: IdentityAuthDraft::Password {
                password: args[4].clone(),
            },
        })
        .expect("password identity");

    let mut key_host_id = None;
    for (name, identity) in [
        ("live-key", key_identity),
        ("live-passphrase", pass_identity),
        ("live-password", password_identity),
    ] {
        let id = vault
            .data
            .add_host(&HostDraft {
                name: name.into(),
                hostname: "127.0.0.1".into(),
                port: port.clone(),
                username: username.clone(),
                group: "Live test".into(),
                tags: "ssh".into(),
                identity_id: Some(identity),
            })
            .expect("seed host");
        if name == "live-key" {
            key_host_id = Some(id);
        }
    }
    // Same server reached through live-key as jump host (ProxyJump).
    let jump_id = vault
        .data
        .add_host(&HostDraft {
            name: "live-jump".into(),
            hostname: "127.0.0.1".into(),
            port: port.clone(),
            username: username.clone(),
            group: "Live test".into(),
            tags: "ssh, jump".into(),
            identity_id: Some(key_identity),
        })
        .expect("seed jump host");
    if let Some(host) = vault.data.hosts.iter_mut().find(|h| h.id == jump_id) {
        host.jump_host_ids = vec![key_host_id.expect("key host seeded")];
    }
    vault.save().expect("save vault");
    println!("seeded {} (recovery key: {recovery})", path.display());
}
