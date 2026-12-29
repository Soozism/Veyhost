//! Dev/live-test seed: create a throwaway vault whose hosts point at a
//! real local SSH server, for screenshot verification of the terminal
//! (Stage B). Throwaway credentials only — never a real vault.
//!
//! Usage: `cargo run -p veyhost-store --example seed_live -- \
//!   <data-dir> <vault-password> <port> <username> <login-password> \
//!   <key-file> <passphrase-key-file> <key-passphrase>`
//!
//! Creates hosts on 127.0.0.1:<port>: `live-key` (plain key),
//! `live-passphrase` (passphrase-protected key), `live-password`,
//! `live-jump` (same server through `live-key` as jump host),
//! `live-root` (same key, root login — the ops pages need it on
//! hosts where systemctl/journal are root-only), `offline-box`
//! (never connected; multi-host snippet honesty), plus seeded
//! snippets for the panel (issue #8).

use std::path::PathBuf;

use veyhost_store::{
    HostDraft, IdentityAuthDraft, IdentityDraft, SnippetDraft, VAULT_FILE_NAME, create_vault,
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
    // Root login with the same key (ops pages: systemctl and
    // the system journal are commonly root-only).
    let root_identity = vault
        .data
        .add_identity(&IdentityDraft {
            name: "live root key".into(),
            username: "root".into(),
            auth: IdentityAuthDraft::PrivateKey {
                key_pem: import_private_key_file(PathBuf::from(&args[5]).as_path(), None)
                    .expect("import plain key for root")
                    .to_string(),
                passphrase: None,
            },
        })
        .expect("root identity");
    vault
        .data
        .add_host(&HostDraft {
            name: "live-root".into(),
            hostname: "127.0.0.1".into(),
            port: port.clone(),
            username: "root".into(),
            group: "Live test".into(),
            tags: "ssh, ops".into(),
            identity_id: Some(root_identity),
        })
        .expect("seed root host");
    // A host that is never connected in the live run, so
    // multi-host snippet results show an honest not-connected
    // row beside the hosts that ran (issue #8).
    vault
        .data
        .add_host(&HostDraft {
            name: "offline-box".into(),
            hostname: "127.0.0.1".into(),
            port: "2299".into(),
            username: username.clone(),
            group: "Live test".into(),
            tags: "ssh".into(),
            identity_id: Some(password_identity),
        })
        .expect("seed offline host");
    // Snippets for the panel/run screenshots (issue #8): one
    // with a defaulted variable, one with a prompted variable,
    // one using only built-ins.
    for draft in [
        SnippetDraft {
            name: "Disk usage".into(),
            command: "df -h {{path=/}}".into(),
            description: "Filesystem usage for a path".into(),
            tags: "system, disk".into(),
        },
        SnippetDraft {
            name: "Recent journal errors".into(),
            command: "journalctl -p err -n {{lines=20}} --no-pager".into(),
            description: "Last error-priority journal entries".into(),
            tags: "logs, systemd".into(),
        },
        SnippetDraft {
            name: "Who am I here".into(),
            command: "echo \"{{user}}@{{host}} ({{hostname}}:{{port}})\" && hostname && uptime"
                .into(),
            description: "Built-in variables only".into(),
            tags: "system".into(),
        },
    ] {
        vault.data.add_snippet(&draft).expect("seed snippet");
    }
    vault.save().expect("save vault");
    println!("seeded {} (recovery key: {recovery})", path.display());
}
