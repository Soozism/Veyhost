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
    // Issue #3 identities for Keys-page screenshots: a CA-signed
    // certificate identity (throwaway fixture CA, same as the store
    // tests) and a FIDO2 security-key handle fixture (no real
    // authenticator exists for it; it only renders the row).
    vault
        .data
        .add_identity(&IdentityDraft {
            name: "deploy cert".into(),
            username: "deploy".into(),
            auth: IdentityAuthDraft::Certificate {
                key_pem: FIXTURE_USER_KEY.into(),
                certificate: FIXTURE_CERT.into(),
                passphrase: None,
            },
        })
        .expect("certificate identity");
    vault
        .data
        .add_identity(&IdentityDraft {
            name: "yubikey".into(),
            username: "deploy".into(),
            auth: IdentityAuthDraft::SecurityKey {
                key_pem: sk_fixture_pem(),
                passphrase: None,
                certificate: None,
            },
        })
        .expect("security-key identity");
    vault.save().expect("save vault");
    println!("seeded {} (recovery key: {recovery})", path.display());
}

const FIXTURE_USER_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
    QyNTUxOQAAACAQxQP12E3R5kagc/11VamAhL50VjGHBfRA/GKIbf7vBgAAAJAuQxvxLkMb\n\
    8QAAAAtzc2gtZWQyNTUxOQAAACAQxQP12E3R5kagc/11VamAhL50VjGHBfRA/GKIbf7vBg\n\
    AAAEA8fnFOFi+7eMP9aUrg/2GHsqpz56x6XnPvFW3OzvTr5RDFA/XYTdHmRqBz/XVVqYCE\n\
    vnRWMYcF9ED8Yoht/u8GAAAADGZpeHR1cmUtdXNlcgE=\n\
    -----END OPENSSH PRIVATE KEY-----\n";
const FIXTURE_CERT: &str = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAID/AHBaX26XX7gQpJmmR/y3smEz/VJVcxING6qeHoY4/AAAAIBDFA/XYTdHmRqBz/XVVqYCEvnRWMYcF9ED8Yoht/u8GAAAAAAAAACoAAAABAAAADmZpeHR1cmUta2V5LWlkAAAAEQAAAAZkZXBsb3kAAAADb3BzAAAAAF4L4QAAAAAA9IZXAAAAAAAAAACCAAAAFXBlcm1pdC1YMTEtZm9yd2FyZGluZwAAAAAAAAAXcGVybWl0LWFnZW50LWZvcndhcmRpbmcAAAAAAAAAFnBlcm1pdC1wb3J0LWZvcndhcmRpbmcAAAAAAAAACnBlcm1pdC1wdHkAAAAAAAAADnBlcm1pdC11c2VyLXJjAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIKQe9Uqlq35k7pWOFYpa9FnFzMYFumvyge81n1IK+zFIAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEALZDbs343xFI4ONz42G9aZCAr7ABan8TNSWNKsKNTmOtOtGjfHDJWIk2AYzGK+FwcM71dxyYTER/TAdarO2pgC fixture-user";

fn sk_fixture_pem() -> String {
    use ssh_key::private::{KeypairData, SkEd25519};
    use ssh_key::public::{Ed25519PublicKey, SkEd25519 as SkEd25519Public};
    use ssh_key::{LineEnding, PrivateKey};
    let public = SkEd25519Public::new(Ed25519PublicKey([7u8; 32]), "ssh:");
    let sk = SkEd25519::new(public, 0x01 | 0x04, vec![9u8; 32]).expect("sk fixture");
    PrivateKey::new(KeypairData::SkEd25519(sk), "fixture-sk")
        .expect("sk key")
        .to_openssh(LineEnding::LF)
        .expect("sk pem")
        .to_string()
}
