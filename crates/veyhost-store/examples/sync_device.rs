//! Dev/live-verification driver for sync (issues #9/#10): drives one
//! device data dir against a real `veyhost-server`, so two dirs can
//! be synced both ways from the shell and the server DB inspected
//! for plaintext afterwards. Throwaway vaults only — passwords come
//! from argv, exactly like the other seed examples.
//!
//! Usage:
//!   sync_device <data-dir> <master-password> <command> [args]
//! Commands:
//!   create                     create the local vault
//!   seed                       add a host/identity/snippet + settings
//!   register <url> <email> <account-pw> <device-name>
//!   login    <url> <email> <account-pw> <device-name>
//!   adopt    <master-password-of-synced-vault>
//!   sync                       one delta sync round
//!   add-host <name> <hostname> <port>
//!   rename-host <old-name> <new-name>
//!   set-port <host-name> <port>
//!   delete-snippet <name>
//!   set-auto-lock <minutes|never>
//!   resolve <keep-mine|use-theirs>   resolve first conflict
//!   devices                    list devices
//!   passkey-enroll <label>     enroll a passkey (prints browser URL,
//!                              waits for the ceremony; issue #3)
//!   passkey-login <url> <device-name>
//!                              sign in with a passkey (prints URL)
//!   passkeys                   list enrolled passkeys
//!   revoke <device-id>
//!   sign-out
//!   show                       print hosts/snippets/settings/sync state
//!   team-create <name>         create a team vault (issue #24)
//!   team-share <team> <host>   copy a personal host into the team vault
//!   team-invite <team> <email> <viewer|editor|admin> [fingerprint]
//!                              without a fingerprint: print the
//!                              invitee's key fingerprint and stop
//!                              (issue #44); with it: confirm + invite
//!   team-accept [fingerprint]  same two-step for the inviter's key
//!   team-decline               decline the first pending invite
//!   team-role <team> <email> <viewer|editor|admin>
//!   team-remove <team> <email> remove member + rotate key
//!   team-cancel-invite <team> <email>
//!   team-edit-host <host> <port>  edit a host (Viewer must be refused)
//!   team-raw-push <team>       raw push bypassing client guards
//!   team-show                  invites, vaults, members, shared hosts

use std::path::PathBuf;

use veyhost_store::sync::{AdoptRequest, adopt_remote_vault, pending_count, resolve_conflict};
use veyhost_store::{
    HostDraft, IdentityAuthDraft, IdentityDraft, Role, SignInOutcome, SnippetDraft, SyncSnapshot,
    VAULT_FILE_NAME, create_vault, unlock_vault,
};

fn parse_role(text: &str) -> Role {
    match text {
        "viewer" => Role::Viewer,
        "editor" => Role::Editor,
        "admin" => Role::Admin,
        other => panic!("unknown role {other} (viewer|editor|admin)"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = PathBuf::from(
        args.first()
            .expect("usage: sync_device <dir> <master> <cmd>"),
    );
    let master = args.get(1).expect("master password").clone();
    let command = args.get(2).expect("command").clone();
    let rest = &args[3.min(args.len())..];
    let path = dir.join(VAULT_FILE_NAME);
    let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");

    if command == "create" {
        let (_vault, recovery) = create_vault(&path, &master).expect("create vault");
        println!("created vault, recovery key: {recovery}");
        return;
    }

    let mut vault = unlock_vault(&path, &master).expect("unlock vault");
    match command.as_str() {
        "seed" => {
            let identity_id = vault
                .data
                .add_identity(&IdentityDraft {
                    name: "deploy".into(),
                    username: "deploy".into(),
                    auth: IdentityAuthDraft::Password {
                        password: "ssh-secret-password".into(),
                    },
                })
                .expect("identity");
            vault
                .data
                .add_host(&HostDraft {
                    name: "api-prod-01".into(),
                    hostname: "secret-host.example.internal".into(),
                    port: "2222".into(),
                    username: "deploy".into(),
                    group: "Production".into(),
                    tags: "web".into(),
                    identity_id: Some(identity_id),
                })
                .expect("host");
            vault
                .data
                .add_snippet(&SnippetDraft {
                    name: "disk".into(),
                    command: "df -h".into(),
                    description: String::new(),
                    tags: String::new(),
                })
                .expect("snippet");
            vault.data.settings.auto_lock_minutes = Some(30);
            vault.save().expect("save");
            println!("seeded");
        }
        "register" | "login" => {
            let mut snapshot = SyncSnapshot::new(&vault);
            let outcome = runtime
                .block_on(snapshot.sign_in(
                    command == "register",
                    &rest[0],
                    &rest[1],
                    &rest[2],
                    &rest[3],
                ))
                .expect("sign in");
            vault.data = snapshot.data;
            vault.save().expect("save");
            match outcome {
                SignInOutcome::Synced(report) => println!("synced: {report:?}"),
                SignInOutcome::RemoteVaultExists(remote) => {
                    // Stash for the adopt command via a side file in
                    // the throwaway dir (wrapped key is ciphertext).
                    let stash = serde_json::json!({
                        "remote": serde_json::to_value(&remote).unwrap(),
                    });
                    std::fs::write(dir.join("remote-vault.json"), stash.to_string())
                        .expect("stash remote vault info");
                    println!("remote vault exists: {} (run adopt)", remote.vault_id);
                }
            }
        }
        "adopt" => {
            let stash: serde_json::Value =
                serde_json::from_slice(&std::fs::read(dir.join("remote-vault.json")).unwrap())
                    .unwrap();
            let remote: veyhost_store::VaultInfo =
                serde_json::from_value(stash["remote"].clone()).unwrap();
            let state = vault.data.sync.clone();
            let adopted = runtime
                .block_on(adopt_remote_vault(AdoptRequest {
                    path: &path,
                    server_url: &state.server_url,
                    email: state.email.as_deref().unwrap_or_default(),
                    account_id: state.account_id.expect("account id"),
                    token: state.token.as_deref().expect("token"),
                    device_id: state.device_id.expect("device id"),
                    device_name: &state.device_name,
                    remote: &remote,
                    master_password: &rest[0],
                }))
                .expect("adopt");
            println!(
                "adopted: {} hosts, {} snippets",
                adopted.data.hosts.len(),
                adopted.data.snippets.len()
            );
        }
        "sync" => {
            let mut snapshot = SyncSnapshot::new(&vault);
            let report = runtime.block_on(snapshot.sync_now()).expect("sync");
            vault.data = snapshot.data;
            vault.save().expect("save");
            println!("synced: {report:?}, pending {}", pending_count(&vault.data));
        }
        "add-host" => {
            vault
                .data
                .add_host(&HostDraft {
                    name: rest[0].clone(),
                    hostname: rest[1].clone(),
                    port: rest[2].clone(),
                    username: "deploy".into(),
                    group: String::new(),
                    tags: String::new(),
                    identity_id: None,
                })
                .expect("add host");
            vault.save().expect("save");
            println!("added host {}", rest[0]);
        }
        "rename-host" => {
            let host = vault
                .data
                .hosts
                .iter_mut()
                .find(|h| h.name == rest[0])
                .expect("host exists");
            host.name = rest[1].clone();
            vault.save().expect("save");
            println!("renamed {} -> {}", rest[0], rest[1]);
        }
        "set-port" => {
            let host = vault
                .data
                .hosts
                .iter_mut()
                .find(|h| h.name == rest[0])
                .expect("host exists");
            host.port = rest[1].parse().expect("port");
            vault.save().expect("save");
            println!("port {} = {}", rest[0], rest[1]);
        }
        "delete-snippet" => {
            let id = vault
                .data
                .snippets
                .iter()
                .find(|s| s.name == rest[0])
                .expect("snippet exists")
                .id;
            vault.data.delete_snippet(id).expect("delete snippet");
            vault.save().expect("save");
            println!("deleted snippet {}", rest[0]);
        }
        "set-auto-lock" => {
            vault.data.settings.auto_lock_minutes = if rest[0] == "never" {
                None
            } else {
                Some(rest[0].parse().expect("minutes"))
            };
            vault.save().expect("save");
            println!("auto-lock = {}", rest[0]);
        }
        "resolve" => {
            let id = vault.data.sync.conflicts.first().expect("a conflict").id;
            assert!(resolve_conflict(
                &mut vault.data,
                id,
                rest[0] == "keep-mine"
            ));
            vault.save().expect("save");
            println!("resolved ({})", rest[0]);
        }
        "devices" => {
            let snapshot = SyncSnapshot::new(&vault);
            let devices = runtime.block_on(snapshot.list_devices()).expect("devices");
            for device in devices {
                println!(
                    "{} {} revoked={} last_seen={:?}",
                    device.device_id, device.name, device.revoked, device.last_seen_at
                );
            }
        }
        "revoke" => {
            let snapshot = SyncSnapshot::new(&vault);
            let id: uuid::Uuid = rest[0].parse().expect("device id");
            runtime
                .block_on(snapshot.revoke_device(id))
                .expect("revoke");
            println!("revoked {id}");
        }
        "passkey-enroll" => {
            let snapshot = SyncSnapshot::new(&vault);
            runtime
                .block_on(snapshot.enroll_passkey(&rest[0], |url, code| {
                    println!("PASSKEY_URL {url}");
                    println!("PASSKEY_CODE {code}");
                    Ok(())
                }))
                .expect("enroll passkey");
            println!("passkey enrolled");
        }
        "passkey-login" => {
            let mut snapshot = SyncSnapshot::new(&vault);
            let outcome = runtime
                .block_on(
                    snapshot.sign_in_with_passkey(&rest[0], &rest[1], |url, code| {
                        println!("PASSKEY_URL {url}");
                        println!("PASSKEY_CODE {code}");
                        Ok(())
                    }),
                )
                .expect("passkey login");
            vault.data = snapshot.data;
            vault.save().expect("save");
            println!("passkey login: {outcome:?}");
        }
        "passkeys" => {
            let snapshot = SyncSnapshot::new(&vault);
            let passkeys = runtime
                .block_on(snapshot.list_passkeys())
                .expect("passkeys");
            for passkey in passkeys {
                println!(
                    "passkey {} label={:?} created={} last_used={:?}",
                    passkey.id, passkey.label, passkey.created_at, passkey.last_used_at
                );
            }
        }
        "sign-out" => {
            let mut snapshot = SyncSnapshot::new(&vault);
            runtime.block_on(snapshot.sign_out());
            vault.data = snapshot.data;
            vault.save().expect("save");
            println!("signed out");
        }
        "team-create" => {
            let mut snapshot = SyncSnapshot::new(&vault);
            let id = runtime
                .block_on(snapshot.create_team_vault(&rest[0]))
                .expect("create team vault");
            vault.data = snapshot.data;
            vault.save().expect("save");
            println!("created team vault {} ({id})", rest[0]);
        }
        "team-share" => {
            let team_id = vault
                .data
                .team_vaults
                .iter()
                .find(|v| v.name == rest[0])
                .expect("team vault exists")
                .vault_id;
            let host_id = vault
                .data
                .hosts
                .iter()
                .find(|h| h.name == rest[1] && h.vault_id == vault.data.vault.id)
                .expect("personal host exists")
                .id;
            let mut snapshot = SyncSnapshot::new(&vault);
            let shared = runtime
                .block_on(snapshot.share_host(team_id, host_id))
                .expect("share host");
            vault.data = snapshot.data;
            vault.save().expect("save");
            println!("shared {} into {} as {shared}", rest[1], rest[0]);
        }
        "team-invite" => {
            let team_id = vault
                .data
                .team_vaults
                .iter()
                .find(|v| v.name == rest[0])
                .expect("team vault exists")
                .vault_id;
            let mut snapshot = SyncSnapshot::new(&vault);
            let check = runtime
                .block_on(snapshot.prepare_invite(team_id, &rest[1], parse_role(&rest[2])))
                .expect("prepare invite");
            println!(
                "invitee {} key {} pin={:?}",
                check.email, check.fingerprint, check.pin_status
            );
            if rest.len() < 4 {
                println!("verify out-of-band, then re-run with the fingerprint to invite");
            } else {
                let confirmed = rest[3..].join(" ");
                runtime
                    .block_on(snapshot.invite_member(
                        team_id,
                        &rest[1],
                        parse_role(&rest[2]),
                        &confirmed,
                    ))
                    .expect("invite member");
                vault.data = snapshot.data;
                vault.save().expect("save");
                println!("invited {} to {} as {}", rest[1], rest[0], rest[2]);
            }
        }
        "team-accept" | "team-decline" => {
            let mut snapshot = SyncSnapshot::new(&vault);
            // Refresh first so the invite list is current.
            runtime
                .block_on(snapshot.refresh_team())
                .expect("refresh team");
            let invite = snapshot
                .data
                .team_invites
                .first()
                .expect("a pending invite")
                .clone();
            if command == "team-accept" {
                let check = runtime
                    .block_on(snapshot.prepare_accept_invite(invite.vault_id))
                    .expect("prepare accept");
                println!(
                    "inviter {} key {} pin={:?}",
                    check.email, check.fingerprint, check.pin_status
                );
                if rest.is_empty() {
                    println!("verify out-of-band, then re-run with the fingerprint to accept");
                    vault.data = snapshot.data;
                    vault.save().expect("save");
                    return;
                }
                let confirmed = rest.join(" ");
                runtime
                    .block_on(snapshot.accept_invite(invite.vault_id, &confirmed))
                    .expect("accept invite");
                println!(
                    "accepted invite from {:?} as {}",
                    invite.invited_by_email,
                    invite.role.label()
                );
            } else {
                runtime
                    .block_on(snapshot.decline_invite(invite.vault_id))
                    .expect("decline invite");
                println!("declined invite from {:?}", invite.invited_by_email);
            }
            vault.data = snapshot.data;
            vault.save().expect("save");
        }
        "team-role" | "team-remove" | "team-cancel-invite" => {
            let state = vault
                .data
                .team_vaults
                .iter()
                .find(|v| v.name == rest[0])
                .expect("team vault exists")
                .clone();
            let account_id = state
                .members
                .iter()
                .find(|m| m.email == rest[1])
                .expect("member exists")
                .account_id;
            let mut snapshot = SyncSnapshot::new(&vault);
            match command.as_str() {
                "team-role" => {
                    runtime
                        .block_on(snapshot.change_member_role(
                            state.vault_id,
                            account_id,
                            parse_role(&rest[2]),
                        ))
                        .expect("change role");
                    println!("{} is now {} in {}", rest[1], rest[2], rest[0]);
                }
                "team-remove" => {
                    runtime
                        .block_on(snapshot.remove_member(state.vault_id, account_id))
                        .expect("remove member + rotate");
                    println!("removed {} from {} (key rotated)", rest[1], rest[0]);
                }
                _ => {
                    runtime
                        .block_on(snapshot.cancel_invite(state.vault_id, account_id))
                        .expect("cancel invite");
                    println!("cancelled invite for {} in {}", rest[1], rest[0]);
                }
            }
            vault.data = snapshot.data;
            vault.save().expect("save");
        }
        "team-edit-host" => {
            // Edit through the data layer: a Viewer must be refused
            // here, before any network call.
            let host = vault
                .data
                .hosts
                .iter()
                .find(|h| h.name == rest[0])
                .expect("host exists")
                .clone();
            let mut draft = HostDraft::from_host(&vault.data, &host);
            draft.port = rest[1].clone();
            match vault.data.update_host(host.id, &draft) {
                Ok(()) => {
                    vault.save().expect("save");
                    println!("edited {} port = {}", rest[0], rest[1]);
                }
                Err(e) => {
                    println!("edit refused: {e}");
                    std::process::exit(3);
                }
            }
        }
        "team-raw-push" => {
            // Bypass every client guard and push a garbage envelope
            // straight at the server: role enforcement there must
            // still reject a Viewer.
            let state = vault
                .data
                .team_vaults
                .iter()
                .find(|v| v.name == rest[0])
                .expect("team vault exists")
                .clone();
            let client =
                veyhost_sync::client::SyncClient::new(&vault.data.sync.server_url).unwrap();
            let token = vault.data.sync.token.clone().expect("signed in");
            let envelope = veyhost_sync::RecordEnvelope {
                id: uuid::Uuid::new_v4(),
                vault_id: state.vault_id,
                kind: veyhost_sync::RecordKind::Host,
                format_version: veyhost_sync::RECORD_FORMAT_CURRENT,
                revision: 0,
                base_revision: 0,
                deleted: false,
                nonce_b64: "bm9uY2U=".into(),
                ciphertext_b64: "Y2lwaGVydGV4dA==".into(),
                updated_at: chrono::Utc::now(),
                updated_by_device: vault.data.sync.device_id.expect("device id"),
            };
            let result = runtime.block_on(client.push(
                &token,
                &veyhost_sync::PushRequest {
                    vault_id: state.vault_id,
                    records: vec![envelope],
                    key_epoch: Some(state.key_epoch),
                },
            ));
            match result {
                Ok(_) => println!("raw push ACCEPTED (role {})", state.role.label()),
                Err(e) => {
                    println!("raw push rejected: {e}");
                    std::process::exit(4);
                }
            }
        }
        "team-show" => {
            for invite in &vault.data.team_invites {
                println!(
                    "invite vault={} from={:?} role={}",
                    invite.vault_id,
                    invite.invited_by_email,
                    invite.role.label()
                );
            }
            for state in &vault.data.team_vaults {
                println!(
                    "team {} ({}) role={} epoch={} members={}",
                    state.name,
                    state.vault_id,
                    state.role.label(),
                    state.key_epoch,
                    state.members.len()
                );
                for member in &state.members {
                    println!(
                        "  member {} role={} status={:?}",
                        member.email,
                        member.role.label(),
                        member.status
                    );
                }
                for host in vault.data.team_hosts(state.vault_id) {
                    println!(
                        "  shared host {} {}:{}",
                        host.name, host.hostname, host.port
                    );
                }
                if let Some(blocked) = &state.push_blocked {
                    println!("  push blocked: {blocked}");
                }
            }
            if vault.data.team_vaults.is_empty() && vault.data.team_invites.is_empty() {
                println!("no team vaults or invites");
            }
        }
        "show" => {
            for host in &vault.data.hosts {
                println!(
                    "host {} {}:{} user={:?}",
                    host.name, host.hostname, host.port, host.username
                );
            }
            for snippet in &vault.data.snippets {
                println!("snippet {} = {}", snippet.name, snippet.command);
            }
            println!("identities {}", vault.data.identities.len());
            println!("auto_lock {:?}", vault.data.settings.auto_lock_minutes);
            let state = &vault.data.sync;
            println!(
                "sync signed_in={} email={:?} device={:?} revision={} pending={} conflicts={}",
                state.signed_in(),
                state.email,
                state.device_id,
                state.last_revision,
                pending_count(&vault.data),
                state.conflicts.len()
            );
            for conflict in &state.conflicts {
                println!(
                    "conflict {} fields={:?}",
                    conflict.label,
                    conflict.fields.iter().map(|f| &f.field).collect::<Vec<_>>()
                );
            }
        }
        other => panic!("unknown command {other}"),
    }
}
