# Veyhost sync: protocol, security model, self-hosting

Stage 1 Sync (issues #9/#10) wires the existing `veyhost-server` and
`veyhost-sync` crates into the app: account register/login, device
registration/list/revoke, and zero-knowledge end-to-end encrypted
vault sync between devices. This document is the operator and
protocol reference; `docs/design.md` records the product decisions.

## Security model

- Each vault has a random 256-bit **vault key**. Every record
  (vault meta, groups, tags, identities incl. passwords/keys, hosts,
  known hosts, snippets, settings) is encrypted on the device with
  XChaCha20-Poly1305 under the vault key. Record format **v2**
  (issue #45) binds vault (scope), record id, kind, deleted flag
  and `base_revision` into the AEAD AAD
  (`veyhost/record/v2/<vault>/<id>/<kind>/<deleted>/base-<rev>`)
  and repeats them inside the encrypted wrapper, which the client
  checks field by field; tombstones are encrypted wrappers with a
  null body. A malicious server therefore cannot forge a delete,
  transplant a record between kinds/ids/vaults (personal-only
  kinds such as known-host pins are refused inside team vaults),
  or replay an old version: per-record revisions are monotonic on
  the client and the authenticated `base_revision` chain rejects
  resurrected credentials/pins and rollbacks however the server
  inflates revision numbers. (The server-assigned revision itself
  cannot be in the AAD — it does not exist when the client
  encrypts — so `base_revision` is the authenticated link.) Record
  names and hostnames are inside the ciphertext.
- The vault key is uploaded only **wrapped**: encrypted under a KEK
  derived from the master password with Argon2id, plus a second slot
  wrapped by the recovery key. The **master password and vault key
  never leave a device**. A second device downloads the wrapped key
  and unwraps it locally after the user types the master password;
  a wrong password fails AEAD authentication before anything local
  is touched.
- The **account password** is separate: it only authenticates to the
  sync server (Argon2id-hashed there) and cannot decrypt anything.
  Losing it does not lose the vault; losing the master password and
  recovery key does, by design.
- Sessions are random 256-bit bearer tokens; the server stores only
  their SHA-256 hashes. Tokens expire after 30 days and are bound to
  a registered device, so revoking a device deletes exactly its
  sessions and it can no longer sync. The client stores its token
  inside the encrypted vault payload.
- The server sees: account email, device names, vault/record ids,
  record kinds, revisions, ciphertext sizes and timestamps. It never
  sees hostnames, usernames, passwords, keys or the master password,
  and it never connects to users' servers — SSH always happens from
  the client device. Nothing secret is logged server-side (internal
  errors log the error only) or client-side.

## Protocol

Offline-first delta sync. The local encrypted vault is the source of
truth on each device; sync runs on unlock, after local mutations
(debounced), every 60 s while signed in, and on demand ("Sync now").
Failures only update the status bar (`Sync offline · N pending`);
local work is never blocked.

Per record the client keeps the server `revision` and the
last-synced JSON ("base") inside the encrypted payload. A record is
dirty when its JSON differs from base; deleting a synced record
pushes an authenticated **tombstone**. Legacy format-v1 records
(AAD bound only vault+id, unauthenticated tombstones) are never
silently accepted: each vault gets one migration audit pull from
revision 0, v1 records identical to the locally trusted base are
re-pushed as v2, and any other v1 record is refused with
instructions to sync from a device that already has the vault
first (the server likewise rejects new v1 pushes; an old server
that drops the v2 fields fails closed on the client). One sync
round is pull → merge → push dirty
→ pull again (to catch interleaved pushes), looping while merges
produce new dirty records.

- `POST /v1/accounts/register|login|logout`
- `POST /v1/devices` (register or re-bind), `GET /v1/devices`,
  `DELETE /v1/devices/{id}` (revoke)
- `POST /v1/vaults` (create / update wrapped-key slots),
  `GET /v1/vaults`
- `POST /v1/sync/push` — per-record `accepted{revision}` or
  `conflict{server}` when `base_revision` is stale; the server never
  silently overwrites. Batches are capped (1000 records, ~768 KiB
  ciphertext each, 16 MiB body).
- `POST /v1/sync/pull` — records newer than `since_revision`,
  paged at 1000 with `has_more`.

Conflicts: when both sides changed a record since base, fields merge
(`merge_json_fields`). Disjoint field edits merge automatically;
same-field edits (and edit-vs-delete) become a conflict in
Settings → Sync showing Mine/Theirs per field (secret fields
masked), with **Keep mine** / **Use theirs**. Auto-merged fields
survive either choice; nothing is silently dropped. The status bar
shows `Sync conflict · N to resolve in Settings`.

Second device: sign in; if the account already syncs a different
vault, the app offers to replace the local vault with the synced
one (explicit confirm + master password of the synced vault). The
local vault file is replaced atomically only after the password
unwraps the key and all records decrypt.

Not synced: session logs, terminal scrollback, monitoring history,
appearance theme (device-local), tunnels/workspaces/notes (not yet
modelled in the local vault). Realtime WebSocket notification
and rotating tokens are later issues. Passkey sign-in (issue #3) and
team vaults (issue #24) are documented below.

## Team vaults (issue #24)

Shared vaults for a team, with the same zero-knowledge guarantee:
the server stores member emails, roles, sharing **public** keys and
ciphertext. It never sees the team vault name (inside the encrypted
meta record), the team key, hostnames or secrets.

### Keys

- Each account has an X25519 **sharing keypair**, generated on
  first sign-in. The secret lives only inside the encrypted
  personal vault and syncs between the account's own devices as a
  personal-vault record (`TeamIdentity`), so every device can
  unwrap team keys; the public half is published to the server
  (`PUT /v1/accounts/sharing-key`). Replacing a published key is
  refused while team memberships exist, because wrapped keys
  addressed to the old key would be stranded — unless it is the
  explicit recovery flow below.
- Each team vault has its own random 256-bit key. Records (meta,
  groups, tags, identities, hosts, snippets — not settings or
  known-host pins, which stay personal) are encrypted with it
  exactly like personal records, and sync through the same
  push/pull delta machinery under the team `vault_id`. Locally
  they live in the same host/identity lists with the team
  `vault_id`, so shared hosts appear on the Hosts page with a
  `Team name · Role` badge.
- The team key is stored on the server once per member, **wrapped**
  for that member: ephemeral-static X25519 ECDH + HKDF-SHA256
  (salt = both public keys, info/AAD bound to
  `vault/epoch/account`) + XChaCha20-Poly1305. A wrapped blob
  cannot be replayed into another vault, epoch or member slot, and
  small-order public keys are refused at wrap time.

### Roles

| Role | Read/connect | Edit records | Invite / change / remove |
|---|---|---|---|
| Owner | yes | yes | anyone except granting Owner |
| Admin | yes | yes | Editors and Viewers only |
| Editor | yes | yes | no |
| Viewer | yes | **no** | no |

Exactly one Owner per vault; the Owner cannot be removed or
demoted (ownership transfer is not in this stage). Enforcement is
triple: the UI hides what a role cannot do, the data layer refuses
Viewer mutations (`ensure_can_edit_vault`), and the server rejects
a Viewer push with 403 even from a raw client. Honest limit
(issue #56): every active member holds the same symmetric team
key, so read access is cryptographic but write restriction is an
access rule, not separate cryptography — a Viewer who extracts
the key could forge record ciphertext, and only the server's role
check (plus honest clients) stops it being accepted; there is no
per-member record signing yet, so a malicious server colluding
with a Viewer could inject forged records. Pushes also carry
the key epoch; a stale epoch is a 409, so old-key ciphertext can
never be stored after a rotation. A member downgraded to Viewer
with unsynced edits keeps them locally, visibly blocked — never
silently dropped or pushed.

### Invite by email, accept, decline

Inviting needs the invitee's sharing public key, looked up by
account email (`GET /v1/accounts/sharing-key?email=…`, authenticated;
unknown email and no-key-yet return the same 404). The invitee must
have signed in once so a key exists. Because the key comes from
the server, it is **pinned before anything is wrapped for it**
(issue #44): the inviter is shown the key's SHA-256 fingerprint
(`SHA256:AB12 CD34 …`), compares it with the invitee out-of-band,
and explicitly confirms; only then does the client re-fetch the
key, refuse if it differs from the confirmed/pinned one, wrap the
current team key for it, and store the pin in the encrypted vault
(device-local, never synced — a synced pin store could be rolled
back, and each device confirming once is the point). Accepting an
invite is symmetric: the inviter's fingerprint is shown, confirmed
and pinned before acceptance. A different key for a pinned account
afterwards is a hard block at invite, accept, rotation and sync;
the only way past it is explicitly forgetting the pin (Members →
Forget pin) after out-of-band verification, then confirming the
new fingerprint from scratch. The server stores the blob
with `status=invited` and releases **neither the wrapped key nor
any record** until the invitee accepts. The invite shows the
inviter and offered role; the vault name stays encrypted until
acceptance. Declining (or the inviter cancelling) deletes the row
and blob — the key was never handed out, so no rotation is needed.

### Removal = atomic key rotation

Removing an active member is one server transaction
(`POST /v1/team-vaults/{id}/members/{account}/remove`): the remover
syncs first (pending edits/conflicts abort the removal), generates
a fresh team key, re-encrypts **every live record** under it (each
with `base_revision` = the revision it replaces, so a concurrent
edit aborts instead of being clobbered), wraps the new key for
every remaining member (invited members included) — only for keys
pinned on the remover's device (issue #44; an unpinned or changed
member key blocks the rotation until it is verified and pinned
under Members), and the server
verifies the record set is exactly the live set and the wraps cover
exactly the remaining members before writing anything. Then, in one
transaction: re-encrypted records with new revisions, epoch + 1,
wrapped keys replaced, membership deleted. The removed member
keeps the old key, which decrypts nothing written after the
rotation; their next sync purges the local copy with a notice.
Secrets a member already copied cannot be taken back — the removal
confirmation says so; rotate those credentials too if it matters.
Demoting an active member rotates exactly like removal (issue
#56), except the new key is wrapped for every member including
the demoted one at their new role, and the role change rides in
the same transaction (`PUT …/role` with a rotation payload; the
server refuses an active demotion without one). Their old-epoch
key then decrypts and forges nothing written after the demotion
beyond what their new role is served. Promotions and invited
members do not rotate: no key was held at a higher privilege.

### Sharing-key recovery

A lost sharing secret used to brick every membership (wrapped
keys address a key nobody can use; the Owner could not even be
removed and re-invited). Recovery (issue #56): the account
explicitly replaces its published key
(`PUT /v1/accounts/sharing-key` with `replace_existing`), which
by itself grants nothing — then an owner/admin of each vault
verifies the new fingerprint out-of-band (forgetting the old pin
first if one exists) and re-wraps that vault's current key for
it (`PUT …/members/{account}/wrapped-key`, Members → Re-wrap
key). If the old secret may be *compromised* rather than lost,
recovery is the wrong tool: removal + re-invite rotates every
vault key instead.

Endpoints: `PUT|GET /v1/accounts/sharing-key`,
`POST|GET /v1/team-vaults`, `GET /v1/team-vaults/{id}`,
`POST /v1/team-vaults/{id}/members` (invite),
`POST /v1/team-vaults/{id}/accept|decline`,
`PUT /v1/team-vaults/{id}/members/{account}/role`,
`DELETE /v1/team-vaults/{id}/members/{account}` (cancel invite),
`POST /v1/team-vaults/{id}/members/{account}/remove` (rotate),
`PUT /v1/team-vaults/{id}/members/{account}/wrapped-key` (re-wrap
after sharing-key recovery).
Caps: 50 owned team vaults per account, 100 members per vault.
Sharing a host copies it (with its identity, group and tags,
remapped to fresh ids) into the team vault; the personal original
stays private. Jump-host references are not shared.

Not in this stage: ownership transfer, leaving a vault yourself
(an owner/admin removes you, which is what rotates), inviting
emails without an account, per-record permissions, and a host-form
vault picker (Editors share existing hosts in, then edit them in
place; new team hosts are added by sharing).

## Self-hosting

One binary + one SQLite file by default, or PostgreSQL when
`VEYHOST_DATABASE_URL` points at one (issue #84); hosted and
self-hosted run the same protocol and the same schema either way.
The client server URL is in Settings → Sync, defaulting to
`https://sync.veyhost.app`. For a one-command PostgreSQL stack see
`docker-compose.yml` at the repository root (issue #85):

```sh
cp .env.example .env   # set POSTGRES_PASSWORD (openssl rand -hex 32)
chmod 600 .env
docker compose up -d --build
curl http://127.0.0.1:8787/health   # {"status":"ok","database":"postgres",...}
```

The stack: `server` (built from the root `Dockerfile`, non-root,
read-only rootfs, all capabilities dropped) and `postgres`
(`postgres:17-alpine`, named volume `postgres-data`, never
published to the host — it sits on an internal network only the
server can reach). Both services have healthchecks (`/health`,
which verifies the database connection, and `pg_isready`), and
the server waits for PostgreSQL to be healthy before starting.
The server port binds `127.0.0.1:${VEYHOST_PORT:-8787}` by
default: terminate HTTPS in a reverse proxy in front of it, or
set `VEYHOST_BIND_ADDR=0.0.0.0` to expose plain HTTP
deliberately. Registration is open in the stack so the first
account can be created; set `VEYHOST_ALLOW_REGISTRATION=0` in
`.env` and re-run `docker compose up -d` once your accounts
exist. The image alone also runs standalone with SQLite in a
volume (`docker run -v veyhost-data:/var/lib/veyhost -p
127.0.0.1:8787:8787 veyhost-server`); its built-in healthcheck
speaks plain HTTP, so override it if you terminate TLS in the
server itself (`VEYHOST_TLS_CERT`/`VEYHOST_TLS_KEY`).

Operations: back up with
`docker compose exec postgres pg_dump -U veyhost veyhost > backup.sql`
(and test restoring it); upgrade by pulling/building the new
image and `docker compose up -d` — schema migrations run at
server startup, and the PostgreSQL major version is pinned in
the compose file, so a major upgrade is a deliberate
dump/restore, never a surprise. `docker compose down` keeps the
volumes; `down -v` deletes the database.

```sh
cargo run -p veyhost-server            # 127.0.0.1:8787, ./veyhost-server.db
VEYHOST_BIND=0.0.0.0:8787 \
VEYHOST_DB=/var/lib/veyhost/server.db \
VEYHOST_TLS_CERT=/etc/veyhost/cert.pem \
VEYHOST_TLS_KEY=/etc/veyhost/key.pem \
VEYHOST_ALLOW_REGISTRATION=0 \
  veyhost-server

# PostgreSQL instead of SQLite:
VEYHOST_BIND=0.0.0.0:8787 \
VEYHOST_DATABASE_URL='postgres://veyhost:secret@db.internal:5432/veyhost?sslmode=require' \
  veyhost-server
```

| Variable | Default | Meaning |
|---|---|---|
| `VEYHOST_BIND` | `127.0.0.1:8787` | Listen address |
| `VEYHOST_DATABASE_URL` | unset | Database selection: `postgres://…` / `postgresql://…` (or libpq `host=… dbname=… user=…`) for PostgreSQL, `sqlite:///path` for SQLite. `DATABASE_URL` is a fallback spelling. The URL is never logged. |
| `VEYHOST_DB` | `veyhost-server.db` | SQLite path, used when no database URL is set |
| `VEYHOST_DB_POOL_SIZE` | `4` | PostgreSQL connection pool size (1–16); SQLite is always 1 (single writer) |
| `VEYHOST_TLS_CERT` + `VEYHOST_TLS_KEY` | unset | PEM chain + key; both or neither (one alone is a startup error, never a silent downgrade). Terminates TLS natively (rustls). |
| `VEYHOST_ALLOW_REGISTRATION` | open | `0`/`false`/`no` closes registration for private installs |
| `VEYHOST_RP_ID` + `VEYHOST_RP_ORIGIN` | derived from Host | WebAuthn relying party for passkey login |

PostgreSQL notes:

- The schema is created/migrated in place at startup, same as
  SQLite. The database and role must already exist; the server
  needs DDL rights on its schema (it creates tables/indexes and
  adds columns on upgrade).
- Startup retries the connection for ~30s (database still
  starting, DNS not ready), but fails immediately on auth or
  missing-database errors. If the connection later dies while
  idle (restart/failover), the next request reconnects; a request
  in flight during the drop fails once and is never replayed.
- `sslmode=require` uses TLS with Mozilla roots (rustls, no
  OpenSSL) and never falls back to plaintext; the default
  `prefer` falls back only when the server refuses TLS;
  `sslmode=disable` is for private networks (the compose stack).
  A private CA (`sslrootcert`) is not supported yet — put the
  database on a private network instead of weakening verification.
- A connection pool per server process (`VEYHOST_DB_POOL_SIZE`,
  default 4): each handler checks one connection out for its
  whole unit of work, so transactions stay pinned to one
  connection while independent handlers run concurrently. There
  is no process-wide handler mutex any more. Multiple server
  processes may share one PostgreSQL:
  push and key rotation lock the vault row (`SELECT … FOR
  UPDATE`) inside their transaction, so revision allocation and
  epoch checks stay correct across processes. Rate limits,
  Argon2 concurrency and quota checks are per-process, so with N
  processes those ceilings are effectively N× — size them
  accordingly. Never run multiple processes against one SQLite
  file.
- `GET /health` returns 200 only when the database answers
  (`{"status":"ok","database":"postgres"|"sqlite",…}`), 503
  otherwise — use it for container/systemd healthchecks.

Without native TLS, put a reverse proxy (Caddy/nginx) in front for
anything beyond localhost/LAN: records stay end-to-end encrypted
either way, but account passwords and bearer tokens need TLS on
untrusted networks. Plain `http://` URLs are accepted by the client
only for provably local hosts (localhost, `*.local`, loopback /
private / link-local IP literals); http to a public host is refused
so the account password and token never go out in cleartext, and
redirects that downgrade https or change host are not followed.

Hardening built in: Argon2id account passwords (verified off the
DB lock, on the blocking pool, at most 4 concurrently), hashed
device-bound session tokens that fail closed on missing/corrupt
expiry and are pruned/capped per account, login rate limit (10
failures / 15 min per email+IP, dummy-hash verify for unknown
emails), register rate limit (20/hour/IP), bounded rate-limit maps,
per-account quotas (personal/team vaults, devices, sessions,
passkeys, members) and per-vault record/byte quotas, byte-budgeted
pull pages, body/record caps, poison-recovering locks so one
panicking request cannot wedge the server, `Cache-Control:
no-store` + `X-Content-Type-Options: nosniff`, sync endpoints
require a device-bound session and records must name that device.

Back up the database like any database (SQLite file plus `-wal`,
or `pg_dump`); it contains only ciphertext, but losing it loses
the synced copies (devices keep their local vaults and re-push on
next sync after re-registering).

## SQLite or PostgreSQL

SQLite (bundled) keeps self-hosting to one binary + one file and
is plenty for personal/small-team sync. PostgreSQL is for hosted
scale and managed-database operations (backups, failover,
monitoring). Both run the identical schema and handler code
(`crates/veyhost-server/src/db.rs` is the only dialect-aware
layer): TEXT ids/timestamps, BIGINT counters/flags, `ON CONFLICT`
upserts. Rows are therefore byte-identical between backends.

Migrating SQLite → PostgreSQL is a one-shot row copy, no
decryption needed (everything is opaque ciphertext):

1. Start the server once against the empty PostgreSQL database
   so it creates the schema, then stop it.
2. Copy tables in foreign-key order — `accounts`, `devices`,
   `sessions`, `vaults`, `vault_members`, `records`,
   `passkey_credentials`, `passkey_tickets` — e.g. per table
   `sqlite3 -csv server.db "SELECT * FROM accounts" > accounts.csv`
   then `psql "$VEYHOST_DATABASE_URL" -c "\copy accounts FROM
   'accounts.csv' CSV"`. Column order is the same on both sides;
   verify row counts per table before switching over.
3. Point `VEYHOST_DATABASE_URL` at PostgreSQL and start the
   server. Keep the SQLite file as the rollback until clients
   have synced against the new backend.

## Verification

- `cargo test` — server flow (register/login/rate-limit/devices/
  revoke/vault ownership/push-pull-conflict), client URL rules, and
  a two-device engine test against the real server: register+push
  on A, adopt on B (wrong master password refused), edits both ways,
  disjoint field merge, same-field conflict + resolution, tombstone,
  device revoke, and a plaintext scan of the server DB file.
- Live: `crates/veyhost-store/examples/sync_device.rs` drives two
  data dirs against a running server from the shell (create/seed/
  register/login/adopt/sync/edit/resolve/devices/revoke/show), after
  which `grep -a` over `server.db` (+WAL) proves no plaintext
  hostnames, names, passwords or tokens. Screenshots:
  `docs/screenshots/stage-sync-{signed-out,conflict}-{dark,light}.png`
  and `stage-sync-devices-dark.png`.
- Team vaults: a two-account engine test against the real server
  (owner shares a host, invite withheld until accept, Viewer edit
  refused by the data layer and raw push rejected 403 by the
  server, Editor edit syncs back, removal rotates to epoch 2, the
  old key decrypts no post-rotation record, removed member purged
  with a notice, decline/cancel need no rotation, plaintext scan
  incl. the team vault name), server role/rotation tests, and the
  same flow live via `sync_device` team commands
  (`team-create/share/invite/accept/role/remove/edit-host/raw-push/
  show`). Screenshots:
  `docs/screenshots/stage-team-{dark,light}.png` and `stage-team-hosts-dark.png`.

## Passkey sign-in (issue #3)

Password sign-in remains; a passkey can replace the *account
password* step (never the master password, which stays local).

Flow: the app requests a single-use ticket
(`POST /v1/passkeys/login-ticket`, or `enroll-ticket` while signed
in), opens `{server}/passkey?ticket=…` in the system browser, and
polls `POST /v1/passkeys/ticket/{id}/poll` with a secret only the
app knows. The browser page (served by the sync server, strict CSP,
no external resources) runs `navigator.credentials.create/get` on
the server's own origin and posts the result to
`/v1/passkeys/ticket/{id}/verify`. Tickets expire in 5 minutes; a
failed ceremony burns the ticket; the session is minted at poll
time and handed out exactly once — no token is stored in the ticket
or put in a URL. Enrolled credentials are listed/deleted via
`GET/DELETE /v1/passkeys[/{id}]` (Settings → Sync → Passkeys).

Verification is implemented in the server in pure Rust
(`crates/veyhost-server/src/passkey.rs`; webauthn-rs hard-depends on
OpenSSL): ES256 and EdDSA COSE keys, attestation `none` (requested,
so platform passkeys enroll directly) and packed self-attestation;
packed-x5c/TPM/Android/Apple attestation and RS256 are refused with
a named error. Every ceremony checks clientData type, challenge,
origin allow-list, `rpIdHash`, user-presence, credential/user-handle
binding, signature over `authenticatorData || SHA256(clientDataJSON)`,
and a monotonic signature counter (synced passkeys reporting 0 are
accepted). Login is discoverable — no email typed.

Limits, honestly: WebAuthn needs a secure context, so passkeys
require an HTTPS sync server (or `http://localhost`); a plain-http
LAN server cannot use them and keeps password sign-in. Set
`VEYHOST_RP_ID` / `VEYHOST_RP_ORIGIN` for the canonical public
origin (unset derives them from the Host header). Anyone holding a
live ticket URL could complete that one ceremony — mitigated by the
5-minute single-use expiry and the app-only poll secret; completing
someone's enroll ticket grants no session, and a login ticket only
ever authenticates as the passkey's own account. Verified with a
synthetic ES256 authenticator against the real server binary
(enroll, login on a second vault, replay/origin rejection); a real
browser + platform authenticator is still to be confirmed.
