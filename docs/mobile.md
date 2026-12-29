# Veyhost mobile companion (Stage 6)

Flutter app in `mobile/` (Android + iOS) that joins the same
zero-knowledge sync protocol as the desktop app (`docs/sync.md`).
It is a companion, not a second editor: sign in, unlock, browse
hosts, open SSH terminals, and run snippets. Creating/editing
hosts, identities, snippets and team membership stays on desktop
in this stage, so the phone never pushes records and has no
conflict surface.

## What works

- **Sign in / register** against the hosted default
  (`https://sync.veyhost.app`) or a self-hosted `veyhost-server`
  URL. Plain `http://` is accepted for LAN self-hosting with the
  same warning as desktop (records stay end-to-end encrypted; the
  account password and session token are not TLS-protected).
  Android cleartext is enabled for this; iOS allows local-network
  http only (ATS), so a plain-http public server needs HTTPS on iOS.
- **Device binding**: the phone registers as
  `Veyhost Mobile (Android|iOS)`, re-binds the same device id on
  re-login, and can list/revoke other devices (Settings → Devices).
- **Vault unlock** with the master password or the recovery key.
  Argon2id (m=19 MiB, t=2, p=1) + XChaCha20-Poly1305, byte-compatible
  with `veyhost-vault`; the unwrap runs in a background isolate.
  A wrong password fails AEAD before anything is touched. The
  master password and vault key never leave the phone.
- **Sync pull** (delta, paged) of the personal vault: hosts,
  groups, tags, identities, snippets, known-host pins, settings
  (auto-lock), and the team sharing identity. Ciphertext envelopes
  are cached in the app-documents directory, so the vault opens
  offline after unlock and the UI says when it is showing cache.
  Records that fail decryption are counted and skipped, never fatal.
- **Team vaults**: active memberships are unwrapped with the
  account X25519 sharing secret (HKDF-SHA256 + AEAD, context-bound
  to vault/epoch/account) and their hosts/snippets appear with a
  `Team · Role` badge. Pending invites can be accepted/declined.
  A key rotation is handled by refetching the vault under the new
  key when cached records stop decrypting.
- **Host list**: search, recent-first ordering, group/distro/team
  labels, details sheet (address, username, auth kind, jump hops,
  pinned fingerprint).
- **SSH terminal** (dartssh2 + xterm, One Dark scheme): password,
  private-key (with passphrase), keyboard-interactive answered from
  the stored password, and a connect-time prompt for interactive /
  credential-less hosts. Jump-host chains tunnel through
  `forwardLocal`, each hop with its own identity and TOFU check.
  Startup command and environment are applied; extra-keys row
  (Esc/Tab/Ctrl/arrows/punctuation), paste, font size, disconnect.
- **TOFU host keys**: exact SHA-256 fingerprint match against the
  synced known-host pin (or a pin trusted earlier on this phone)
  auto-accepts; unknown keys prompt with the fingerprint; a
  changed key blocks the connection with no routine accept, like
  desktop. Pins trusted on the phone are stored in secure storage
  only — the mobile app does not push known-host records, so
  desktop still prompts for a host first trusted on mobile.
- **Snippets run**: pick a host, fill `{{variables}}` (built-ins
  host/hostname/port/user/date/time resolve per host), preview the
  exact expanded command, run over an exec channel, and see exit
  code + stdout/stderr with copy buttons. 60 s timeout.
- **Locking**: manual lock, sign-out wipe (session, wrapped key,
  pins, ciphertext caches), and background auto-lock honoring the
  vault's synced `auto_lock_minutes` (default 5).

## Honest limits

- Read/connect/run only: no record editing or pushing, no vault
  creation (an account with no synced vault is told to create one
  on desktop first), no team management beyond accept/decline.
- Agent and FIDO2 security-key identities cannot connect from
  mobile (no ssh-agent); the app says so instead of failing
  obscurely. Certificate identities use the private key; OpenSSH
  user-certificate presentation is a desktop-verified path.
- Proxies are unsupported, same as desktop today.
- Team vaults need connectivity at unlock (wrapped team keys are
  not persisted); the personal vault opens from cache offline.
- No biometric unlock yet; master password (or recovery key) each
  unlock. No push/realtime sync; pull on unlock, on demand, and
  pull-to-refresh.
- Not store-ready: no store listing, privacy labels, signing
  identities, or release signing config. Android release builds
  currently use the debug signing config from the Flutter template;
  iOS builds are unsigned (`--no-codesign` in CI).

## Layout

Feature-first MVVM-lite (per the Flutter skills): views in
`lib/features/`, one `AppState` ChangeNotifier view model, and a
data layer (`lib/data/`) with the sync API client, vault crypto,
session store, repository and SSH service. Dependencies point one
way: view → view model → repository → service.

Key dependencies: `cryptography` (Argon2id/XChaCha20-Poly1305/
X25519/HKDF/SHA-256), `dartssh2`, `xterm`, `http`,
`flutter_secure_storage`, `path_provider`.

## Develop / verify

```sh
cd mobile
flutter pub get
flutter analyze
flutter test
flutter build apk --debug        # needs Android SDK + JDK 17
flutter build ios --no-codesign  # needs macOS + Xcode
```

Tests include Rust-generated crypto vectors (KEK, wrapped key,
record AAD, recovery key, team member wrap) so Dart/Rust protocol
drift fails loudly, snippet-grammar tests mirroring
`veyhost-core`/`veyhost-ops`, and a repository flow test against a
fake sync server.

CI: `.github/workflows/mobile.yml` runs analyze + tests, builds an
Android APK (debug-signed artifact) and an unsigned iOS build on
changes under `mobile/`.

## Verification state (Stage 6)

Verified locally with Flutter 3.35.1 / Dart 3.9.0 (downloaded for
this stage; the machine had no Flutter/Dart/Java beforehand):

- `flutter analyze` — no issues.
- `flutter test` — 21 tests pass, including Rust-generated crypto
  vectors and a fake-server repository flow. Two live tests are
  skipped unless dart-defines point them at real services.
- Live interop: a real `veyhost-server` seeded from the desktop
  `sync_device` example (personal host/identity/snippet/settings
  plus a team vault with a shared host) — the mobile repository
  signed in, bound a device, unlocked with the master password and
  decrypted the personal and team records (`test/live_server_test.dart`).
- Live SSH: a real OpenSSH `sshd` — key-identity connect, the
  computed TOFU fingerprint equal to `ssh-keygen -lf` output, exec
  with exit code, and an interactive shell (`test/live_ssh_test.dart`).

Not verified locally:

- **APK/IPA builds.** The sandbox blocks Java TCP (Gradle daemon
  and wrapper downloads fail through the egress proxy), so
  `flutter build apk` could not complete here even with a manually
  assembled Android SDK 36 + JDK 17. The CI workflow
  (`.github/workflows/mobile.yml`) builds the Android APK and an
  unsigned iOS build; those runs are the build proof until a local
  machine with a normal network builds it.
- Real-device Android/iOS behavior (secure storage, keyboard,
  terminal rendering, background auto-lock), store signing,
  TestFlight/Play submission. Not store-ready.
