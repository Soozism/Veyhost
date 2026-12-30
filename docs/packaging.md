# Packaging, portable builds, and auto-update (Stage 5)

What ships per platform, how it is built, how updates are signed and
applied, and — honestly — what is not yet true on Windows/macOS.

## Artifacts

| Platform | Installer | Portable | Self-update artifact |
|---|---|---|---|
| Windows x86_64 | MSI (WiX, per-user) + NSIS setup exe (per-user) | `…-portable.zip` | MSI by default; raw `…-portable.exe` for portable installs |
| macOS aarch64/x86_64 | `Veyhost-….dmg` (drag to Applications) | `…-portable.zip` (bare binary folder) | DMG by default; raw `…-portable` binary for portable installs |
| Linux x86_64/aarch64 | `.deb`, AppImage, `.tar.gz` | `…-portable.zip` | AppImage (replaces itself); raw `…-portable` binary for portable installs |
| Android | `veyhost-<version>-android.apk` (sideload) | — | none (manual reinstall; see `docs/mobile.md`) |

**Which Windows installer?** The MSI is the recommended default
(it is what auto-update uses, and it upgrades in place via
MajorUpgrade). The NSIS setup exe installs to the same per-user
location and exists for environments that prefer/block MSI; do
not mix the two on one machine. Windows ARM64 is **not** in the
release matrix yet: the packaging scripts and manifest support
`aarch64`, but the GPUI/MSVC ARM64 build has not been verified on
a real runner, so it is not published (issue #68). Linux ARM64
is published (`ubuntu-24.04-arm`).

Build scripts (each takes `[binary] [out-dir]`, reads `VERSION` from
the workspace `Cargo.toml` unless overridden):

```sh
cargo build --release -p veyhost-app
packaging/linux/build-linux.sh   target/release/veyhost-app dist   # tar.gz, .deb, portable zip+bin, AppImage
packaging/macos/build-macos.sh   target/release/veyhost-app dist   # Veyhost.app, .dmg, portable zip+bin (macOS only)
packaging\windows\build-windows.ps1 -Bin target\release\veyhost-app.exe -Out dist  # MSI, NSIS, portable zip+exe
```

Linux packaging needs `dpkg-deb`, `zip`, and `appimagetool`
(downloaded to `~/.cache/veyhost` on first use; `APPIMAGETOOL=` or
`SKIP_APPIMAGE=1` to override). Windows needs WiX v4
(`dotnet tool install --global wix`) and NSIS (`choco install nsis`);
the script warns and skips whichever is missing. macOS needs a Mac
(`hdiutil`, `codesign`).

Icons live in `packaging/icons/` (PNG sizes, `.ico`, `.icns`),
derived from `docs/logo/veyhost-logo-v3.png`.

### Install locations and data

- Windows installers: per-user, `%LocalAppData%\Programs\Veyhost`,
  Start Menu shortcut, no admin/UAC. Data: `%APPDATA%\Veyhost`.
- macOS: `/Applications/Veyhost.app`. Data:
  `~/Library/Application Support/Veyhost`.
- Linux `.deb`: `/usr/bin/veyhost` + desktop file + hicolor icons
  + AppStream metadata; depends on `libxcb1`, `libxkbcommon0`,
  `libxkbcommon-x11-0`, `libfontconfig1`, `libwayland-client0`,
  `libwayland-cursor0` (fontconfig/Wayland are dlopened by GPUI,
  so they do not show in `ldd` but are required at runtime).
  Data: `$XDG_DATA_HOME/veyhost` or `~/.local/share/veyhost`.
- Uninstallers never delete the data directory (the encrypted vault).

## Portable builds

A portable zip contains the executable, an empty `veyhost.portable`
marker, an empty `data/` folder, and a README. Detection (in
`veyhost-update::portable`, used by `veyhost-store::data_dir`):

1. `VEYHOST_DATA_DIR` env — wins over everything (tests/screenshots).
2. Portable mode — marker file **or** `data/` directory beside the
   executable, or `VEYHOST_PORTABLE=1` — data in `<exe dir>/data`.
3. Platform data directory (above).

Everything (vault, `appearance.settings`, `update.settings`,
`crash.log`, update staging) lives in that one directory, so the
folder is fully self-contained and movable. To adopt an existing
vault, copy the vault file into `data/` before first launch.
Settings → Updates shows the active data directory and a Portable
badge when portable mode is on.

Note: inside a macOS `.app` bundle the executable directory is
`Contents/MacOS`, so portable mode is a folder build, not the bundle.

## Auto-update

Client: `crates/veyhost-update`, UI: Settings → Updates. There is
**no hosted update server in this repo and no default manifest URL
baked into dev builds** — the manifest is a static file the release
process (or a self-hoster) publishes anywhere over HTTPS.

### Trust model

1. The client fetches a signed manifest envelope:
   `{ "manifest": {…}, "signature": "<base64 Ed25519>" }`. The
   signature covers the canonical JSON of `manifest` (serde field
   order, sorted artifact keys, no whitespace).
2. It verifies the signature against a **pinned release public
   key** before trusting any field. The key is injected at build
   time only (`VEYHOST_UPDATE_PUBKEY` env during `cargo build`,
   set by the release workflow from `vars.VEYHOST_UPDATE_PUBKEY`,
   read via `option_env!`). There is no runtime override: no
   Settings field, `update.settings` entry or runtime env var can
   replace it (audit #46 item 4), so writing the data directory
   cannot redirect trust to an attacker's manifest. A self-hosted
   channel pins its own key by building with it. **A build with
   no key pinned refuses to check** and says so in the UI.
3. It picks the artifact for this platform (preferring the
   `portable`/`appimage` variant when running that way), downloads
   it to `<data dir>/updates/`, and verifies **size + SHA-256**
   from the signed manifest. A mismatch deletes the staging file.
4. Apply happens only on the user's explicit click:
   - Portable/AppImage (raw binary artifact): the running exe is
     renamed to `<exe>.old` (allowed for a running exe on Windows,
     unlike overwrite), the staged file is copied in beside it and
     renamed into place, then the app restarts into the new
     binary. Any failure rolls the old binary back. The `.old`
     copy is deleted on the next successful start.
   - Installer artifacts (MSI/NSIS/DMG/DEB/tarball): verified the
     same way, then handed to the OS installer and Veyhost quits
     so files can be replaced. A deb/tarball install that
     downloads the AppImage artifact launches it instead of
     overwriting `/usr/bin`.
5. HTTPS is required for manifest and artifact URLs; plain HTTP is
   allowed only to loopback (local test server). The signature
   gates trust either way.

Checking can be automatic on launch (Settings toggle, on by
default, quiet when unconfigured); downloading and installing
always take a click. Nothing installs silently.

### Manifest format

```json
{
  "manifest": {
    "format": "veyhost-update",
    "schema": 1,
    "version": "0.2.0",
    "channel": "stable",
    "released_at": "2026-12-28T00:00:00Z",
    "notes_url": "https://…/releases/tag/v0.2.0",
    "artifacts": {
      "windows-x86_64":          { "url": "https://…/veyhost-0.2.0-windows-x86_64.msi", "sha256": "…", "size": 123, "kind": "installer", "file_name": "veyhost-0.2.0-windows-x86_64.msi" },
      "windows-x86_64:portable": { "…": "raw exe, kind binary" },
      "macos-aarch64":           { "…": "DMG, kind installer" },
      "linux-x86_64":            { "…": "AppImage, kind appimage" },
      "linux-x86_64:deb":        { "…": "kind installer" }
    }
  },
  "signature": "base64…"
}
```

Platform keys: `windows|macos|linux` × `x86_64|aarch64`; the bare
key is the platform default, `:<kind>` keys (`portable`, `nsis`,
`deb`, `tarball`) are variants. `kind` is `binary` (replace exe),
`appimage` (replace self when running as AppImage), or `installer`
(hand to OS). Versions are semver; prereleases sort below their
release. Channels (`stable`, `beta`) are separate manifests — the
client refuses a manifest for another channel.

### Release tooling

```sh
cargo run -p veyhost-update --bin veyhost-manifest -- keygen release-key.txt
#   → private key file (0600, keep offline / in CI secrets), prints public key
python3 packaging/make-manifest.py --version 0.2.0 --channel stable \
  --base-url https://example.com/veyhost/0.2.0 \
  --out manifest.unsigned.json dist/*
cargo run -p veyhost-update --bin veyhost-manifest -- \
  sign release-key.txt manifest.unsigned.json manifest.json
cargo run -p veyhost-update --bin veyhost-manifest -- \
  verify <public-key-base64> manifest.json
```

In CI the signing key comes from `secrets.VEYHOST_UPDATE_SIGNING_KEY`
(`sign - …` reads the env var; it is never printed). The workflow
builds the `veyhost-manifest` signer and the unsigned manifest in
separate steps without the secret in their environment, so the key
is never present while `cargo` (and dependency build scripts) or
packaging scripts run; only the sign step, running the prebuilt
signer binary, receives it. Users point
Settings → Updates at the manifest URL (or it is baked in via
`VEYHOST_UPDATE_MANIFEST_URL` at build time) and, for a self-hosted
channel, paste the channel public key. Settings persist in
`update.settings` next to the vault (hand-editable `key = value`).

### Local proof

`crates/veyhost-update/tests/local_server.rs` runs the whole flow
against a real loopback HTTP server: signed-manifest check
(available / up-to-date / wrong channel / wrong key), download with
progress, SHA-256 verification, staged apply replacing a fake
installed binary with rollback copy kept, and refusal of a tampered
artifact and of an unsigned manifest. The same flow was also run
manually against the built Linux artifacts (see the Stage 5
report): a local server served a signed 0.2.0 manifest pointing at
the portable binary, and a copy of the 0.1.0 binary updated itself.

## Versioning (issue #66)

One source of truth: `version` in the root `Cargo.toml`
(`[workspace.package]`). Desktop installers, portable builds, the
update manifest, the Android APK (`mobile/pubspec.yaml` name part)
and iOS (`$(FLUTTER_BUILD_NAME)` from pubspec) all derive from it;
`scripts/check-version.py` fails CI if any copy drifts, and
`CHANGELOG.md` (Keep a Changelog) records every release. The
mobile `+build` number is the only extra: bump it for every store
upload, it is not compared to the desktop version.

Releasing: bump `Cargo.toml` + `pubspec.yaml` name, move the
CHANGELOG Unreleased entries under the new version, tag
`v<version>`. Prereleases (`v0.2.0-beta.1`) publish as GitHub
prereleases (never "latest") with a signed **beta**-channel
manifest. Formats that cannot carry a prerelease suffix derive a
numeric form in the packaging scripts: MSI `Package Version` and
NSIS `VIProductVersion` and the macOS bundle versions use
`0.2.0`; the Debian package version uses `0.2.0~beta.1` (sorts
before `0.2.0`); file names, `DisplayVersion` and the manifest
keep the full semver.

## GitHub Actions release workflow

`.github/workflows/release.yml`: pushing tag `v<version>` (must
match `Cargo.toml`) first checks in a preflight job that the
signing key is configured (missing key = immediate failure, nothing
built or published), then builds on `ubuntu-22.04`,
`windows-latest`, `macos-15` (arm64) and `macos-26-intel` (x86_64),
runs the test suite, packages per-OS artifacts with checksums, then
a final job builds and **signs** `manifest.json` and publishes the
GitHub Release. Pushing to `main` never publishes a release.
Manual dispatch is a dry run (artifacts only, no release).
Pull requests and pushes to `main` run
`.github/workflows/ci.yml` instead: one Linux job with
`cargo fmt --check`, clippy (`-D warnings`, app excluded), the test
suite, a `veyhost-app` compile check and packaging sanity checks
(script syntax for every OS, XML well-formedness, required assets,
a `make-manifest.py` smoke run). Per-OS installer packaging still
only runs in the release workflow.

Supply chain (issue #65): every GitHub Action is pinned to a full
commit SHA (version in the trailing comment), runner images are
pinned (no `*-latest`), the Rust toolchain is pinned in
`rust-toolchain.toml`, WiX (5.0.2) and NSIS (3.11.0) are pinned in
the release workflow, and `appimagetool` is pinned to an exact
release with a SHA-256 verified on download and cache reuse in
`packaging/linux/build-linux.sh` (never the `continuous`
channel). `.github/dependabot.yml` proposes weekly grouped bumps
for Actions, Cargo and pub; CI runs `cargo audit` (RustSec) and
`cargo deny check advisories licenses sources` (policy:
`deny.toml` — permissive licenses, crates.io only). Bump pins
deliberately, one at a time, and let CI verify.

Required repo configuration before the first real release:

- `secrets.VEYHOST_UPDATE_SIGNING_KEY` — base64 Ed25519 private key
  from `veyhost-manifest keygen`. The release job refuses to
  publish without it.
- `vars.VEYHOST_UPDATE_PUBKEY` — matching public key, pinned into
  every build.
- Optional `vars.VEYHOST_UPDATE_MANIFEST_URL` — defaults to
  `https://github.com/<repo>/releases/latest/download/manifest.json`,
  which is where the workflow publishes the signed manifest.

## Honest limits (Windows / macOS)

- **Code signing is wired but no certificates exist yet**
  (issue #117). The release workflow imports certificates from
  repository secrets when they are configured and verifies the
  signatures it produced; until sooz provides the certificates
  below, Windows installers stay unsigned (SmartScreen warning),
  the macOS bundle stays ad-hoc signed and unnotarized
  (Gatekeeper blocks it on other Macs; right-click → Open is the
  workaround), and Android APKs stay debug-signed. A partially
  configured secret group fails the release step instead of
  silently shipping unsigned. Users are told this up front: the
  README download section and every GitHub Release
  (`.github/release-notes.md`, prepended by the release workflow)
  carry the SmartScreen/Gatekeeper/Android debug-key warnings
  and the `SHA256SUMS.txt` verification step (issue #64). Update
  those warnings the day real signing lands.
- **Published assets are allowlisted** (issue #63):
  `packaging/release-assets.py` defines exactly what a release
  contains per platform; `.wixpdb`, stray files and per-platform
  checksum files fail the workflow. One `SHA256SUMS.txt` covers
  the whole release. The bare `-portable` binaries are published
  deliberately — they are the portable self-update artifacts in
  the signed manifest — and the release notes say so.
- **Update apply on Windows/macOS is untested on those OSes.** The
  rename-aside replace is the standard technique and is tested on
  Linux, but the running-exe rename, MSI/NSIS hand-off, and DMG
  open need a real Windows/Mac pass. Replacing the exe inside a
  signed `.app` bundle would break its signature, which is why
  bundle installs use the DMG installer artifact, never the raw
  binary.
- The AppImage bundles no system libraries beyond the binary
  itself (it links the host's `libxcb`/`libxkbcommon`); on a distro
  without them it will not start. The `.deb` declares those
  dependencies properly.
- No delta updates, no background download, no update for the sync
  server binary — whole-artifact download, explicit clicks only.


## Code signing (issue #117): secrets to configure

The workflow side is done; what is missing is the certificates
themselves, which only the project owner can obtain. Each group
is all-or-none: configure the whole group or leave it unset
(unsigned + warning). Certificate material exists only in the
import step's environment and a runner-temp file that is deleted
after import — never during `cargo build` — matching the
update-manifest signing isolation above.

### Windows (Authenticode)

Secrets: `WINDOWS_CERTIFICATE_PFX_BASE64`,
`WINDOWS_CERTIFICATE_PASSWORD`.

1. Obtain a code-signing certificate: an OV certificate from a
   CA (identity validation; SmartScreen reputation still builds
   over downloads), an EV certificate (hardware token / cloud
   HSM — note a token-bound EV key cannot be exported as a PFX,
   so it needs the CA's cloud-signing integration instead of
   this PFX flow), or Azure Trusted Signing (Microsoft-managed;
   also a different integration than PFX import). The PFX flow
   wired here fits an exportable OV certificate.
2. Export it as a password-protected `.pfx`, then
   `base64 -w0 veyhost-signing.pfx` into the secret; the PFX
   password is the second secret. Keep the original PFX + password
   backed up offline; never commit either.
3. The workflow imports it into the runner's certificate store,
   exports only the thumbprint as `SIGN_CERT_THUMBPRINT` for
   `packaging/windows/build-windows.ps1` (signs exe, MSI and NSIS
   setup with SHA-256 + RFC 3161 timestamp), then runs
   `signtool verify /pa` on every `.exe`/`.msi` artifact.

### macOS (Developer ID + notarization)

Secrets: `MACOS_CERTIFICATE_P12_BASE64`,
`MACOS_CERTIFICATE_PASSWORD`, variable `MACOS_SIGN_IDENTITY`;
optional notarization secrets `MACOS_NOTARY_KEY_P8_BASE64`,
`MACOS_NOTARY_KEY_ID`, `MACOS_NOTARY_ISSUER_ID`.

1. Join the Apple Developer Program (paid, owner identity).
2. Create a **Developer ID Application** certificate in the
   developer portal / Xcode, export it with its private key as a
   password-protected `.p12`, base64 it into the secret, and set
   `vars.MACOS_SIGN_IDENTITY` to the exact identity string, e.g.
   `Developer ID Application: Name (TEAMID)`.
3. For notarization, create an App Store Connect API key
   (Users and Access → Integrations; Developer role is enough
   for notarytool), download the `.p8` once, base64 it, and set
   the key ID + issuer ID secrets. The workflow stores a
   `veyhost-notary` notarytool keychain profile from it.
4. The workflow imports the `.p12` into a temporary keychain,
   `packaging/macos/build-macos.sh` signs the `.app` (hardened
   runtime + entitlements) and DMG, notarizes + staples the DMG
   when the notary group is set, and the workflow then runs
   `codesign --verify --deep --strict`, plus `spctl` assessment
   and `stapler validate` when notarized. The same Apple account
   also unblocks iOS/TestFlight and the macOS biometric keychain
   ACL (issue #103).

### Android

Already wired (issue #67); see `docs/mobile.md` "Release signing
(Android)" for keystore generation. The four `ANDROID_*` secrets
are now all-or-none in the workflow. Losing the keystore means
losing the ability to update the app identity — back it up
offline before first use.

### Remaining blocker

No certificate, Apple Developer account, or Android keystore
exists yet, and none can be created from this repo. Until sooz
provides them, releases stay unsigned/ad-hoc/debug-signed with
the warnings above, and issue #117 stays open. The first signed
release must be verified on real Windows/macOS machines
(SmartScreen/Gatekeeper behaviour) before the user-facing
warnings are removed.
