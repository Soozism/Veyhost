# Changelog

All notable changes to Veyhost are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/).
The version in the root `Cargo.toml` is the single source of
truth for desktop, mobile and the update manifest
(`scripts/check-version.py` enforces it); a release is cut by
tagging `v<version>` (see `docs/packaging.md`).

## [Unreleased]

### Added

- Release asset allowlist with a single `SHA256SUMS.txt`, unsigned
  build warnings in the README and release notes, pinned
  supply chain (Actions/toolchain/tools, Dependabot, cargo
  audit/deny), Android APK in the release pipeline, Linux ARM64
  release builds, and artifact smoke tests (issues #63–#69).

## [0.1.0] - 2026-12-29

First public release: GPUI desktop shell (Hosts/Terminal/Monitor/
Docker/Files/Services/Logs/Network/Snippets/Keys), SSH with jump
hosts and TOFU host-key pins, dual-pane SFTP, agentless
monitoring, Docker/Podman management, zero-knowledge E2E-encrypted
sync with team vaults, signed-manifest auto-update, portable
builds, and the Flutter mobile companion. Installers are not
code-signed yet — see the release notes for the SmartScreen /
Gatekeeper / Android warnings.

[Unreleased]: https://github.com/Soozism/Veyhost/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Soozism/Veyhost/releases/tag/v0.1.0
