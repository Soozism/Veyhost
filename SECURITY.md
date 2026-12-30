# Security Policy

Veyhost holds SSH credentials, private keys and team vaults, so
security reports are handled privately and taken seriously.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a
security problem.**

Report it privately through GitHub Security Advisories:

1. Go to this repository's **Security** tab.
2. Choose **Report a vulnerability** (private vulnerability
   reporting). This opens a draft security advisory visible only to
   you and the maintainers.

If that button is not available, private vulnerability reporting
has not been enabled yet in the repository settings — the
maintainer needs to enable it under **Settings → Code security →
Private vulnerability reporting**. Please do not fall back to a
public issue in the meantime; wait for the private channel or
contact the maintainer through a private channel you already have.

A useful report includes:

- the affected component (desktop app, sync server, mobile
  companion, update mechanism, packaging/release pipeline) and
  version or commit;
- what an attacker gains, and what access they need first
  (for example: a malicious server, a malicious sync server, a
  team-vault member, network position, or local file access);
- reproduction steps or a proof of concept, ideally against a
  throwaway vault/server with no real credentials;
- any suggested fix, if you have one.

Please do not include real passwords, private keys, vault files or
other people's data in a report. Redact secrets from logs and
screenshots.

## Scope

In scope, among others: vault encryption and key handling, SSH
host-key verification and authentication, the zero-knowledge sync
protocol and server, team-vault sharing and key rotation, SFTP
transfer safety, the signed update manifest and apply flow, and
the release pipeline that produces signed artifacts.

Out of scope: vulnerabilities in third-party dependencies with no
Veyhost-specific impact (report those upstream, though a heads-up
is welcome), attacks that require already having the user's
unlocked vault or master password, and social engineering.

## Supported versions

Security fixes are developed on `dev`, merged to `main` only with
the maintainer's approval, and shipped in the next tagged release.
Only the latest published release is supported; older releases do
not receive backported fixes, so please update before reporting
against an old version if you can do so safely.

## Disclosure

Please give the maintainer a reasonable chance to fix the issue
and publish a release before disclosing it publicly. Fixes are
announced through the GitHub security advisory for the issue, and
reporters are credited there unless they ask not to be.
