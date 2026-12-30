# Testing strategy

## What runs where

- `cargo test --locked --workspace --exclude veyhost-app` — unit
  and integration tests for every non-GUI crate. This is what CI
  runs on pull requests, plus `cargo check -p veyhost-app` and the
  guard scripts in `scripts/check-*.sh`.
- The GPUI app (`veyhost-app`) has unit tests for its pure logic
  (keyboard rules, host-key prompt queue, snippet expansion, …)
  but is excluded from the default workspace because it needs GUI
  system libraries and a long compile. Run them explicitly with
  `cargo test -p veyhost-app` on a machine with those libraries.
  Automated tests are not a substitute for clicking through the
  app against a real server; say which you did.

## Adversarial tests

The threat model includes a malicious SSH server, a malicious
sync server, a malicious team member, and crafted files (casts,
keys, certificates). Tests for those live beside the code they
attack, for example:

- sync/team: substituted sharing keys, forged/tombstoned/rolled
  back records, team tombstone aimed at a personal pin
  (`veyhost-store` sync/team tests, tampering with the server DB
  directly);
- SFTP: path traversal from a hostile server (`..`, `..\`,
  `C:\`), setuid bits, symlink overwrite (`veyhost-sftp`);
- proxy: refusal, truncation, auth rejection and oversized
  headers all fail closed — a configured proxy is never bypassed
  (`veyhost-ssh` proxy tests);
- vault file: pre-planted symlink temp names, plaintext scans,
  owner-only permissions (`veyhost-store`);
- update: tampered artifact and wrong signing key refused
  (`veyhost-update`).

New code that parses remote input or makes a trust decision needs
an adversarial test, not only a happy-path one.

## Fuzz / property tests (issue #83)

Hand-written parsers get deterministic, seeded fuzz tests inside
the normal test suite — no extra dependency, same inputs in CI
every run, failures reproduce from the seed:

| Surface | Test |
|---|---|
| monitor `/proc` + collector parsers | `crates/veyhost-monitor/tests/fuzz_parsers.rs` |
| ops parsers/validators, shell escaping | `crates/veyhost-ops/tests/fuzz_parsers.rs` |
| os-release, snippet placeholders, host validation | `crates/veyhost-core/tests/fuzz_parsers.rs` |
| sync field merge contract | `crates/veyhost-sync/tests/fuzz_merge.rs` |
| asciinema cast parser + round-trip | `crates/veyhost-terminal/tests/fuzz_cast.rs` |
| passkey CBOR / attestation / auth-data | `cbor_parser_never_panics_on_fuzzed_input` in `veyhost-server` |

Default is 2,000 iterations per test so CI stays fast. For a
longer local run:

```sh
VEYHOST_FUZZ_ITERS=200000 cargo test --workspace --exclude veyhost-app --test fuzz_parsers --test fuzz_merge --test fuzz_cast
VEYHOST_FUZZ_ITERS=200000 cargo test -p veyhost-server cbor_parser_never_panics
```

If a fuzz test finds a bug, fix the parser and add the exact
input as a regression case next to the fix — do not just change
the seed.

## What is not covered yet

- No coverage-guided fuzzer (cargo-fuzz/libFuzzer) in CI: the
  seeded tests above are the lightweight stand-in. Adding
  libFuzzer targets for the CBOR and collector parsers is the
  next step if a parser grows.
- GUI end-to-end (real window, real server) is manual/screenshot
  verification, recorded in `docs/design.md` per stage.
- Windows/macOS packaging and ACL behaviour need real machines;
  CI only parses the scripts and checks the assets exist.
