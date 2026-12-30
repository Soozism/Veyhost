# Contributing to Veyhost

Veyhost is a native Rust SSH client + server-operations app with an
end-to-end-encrypted sync server. It holds people's SSH credentials,
so correctness and honesty about what is verified matter more than
speed.

## Ground rules

- **Security problems are never public issues.** See
  [`SECURITY.md`](SECURITY.md) and report privately through GitHub
  Security Advisories.
- **Never commit secrets or real data.** No passwords, private keys,
  vault files, signing keys, real hostnames/IPs, or screenshots of a
  real vault. `.gitignore` blocks the known shapes; it is a backstop,
  not permission to be careless.
- **No invented data in the UI.** Empty states stay empty; a surface
  either shows real data, an honest not-connected/error state, or is
  absent. Demo/sample data does not come back.
- **Lightweight is a feature.** Prefer the standard library and the
  dependencies already in the tree. A new dependency needs a reason
  that survives "what does this cost in binary size and supply-chain
  surface?"

## Workflow

- Work on a branch off `dev` (`fix/<issue>-<slug>` or
  `feat/<issue>-<slug>`), one related issue group per branch, with
  principled commits that name the issue. **Never push or merge
  directly to `main`**; `main` moves only with the maintainer's
  approval after `dev` has been tested.
- Issues record features/changes and their acceptance criteria —
  they are not a time plan.
- Set a real git identity before committing
  (`git config user.name` / `user.email`); placeholder identities
  (`…@localhost`) make history impossible to attribute or verify.
  Historical `sooz@localhost` commits are mapped to the owner's
  GitHub identity in `.mailmap` (history itself is not rewritten).
- Sign commits (SSH signing is enough; add the same public key to
  GitHub as a *signing* key so they show as Verified):

  ```sh
  git config gpg.format ssh
  git config user.signingkey ~/.ssh/id_ed25519.pub
  git config commit.gpgsign true
  ```
- Do not burn CI minutes: audit and simulate build/packaging steps
  locally first, batch changes, and let one run verify the batch.
  The release workflow runs on version tags, not on every push.

## Before you push

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --exclude veyhost-app --all-targets -- -D warnings
cargo test --locked --workspace --exclude veyhost-app
cargo check --locked -p veyhost-app
./scripts/check-element-ids.sh
./scripts/check-focus-handles.sh
./scripts/check-tokens.sh
./scripts/check-file-size.sh
./scripts/check-screenshots.sh
```

Say exactly what you tested and what you did not (for example:
"unit + integration tests pass; GUI not clicked through on Windows").
Automated tests are not a substitute for running the app against a
real server when the change touches connection, terminal, files or
sync behaviour — and never test against a server you do not own.

## Screenshots and docs

`docs/screenshots/` is already large; see its README for the policy
(replace stale shots instead of adding new ones, reference every
shot from a doc, keep files small). If behaviour changes, update the
doc that describes it in the same commit — a stale doc is a bug.
