# Branch protection + release environment (issue #116)

Branch protection is a GitHub repository-admin setting; nothing in
this repo can apply it by itself. This document is the exact
configuration the repo admin applies once in
**Settings → Rules → Rulesets** (or Settings → Branches), plus the
**Settings → Environments → `release`** protection. Importable
templates live in `.github/rulesets/` — they are templates, not
self-applying: review them in the GitHub UI before activating,
because required-check contexts must match the check names GitHub
has actually reported for this repo.

## Human process these rules encode

1. Work happens on a feature branch per related issue group.
2. The feature branch merges to `dev`; sooz tests `dev`.
3. `dev` merges to `main` only with sooz's explicit approval.
4. A release is an explicit `v<version>` tag (see
   `.github/workflows/release.yml`); pushing `main` never releases.

## Ruleset: `main` (strict)

Template: `.github/rulesets/main.json`

- Target: branch `main`, enforcement **Active**, no bypass actors
  (not even repository admins — emergency changes go through a PR
  like everything else; if a true emergency needs a bypass, an
  admin edits the ruleset deliberately and re-enables it after).
- Block branch deletion and force pushes (`non_fast_forward`).
- Require a pull request before merging:
  - 1 approving review (raise when there is a second maintainer),
  - dismiss stale approvals on new pushes,
  - require review-thread resolution.
  - While sooz is the only maintainer, do **not** enable
    "require approval of the most recent push" / prevent
    self-review equivalents that would make merging impossible;
    enable them when a second reviewer exists.
- Require status checks, branch up to date before merging
  (`strict_required_status_checks_policy: true`), with exactly
  the CI job names from `.github/workflows/ci.yml`:
  - `fmt + clippy + test + packaging (Linux)`
  - `cargo audit + cargo deny`
- Do not require signed commits until every contributor machine
  has a signing key configured; enabling it first just blocks
  merges.

Note: `ci.yml` runs on pull requests and pushes to `main`, so PR
checks exist before merge. If a job is ever renamed in `ci.yml`,
update the ruleset context in the same change or merges block on
a check that never reports.

## Ruleset: `dev` (light, matches the test-on-dev flow)

Template: `.github/rulesets/dev.json`

- Target: branch `dev`, enforcement **Active**.
- Block branch deletion and force pushes. That is the whole
  ruleset on purpose: the current flow merges feature branches
  into `dev` and pushes `dev` directly so sooz can test it, so
  requiring PRs/reviews/status checks on `dev` would break the
  flow it is meant to protect. The strict gate is `main`.
- Optional stricter variant, only if the flow changes to
  PR-into-dev: copy the `main` pull-request + status-check rules
  (CI already runs on every pull request). Do not enable required
  status checks on `dev` while direct pushes are the flow — a
  direct push whose commit has no reported checks would be
  rejected.

## Environment: `release` (required reviewer)

The publish job in `.github/workflows/release.yml` already runs
in `environment: release`. In **Settings → Environments →
`release`** set:

- **Required reviewers:** sooz (add a second maintainer when one
  exists). A tag push then pauses before publishing until the
  reviewer approves in the Actions run — the last human gate
  before artifacts + signed manifest go public.
- **Prevent self-review:** off while sooz is the only maintainer
  (otherwise sooz could never approve a release sooz tagged);
  turn it on when a second reviewer is added.
- **Deployment branches and tags:** restrict to tags matching
  `v*` (the workflow only publishes from a `v<version>` tag;
  manual dry runs do not use this environment).
- No environment secrets are required by this gate; code-signing
  and update-signing secrets stay repository secrets as documented
  in `docs/packaging.md` (issue #117), present only in the steps
  that need them.

## Verifying it took effect

After applying (admin, in the GitHub UI — do not burn Actions
minutes to test this):

1. Rulesets list shows both rulesets **Active** with the targets
   above.
2. A direct push to `main` is rejected with the ruleset message.
3. A PR into `main` shows both required checks and cannot merge
   until they pass and the branch is up to date.
4. `release` environment shows the required reviewer and the
   `v*` tag policy; the next tag release pauses for approval
   before the publish job.

Until an admin applies the above, issue #116 stays open: the
templates in this repo do not protect anything by existing.
