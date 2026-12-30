# Screenshots policy (issue #82)

This directory is ~20 MB across ~140 PNGs and every clone pays for
it, including for shots nobody references any more. History cannot
shrink without a rewrite, so the rule is one-directional:

- **Replace, don't accumulate.** When a surface changes, overwrite
  its existing screenshot (same filename) instead of adding a new
  dated/issue-numbered one. Delete shots of removed UI in the same
  commit that removes the UI.
- **Every shot must be referenced** from a doc (README, design.md,
  a stage doc) — by exact name or by the glob patterns the docs
  already use (`stage-c-*.png`). Unreferenced shots are deleted.
- **Keep files small:** capture at the window size the doc needs,
  PNG, no retina doubling unless the doc discusses pixel detail.
  Aim under 300 KB per file.
- **Never screenshot a real vault.** Throwaway vaults and test
  servers only; no real hostnames, IPs, usernames or key material.
- `scripts/check-screenshots.sh` enforces the size ratchet in CI:
  total size and per-file size may only go down.
