//! Lightweight Git over an SSH exec channel (issue #122).
//!
//! The server's own `git` does everything; nothing is installed
//! there and no Git library is linked here. Three shapes, same
//! contract as the rest of `veyhost-ops`:
//!
//! 1. **Discover** ([`discover_script_bytes`] +
//!    [`build_discover_command`], parse with
//!    [`parse_discover_output`]): bounded `find` for `.git`
//!    entries under a root folder (depth 5, cap 200).
//! 2. **Snapshot** ([`snapshot_script_bytes`] +
//!    [`build_snapshot_command`], parse with
//!    [`parse_snapshot_output`]): branch, upstream ahead/behind,
//!    porcelain status, local+remote branches, last 30 commits,
//!    remotes, diff stat and the working diff (capped) in one
//!    round trip.
//! 3. **Actions** ([`build_git_action_command`]): pull
//!    (`--ff-only`, never a surprise merge commit or editor),
//!    push, fetch, commit, stage/unstage/discard, checkout
//!    (`git switch`, so a path can never be mistaken for a
//!    branch), create branch, clone. Every action runs with
//!    `GIT_TERMINAL_PROMPT=0` and `GIT_EDITOR=true`, so a missing
//!    credential or an editor prompt fails fast instead of
//!    hanging the exec channel; the failure text is classified
//!    by [`classify_git_result`] with an honest hint.
//!
//! # Injection safety
//!
//! Every interpolated value is shell-escaped ([`shell_escape`])
//! *and* validated against its grammar first (branch names,
//! clone URLs, repo-relative paths, commit messages): escaping
//! stops the shell, validation stops `git` itself from reading
//! a value as a flag or a dangerous transport. Clone URLs are an
//! allowlist — `ext::` (arbitrary command transport) and other
//! schemes are refused before they reach the server, and
//! `protocol.ext.allow=never` is passed as defense in depth.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use crate::{
    OpsError, Result, normalize_script_line_endings, section, shell_escape, split_sections,
};

/// Snapshot script; send [`snapshot_script_bytes`], never this
/// verbatim (CRLF checkouts).
pub const SNAPSHOT_SCRIPT: &str = include_str!("git.sh");
/// Discovery script; send [`discover_script_bytes`].
pub const DISCOVER_SCRIPT: &str = include_str!("git-discover.sh");

pub fn snapshot_script_bytes() -> Cow<'static, [u8]> {
    normalize_script_line_endings(SNAPSHOT_SCRIPT)
}

pub fn discover_script_bytes() -> Cow<'static, [u8]> {
    normalize_script_line_endings(DISCOVER_SCRIPT)
}

/// Repositories discovery reports at most; the script prints one
/// more so truncation is detected, not silent.
pub const DISCOVER_CAP: usize = 200;
/// Patch lines a snapshot carries at most (script prints one more).
pub const DIFF_LINE_CAP: usize = 1500;
/// Commits a snapshot carries (`git log -n` in the script).
pub const LOG_CAP: usize = 30;

/// Why a snapshot/discovery has no repository data. Distinct
/// states, never an empty list pretending to be the truth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GitFailure {
    /// No `git` on the server's PATH.
    GitMissing,
    /// The folder is not inside a Git working tree.
    NotARepository(String),
    /// Anything else, with git's own message.
    Unknown(String),
}

impl GitFailure {
    pub fn title(&self) -> &'static str {
        match self {
            GitFailure::GitMissing => "Git is not installed on this host",
            GitFailure::NotARepository(_) => "Not a Git repository",
            GitFailure::Unknown(_) => "Git failed on this host",
        }
    }

    pub fn detail(&self) -> String {
        match self {
            GitFailure::GitMissing => {
                "The server has no git on its PATH, so there is nothing to read. \
                 Install git on the server (e.g. apt install git) and refresh — \
                 Veyhost never installs anything itself."
                    .into()
            }
            GitFailure::NotARepository(path) => format!(
                "{path} is not inside a Git working tree. Pick a discovered \
                 repository, browse to one in SFTP, or clone one below."
            ),
            GitFailure::Unknown(message) => message.clone(),
        }
    }
}

/// One porcelain status row: `XY path` (X = index, Y = worktree).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitStatusEntry {
    pub index: char,
    pub worktree: char,
    pub path: String,
    /// Rename/copy source, when porcelain reported `orig -> path`.
    pub orig_path: Option<String>,
}

impl GitStatusEntry {
    pub fn is_untracked(&self) -> bool {
        self.index == '?' && self.worktree == '?'
    }

    pub fn is_staged(&self) -> bool {
        !self.is_untracked() && self.index != ' ' && self.index != '!'
    }

    pub fn is_unstaged(&self) -> bool {
        self.is_untracked() || (self.worktree != ' ' && self.worktree != '!')
    }

    pub fn is_conflicted(&self) -> bool {
        matches!(
            (self.index, self.worktree),
            ('U', _) | (_, 'U') | ('A', 'A') | ('D', 'D')
        )
    }

    /// Short human label for the row chip.
    pub fn label(&self) -> &'static str {
        if self.is_conflicted() {
            "conflict"
        } else if self.is_untracked() {
            "untracked"
        } else if self.is_staged() && self.is_unstaged() {
            "staged + modified"
        } else if self.is_staged() {
            match self.index {
                'A' => "added",
                'D' => "deleted (staged)",
                'R' => "renamed",
                'C' => "copied",
                _ => "staged",
            }
        } else {
            match self.worktree {
                'D' => "deleted",
                _ => "modified",
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitBranch {
    /// Short name as shown: `main`, `origin/main`.
    pub name: String,
    pub sha: String,
    pub upstream: Option<String>,
    pub current: bool,
    pub remote: bool,
}

impl GitBranch {
    /// What `git switch` should receive: the local name. For a
    /// remote branch that is the part after the remote name, so
    /// switch's DWIM creates the tracking branch instead of
    /// detaching onto `origin/main`.
    pub fn checkout_name(&self) -> &str {
        if self.remote {
            self.name
                .split_once('/')
                .map(|(_, rest)| rest)
                .unwrap_or(&self.name)
        } else {
            &self.name
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCommit {
    pub hash: String,
    pub date: String,
    pub author: String,
    pub subject: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRemote {
    pub name: String,
    pub url: String,
}

/// One repository snapshot. On failure `failure` is set and the
/// rest is empty except `git_version` when git answered at all.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSnapshot {
    pub git_version: Option<String>,
    pub failure: Option<GitFailure>,
    /// `rev-parse --show-toplevel`: the real worktree root, which
    /// may be above the folder the user picked.
    pub root: Option<String>,
    /// Current branch; `None` on a detached HEAD (see `detached`)
    /// or an unborn branch with no commits yet (branch is still
    /// reported by symbolic-ref then, so this stays `Some`).
    pub branch: Option<String>,
    pub detached: Option<String>,
    pub upstream: Option<String>,
    pub ahead: u32,
    pub behind: u32,
    pub status: Vec<GitStatusEntry>,
    pub branches: Vec<GitBranch>,
    pub log: Vec<GitCommit>,
    pub remotes: Vec<GitRemote>,
    pub diff_stat: String,
    pub diff: String,
    pub diff_truncated: bool,
}

impl GitSnapshot {
    pub fn staged_count(&self) -> usize {
        self.status.iter().filter(|e| e.is_staged()).count()
    }

    pub fn is_clean(&self) -> bool {
        self.failure.is_none() && self.status.is_empty()
    }
}

/// Discovery result: repository worktree roots under the searched
/// folder, sorted, deduplicated.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitDiscovery {
    pub git_version: Option<String>,
    pub failure: Option<GitFailure>,
    pub repos: Vec<String>,
    pub truncated: bool,
}

fn first_line(body: &str) -> Option<String> {
    body.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
}

/// Unquote a porcelain path. With `core.quotepath=false` git only
/// quotes paths containing control characters, `"` or `\`, using
/// C-style escapes; anything unrecognized is kept verbatim.
fn unquote_path(raw: &str) -> String {
    let Some(inner) = raw
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    else {
        return raw.to_string();
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Parse `git status --porcelain=v1` output.
pub fn parse_status(output: &str) -> Vec<GitStatusEntry> {
    let mut entries = Vec::new();
    for line in output.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let mut chars = line.chars();
        let (Some(index), Some(worktree), Some(' ')) = (chars.next(), chars.next(), chars.next())
        else {
            continue;
        };
        // `chars` consumed exactly the two status columns and the
        // space; slicing by byte offset would panic when a hostile
        // or corrupted line starts with multi-byte characters
        // (found by the issue #83 fuzz tests).
        let rest = chars.as_str();
        if rest.is_empty() {
            continue;
        }
        // Rename/copy: `orig -> path` (either side may be quoted).
        let (orig_path, path) = match rest.split_once(" -> ") {
            Some((orig, path)) if matches!(index, 'R' | 'C') => {
                (Some(unquote_path(orig)), unquote_path(path))
            }
            _ => (None, unquote_path(rest)),
        };
        entries.push(GitStatusEntry {
            index,
            worktree,
            path,
            orig_path,
        });
    }
    entries
}

/// Parse the snapshot script's sectioned output. `requested` is
/// the folder the user picked, named in the not-a-repository
/// state. Never invents: a missing/failed section is empty data
/// plus, for the root probe, the classified failure.
pub fn parse_snapshot_output(output: &str, requested: &str) -> GitSnapshot {
    let sections = split_sections(output);
    let mut snapshot = GitSnapshot::default();
    if let Some(version) = section(&sections, "git-version") {
        snapshot.git_version =
            first_line(&version.body).filter(|line| line.to_lowercase().contains("git version"));
    }
    if section(&sections, "missing").is_some() || snapshot.git_version.is_none() {
        snapshot.failure = Some(GitFailure::GitMissing);
        return snapshot;
    }
    let root = section(&sections, "root");
    match root {
        Some(root) if root.exit_code == Some(0) => {
            snapshot.root = first_line(&root.body);
        }
        Some(root) => {
            let message = root.body.trim().to_string();
            snapshot.failure = Some(if message.to_lowercase().contains("not a git repository") {
                GitFailure::NotARepository(requested.to_string())
            } else if message.is_empty() {
                GitFailure::Unknown("git could not read this folder.".into())
            } else {
                GitFailure::Unknown(message)
            });
            return snapshot;
        }
        None => {
            snapshot.failure = Some(GitFailure::Unknown(
                "The Git snapshot came back incomplete; refresh to retry.".into(),
            ));
            return snapshot;
        }
    }

    if let Some(branch) = section(&sections, "branch").and_then(|s| first_line(&s.body)) {
        if let Some(sha) = branch.strip_prefix("detached:") {
            snapshot.detached = Some(sha.to_string());
        } else {
            snapshot.branch = Some(branch);
        }
    }
    if let Some(upstream) = section(&sections, "upstream")
        && upstream.exit_code == Some(0)
    {
        snapshot.upstream = first_line(&upstream.body);
    }
    if let Some(counts) = section(&sections, "ahead-behind")
        && counts.exit_code == Some(0)
        && let Some(line) = first_line(&counts.body)
    {
        let mut parts = line.split_whitespace();
        snapshot.ahead = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        snapshot.behind = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    }
    if let Some(status) = section(&sections, "status")
        && status.exit_code == Some(0)
    {
        snapshot.status = parse_status(&status.body);
    }
    if let Some(branches) = section(&sections, "branches")
        && branches.exit_code == Some(0)
    {
        for line in branches.body.lines() {
            let mut fields = line.split('\t');
            let (Some(head), Some(refname), Some(sha)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let upstream = fields
                .next()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string);
            let (name, remote) = if let Some(name) = refname.strip_prefix("refs/heads/") {
                (name.to_string(), false)
            } else if let Some(name) = refname.strip_prefix("refs/remotes/") {
                // `origin/HEAD` is a symref alias, not a branch
                // anyone checks out.
                if name.ends_with("/HEAD") {
                    continue;
                }
                (name.to_string(), true)
            } else {
                continue;
            };
            snapshot.branches.push(GitBranch {
                name,
                sha: sha.trim().to_string(),
                upstream,
                current: head.trim() == "*",
                remote,
            });
        }
        // Current first, then local, then remote; name order inside.
        snapshot.branches.sort_by(|a, b| {
            b.current
                .cmp(&a.current)
                .then(a.remote.cmp(&b.remote))
                .then(a.name.cmp(&b.name))
        });
    }
    if let Some(log) = section(&sections, "log")
        && log.exit_code == Some(0)
    {
        for line in log.body.lines() {
            let mut fields = line.splitn(4, '\t');
            let (Some(hash), Some(date), Some(author), Some(subject)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            snapshot.log.push(GitCommit {
                hash: hash.trim().to_string(),
                date: date.trim().to_string(),
                author: author.trim().to_string(),
                subject: subject.trim().to_string(),
            });
        }
    }
    if let Some(remotes) = section(&sections, "remotes")
        && remotes.exit_code == Some(0)
    {
        for line in remotes.body.lines() {
            // `name<TAB>url (fetch|push)`; keep the fetch URL.
            let Some((name, rest)) = line.split_once('\t') else {
                continue;
            };
            let Some(url) = rest.strip_suffix(" (fetch)") else {
                continue;
            };
            if !snapshot.remotes.iter().any(|r| r.name == name) {
                snapshot.remotes.push(GitRemote {
                    name: name.to_string(),
                    url: url.to_string(),
                });
            }
        }
    }
    if let Some(stat) = section(&sections, "diff-stat") {
        snapshot.diff_stat = stat.body.trim_end().to_string();
    }
    if let Some(diff) = section(&sections, "diff") {
        let lines: Vec<&str> = diff.body.lines().collect();
        snapshot.diff_truncated = lines.len() > DIFF_LINE_CAP;
        snapshot.diff = lines
            .iter()
            .take(DIFF_LINE_CAP)
            .copied()
            .collect::<Vec<_>>()
            .join("\n");
    }
    snapshot
}

/// Parse the discovery script's output: `.git` paths become their
/// parent worktree roots.
pub fn parse_discover_output(output: &str) -> GitDiscovery {
    let sections = split_sections(output);
    let mut discovery = GitDiscovery::default();
    if let Some(version) = section(&sections, "git-version") {
        discovery.git_version =
            first_line(&version.body).filter(|line| line.to_lowercase().contains("git version"));
    }
    if section(&sections, "missing").is_some() || discovery.git_version.is_none() {
        discovery.failure = Some(GitFailure::GitMissing);
        return discovery;
    }
    if let Some(repos) = section(&sections, "repos") {
        let mut found: Vec<String> = repos
            .body
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .filter_map(|line| {
                line.strip_suffix("/.git")
                    .map(str::to_string)
                    .or_else(|| (line == ".git").then(|| ".".to_string()))
            })
            .collect();
        discovery.truncated = found.len() > DISCOVER_CAP;
        found.sort();
        found.dedup();
        found.truncate(DISCOVER_CAP);
        discovery.repos = found;
    }
    discovery
}

// ---------- validation ----------

fn invalid(field: &'static str, value: &str, reason: &'static str) -> OpsError {
    OpsError::InvalidValue {
        field,
        value: value.to_string(),
        reason,
    }
}

/// A folder on the server (repository root or clone parent).
/// Shell-escaped at the call site; this rejects what escaping
/// cannot make meaningful: empty, control characters, absurd
/// length.
pub fn validate_repo_path(path: &str) -> Result<&str> {
    if path.trim().is_empty() {
        return Err(invalid("path", path, "must not be empty"));
    }
    if path.len() > 4096 {
        return Err(invalid("path", path, "is too long"));
    }
    if path.chars().any(|c| c.is_control()) {
        return Err(invalid("path", path, "must not contain control characters"));
    }
    Ok(path)
}

/// A branch name git will accept (`git check-ref-format` rules,
/// the subset that matters before a round trip): no leading `-`
/// or `.`, no `..`, `@{`, `~ ^ : ? * [ \`, no spaces/control, no
/// trailing `/`, `.` or `.lock`, no empty component.
pub fn validate_branch_name(name: &str) -> Result<&str> {
    let bad = |reason| invalid("branch", name, reason);
    if name.is_empty() || name.len() > 255 {
        return Err(bad("must be 1-255 characters"));
    }
    if name.starts_with('-') || name.starts_with('.') || name.starts_with('/') {
        return Err(bad("must not start with '-', '.' or '/'"));
    }
    if name.ends_with('/') || name.ends_with('.') || name.ends_with(".lock") {
        return Err(bad("must not end with '/', '.' or '.lock'"));
    }
    if name.contains("..") || name.contains("@{") || name.contains("//") || name == "@" {
        return Err(bad("contains a sequence git forbids in ref names"));
    }
    if name.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
    }) {
        return Err(bad("contains a character git forbids in ref names"));
    }
    if name
        .split('/')
        .any(|part| part.starts_with('.') || part.ends_with(".lock"))
    {
        return Err(bad("a path component starts with '.' or ends with '.lock'"));
    }
    Ok(name)
}

/// A clone source. Allowlist: `https://`, `http://`, `git://`,
/// `ssh://`, `git+ssh://`, scp-like `user@host:path`, and local
/// paths (`/…`, `./…`, `../…`, `~/…`). Everything else — notably
/// `ext::` command transport and `-`-leading flag lookalikes —
/// is refused here, before the server sees it.
pub fn validate_clone_url(url: &str) -> Result<&str> {
    let url = url.trim();
    let bad = |reason| invalid("clone URL", url, reason);
    if url.is_empty() || url.len() > 2048 {
        return Err(bad("must be 1-2048 characters"));
    }
    if url.starts_with('-') {
        return Err(bad("must not start with '-'"));
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(bad("must not contain spaces or control characters"));
    }
    if url.contains("::") {
        return Err(bad("transport syntax like ext:: is not allowed"));
    }
    if let Some((scheme, _)) = url.split_once("://") {
        return match scheme.to_lowercase().as_str() {
            "https" | "http" | "git" | "ssh" | "git+ssh" => Ok(url),
            _ => Err(bad("only https/http/git/ssh clone URLs are allowed")),
        };
    }
    // Local paths and scp-like user@host:path.
    if url.starts_with('/')
        || url.starts_with("./")
        || url.starts_with("../")
        || url.starts_with("~/")
    {
        return Ok(url);
    }
    if let Some((user_host, path)) = url.split_once(':')
        && user_host.contains('@')
        && !path.is_empty()
    {
        return Ok(url);
    }
    Err(bad(
        "expected an https/ssh/git URL, user@host:path, or a local path",
    ))
}

/// The folder name a clone creates (single component).
pub fn validate_clone_dir(dir: &str) -> Result<&str> {
    let dir = dir.trim();
    if dir.is_empty()
        || dir.len() > 255
        || dir.starts_with('-')
        || dir.contains('/')
        || dir.contains('\\')
        || dir == "."
        || dir == ".."
        || dir.chars().any(|c| c.is_control())
    {
        return Err(invalid(
            "clone folder",
            dir,
            "must be one folder name, no slashes",
        ));
    }
    Ok(dir)
}

/// A repo-relative path from the status list (stage/unstage/
/// discard targets). Absolute paths and `..` components are
/// refused so an action can never reach outside the worktree.
pub fn validate_rel_path(path: &str) -> Result<&str> {
    if path.is_empty() || path.len() > 4096 {
        return Err(invalid("path", path, "must not be empty"));
    }
    if path.starts_with('/') || path.starts_with('-') {
        return Err(invalid("path", path, "must be repo-relative"));
    }
    if path.chars().any(|c| c.is_control()) {
        return Err(invalid("path", path, "must not contain control characters"));
    }
    if path.split('/').any(|part| part == "..") {
        return Err(invalid("path", path, "must not contain '..'"));
    }
    Ok(path)
}

pub fn validate_commit_message(message: &str) -> Result<&str> {
    let message = message.trim();
    if message.is_empty() {
        return Err(invalid("commit message", message, "must not be empty"));
    }
    if message.len() > 10_000 {
        return Err(invalid("commit message", message, "is too long"));
    }
    if message
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        return Err(invalid(
            "commit message",
            message,
            "must not contain control characters",
        ));
    }
    Ok(message)
}

// ---------- command builders ----------

/// Exec command for the snapshot script: the login shell only
/// parses `exec sh -s -- '<repo>'`, the script arrives on stdin.
pub fn build_snapshot_command(repo: &str) -> Result<String> {
    Ok(format!(
        "exec sh -s -- {}",
        shell_escape(validate_repo_path(repo)?)
    ))
}

/// Exec command for the discovery script, same delivery.
pub fn build_discover_command(root: &str) -> Result<String> {
    Ok(format!(
        "exec sh -s -- {}",
        shell_escape(validate_repo_path(root)?)
    ))
}

/// One mutating Git action. The UI confirms the destructive ones
/// ([`GitAction::needs_confirmation`]) with the consequence named
/// before this is ever built.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GitAction {
    /// `git pull --ff-only`: fast-forward only, never a merge
    /// commit, never an editor.
    Pull {
        repo: String,
    },
    Push {
        repo: String,
    },
    Fetch {
        repo: String,
    },
    /// Commit what is staged. Staging is its own explicit step
    /// ([`GitAction::StageAll`] / [`GitAction::Stage`]).
    Commit {
        repo: String,
        message: String,
    },
    StageAll {
        repo: String,
    },
    Stage {
        repo: String,
        path: String,
    },
    Unstage {
        repo: String,
        path: String,
    },
    /// Throw away unstaged changes to one tracked file.
    Discard {
        repo: String,
        path: String,
    },
    /// `git switch <branch>` (local name; see
    /// [`GitBranch::checkout_name`]).
    Checkout {
        repo: String,
        branch: String,
    },
    CreateBranch {
        repo: String,
        branch: String,
    },
    Clone {
        parent: String,
        url: String,
        dir: Option<String>,
    },
}

impl GitAction {
    /// Actions that change the working tree, publish commits, or
    /// throw work away confirm first. Fetch/stage/commit/clone
    /// are additive or read-only and run directly.
    pub fn needs_confirmation(&self) -> bool {
        matches!(
            self,
            GitAction::Pull { .. }
                | GitAction::Push { .. }
                | GitAction::Discard { .. }
                | GitAction::Checkout { .. }
        )
    }

    /// Present-tense label for the busy/status line.
    pub fn label(&self) -> String {
        match self {
            GitAction::Pull { .. } => "Pulling (fast-forward only)".into(),
            GitAction::Push { .. } => "Pushing".into(),
            GitAction::Fetch { .. } => "Fetching".into(),
            GitAction::Commit { .. } => "Committing".into(),
            GitAction::StageAll { .. } => "Staging all changes".into(),
            GitAction::Stage { path, .. } => format!("Staging {path}"),
            GitAction::Unstage { path, .. } => format!("Unstaging {path}"),
            GitAction::Discard { path, .. } => format!("Discarding changes to {path}"),
            GitAction::Checkout { branch, .. } => format!("Checking out {branch}"),
            GitAction::CreateBranch { branch, .. } => format!("Creating branch {branch}"),
            GitAction::Clone { url, .. } => format!("Cloning {url}"),
        }
    }

    /// Repository folder the snapshot refreshes afterwards (the
    /// clone parent for a clone; the UI then opens the new repo).
    pub fn repo(&self) -> &str {
        match self {
            GitAction::Pull { repo }
            | GitAction::Push { repo }
            | GitAction::Fetch { repo }
            | GitAction::Commit { repo, .. }
            | GitAction::StageAll { repo }
            | GitAction::Stage { repo, .. }
            | GitAction::Unstage { repo, .. }
            | GitAction::Discard { repo, .. }
            | GitAction::Checkout { repo, .. }
            | GitAction::CreateBranch { repo, .. } => repo,
            GitAction::Clone { parent, .. } => parent,
        }
    }
}

/// Build the exec command for one action. `env …` prefix (not
/// shell assignment syntax) so any login shell parses it.
pub fn build_git_action_command(action: &GitAction) -> Result<String> {
    let base = |repo: &str| -> Result<String> {
        Ok(format!(
            "env GIT_TERMINAL_PROMPT=0 GIT_EDITOR=true git --no-pager \
             -c protocol.ext.allow=never -C {}",
            shell_escape(validate_repo_path(repo)?)
        ))
    };
    Ok(match action {
        GitAction::Pull { repo } => format!("{} pull --ff-only", base(repo)?),
        GitAction::Push { repo } => format!("{} push", base(repo)?),
        GitAction::Fetch { repo } => format!("{} fetch", base(repo)?),
        GitAction::Commit { repo, message } => format!(
            "{} commit -m {}",
            base(repo)?,
            shell_escape(validate_commit_message(message)?)
        ),
        GitAction::StageAll { repo } => format!("{} add -A", base(repo)?),
        GitAction::Stage { repo, path } => format!(
            "{} add -- {}",
            base(repo)?,
            shell_escape(validate_rel_path(path)?)
        ),
        GitAction::Unstage { repo, path } => format!(
            "{} restore --staged -- {}",
            base(repo)?,
            shell_escape(validate_rel_path(path)?)
        ),
        GitAction::Discard { repo, path } => format!(
            "{} restore --worktree -- {}",
            base(repo)?,
            shell_escape(validate_rel_path(path)?)
        ),
        GitAction::Checkout { repo, branch } => format!(
            "{} switch {}",
            base(repo)?,
            shell_escape(validate_branch_name(branch)?)
        ),
        GitAction::CreateBranch { repo, branch } => format!(
            "{} switch -c {}",
            base(repo)?,
            shell_escape(validate_branch_name(branch)?)
        ),
        GitAction::Clone { parent, url, dir } => {
            let mut cmd = format!(
                "{} clone -- {}",
                base(parent)?,
                shell_escape(validate_clone_url(url)?)
            );
            if let Some(dir) = dir {
                cmd.push(' ');
                cmd.push_str(&shell_escape(validate_clone_dir(dir)?));
            }
            cmd
        }
    })
}

/// Turn a finished action's captured output into the message the
/// UI shows. Success carries git's own last lines (push/clone
/// report on stderr); failure carries git's message plus a hint
/// for the failures a user can actually fix. Output is capped —
/// a clone progress flood is not a status message.
pub fn classify_git_result(
    stdout: &str,
    stderr: &str,
    exit_code: Option<i32>,
) -> std::result::Result<String, String> {
    let combined: Vec<&str> = stdout
        .lines()
        .chain(stderr.lines())
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let tail = |lines: &[&str], max: usize| -> String {
        let start = lines.len().saturating_sub(max);
        lines[start..].join("\n")
    };
    match exit_code {
        Some(0) => {
            let message = tail(&combined, 4);
            Ok(if message.is_empty() {
                "Done".into()
            } else {
                message
            })
        }
        _ => {
            let message = tail(&combined, 8);
            let lower = message.to_lowercase();
            let hint = if lower.contains("permission denied (publickey)")
                || lower.contains("authentication failed")
                || lower.contains("could not read username")
            {
                Some(
                    "The server could not authenticate to the remote. Git uses the \
                     server login's own SSH keys/credential helper — Veyhost does \
                     not lend it your vault credentials.",
                )
            } else if lower.contains("not a git repository") {
                Some("That folder is not inside a Git working tree anymore; refresh.")
            } else if lower.contains("would be overwritten") || lower.contains("local changes") {
                Some(
                    "Uncommitted changes block this. Commit or discard them first — \
                     Veyhost never stashes or overwrites silently.",
                )
            } else if lower.contains("non-fast-forward") || lower.contains("[rejected]") {
                Some("The remote moved ahead. Pull (fast-forward) first, then push again.")
            } else if lower.contains("not possible to fast-forward") || lower.contains("divergent")
            {
                Some(
                    "Local and remote history diverged, so the fast-forward pull \
                     refused. Reconcile in a terminal (merge or rebase) — Veyhost \
                     does not create merge commits for you.",
                )
            } else if lower.contains("no upstream") || lower.contains("has no upstream branch") {
                Some(
                    "This branch has no upstream yet. Push once from a terminal \
                     with git push -u origin <branch> to set it.",
                )
            } else if lower.contains("nothing to commit") {
                Some("Nothing is staged. Stage changes first, then commit.")
            } else if lower.contains("already exists and is not an empty directory") {
                Some("That folder already exists on the server; pick another name.")
            } else {
                None
            };
            Err(match (message.is_empty(), hint) {
                (true, Some(hint)) => hint.to_string(),
                (true, None) => match exit_code {
                    Some(code) => format!("git exited with status {code} and no output"),
                    None => "git did not report an exit status".into(),
                },
                (false, Some(hint)) => format!("{message}\n{hint}"),
                (false, None) => message,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SNAPSHOT: &str = "\
banner noise
@@veyhost:git-version@@
git version 2.43.0
@@veyhost:exit:git-version:0@@
@@veyhost:root@@
/home/deploy/app
@@veyhost:exit:root:0@@
@@veyhost:branch@@
main
@@veyhost:exit:branch:0@@
@@veyhost:upstream@@
origin/main
@@veyhost:exit:upstream:0@@
@@veyhost:ahead-behind@@
2\t1
@@veyhost:exit:ahead-behind:0@@
@@veyhost:status@@
 M src/main.rs
M  src/lib.rs
MM both.rs
?? notes.txt
R  old.rs -> new.rs
A  \"quoted name.rs\"
@@veyhost:exit:status:0@@
@@veyhost:branches@@
*\trefs/heads/main\tabc1234\torigin/main
 \trefs/heads/feature/x\tdef5678\t
 \trefs/remotes/origin/main\tabc1234\t
 \trefs/remotes/origin/HEAD\tabc1234\t
 \trefs/remotes/origin/feature/x\tdef5678\t
@@veyhost:exit:branches:0@@
@@veyhost:log@@
abc1234\t2026-12-29\tsooz\tfeat: thing
def5678\t2026-12-28\tsooz\tfix: other
@@veyhost:exit:log:0@@
@@veyhost:remotes@@
origin\tgit@github.com:Soozism/Veyhost.git (fetch)
origin\tgit@github.com:Soozism/Veyhost.git (push)
@@veyhost:exit:remotes:0@@
@@veyhost:diff-stat@@
 src/main.rs | 2 +-
@@veyhost:exit:diff-stat:0@@
@@veyhost:diff@@
diff --git a/src/main.rs b/src/main.rs
-old
+new
@@veyhost:exit:diff:0@@
";

    #[test]
    fn snapshot_parses_every_section() {
        let snap = parse_snapshot_output(SNAPSHOT, "/home/deploy/app/sub");
        assert_eq!(snap.failure, None);
        assert_eq!(snap.git_version.as_deref(), Some("git version 2.43.0"));
        assert_eq!(snap.root.as_deref(), Some("/home/deploy/app"));
        assert_eq!(snap.branch.as_deref(), Some("main"));
        assert_eq!(snap.upstream.as_deref(), Some("origin/main"));
        assert_eq!((snap.ahead, snap.behind), (2, 1));
        assert_eq!(snap.status.len(), 6);
        assert_eq!(snap.status[0].label(), "modified");
        assert!(snap.status[1].is_staged() && !snap.status[1].is_unstaged());
        assert_eq!(snap.status[2].label(), "staged + modified");
        assert!(snap.status[3].is_untracked());
        assert_eq!(snap.status[4].orig_path.as_deref(), Some("old.rs"));
        assert_eq!(snap.status[4].path, "new.rs");
        assert_eq!(snap.status[5].path, "quoted name.rs");
        assert_eq!(snap.staged_count(), 4);
        // origin/HEAD dropped, current first.
        assert_eq!(snap.branches.len(), 4);
        assert!(snap.branches[0].current);
        let remote_feature = snap
            .branches
            .iter()
            .find(|b| b.name == "origin/feature/x")
            .unwrap();
        assert_eq!(remote_feature.checkout_name(), "feature/x");
        assert_eq!(snap.log.len(), 2);
        assert_eq!(snap.log[0].subject, "feat: thing");
        assert_eq!(snap.remotes.len(), 1);
        assert!(snap.diff.contains("+new"));
        assert!(!snap.diff_truncated);
        assert!(!snap.is_clean());
    }

    #[test]
    fn snapshot_missing_git_and_not_a_repo_are_distinct() {
        let missing = parse_snapshot_output(
            "@@veyhost:git-version@@\nsh: git: not found\n@@veyhost:exit:git-version:127@@\n@@veyhost:missing@@\nmissing\n@@veyhost:exit:missing:0@@\n",
            "/srv/x",
        );
        assert_eq!(missing.failure, Some(GitFailure::GitMissing));

        let not_repo = parse_snapshot_output(
            "@@veyhost:git-version@@\ngit version 2.43.0\n@@veyhost:exit:git-version:0@@\n@@veyhost:root@@\nfatal: not a git repository (or any of the parent directories): .git\n@@veyhost:exit:root:128@@\n",
            "/srv/x",
        );
        assert_eq!(
            not_repo.failure,
            Some(GitFailure::NotARepository("/srv/x".into()))
        );
    }

    #[test]
    fn snapshot_detached_and_empty_log() {
        let snap = parse_snapshot_output(
            "@@veyhost:git-version@@\ngit version 2.43.0\n@@veyhost:exit:git-version:0@@\n@@veyhost:root@@\n/r\n@@veyhost:exit:root:0@@\n@@veyhost:branch@@\ndetached:abc1234\n@@veyhost:exit:branch:0@@\n@@veyhost:log@@\nfatal: your current branch 'main' does not have any commits yet\n@@veyhost:exit:log:128@@\n",
            "/r",
        );
        assert_eq!(snap.detached.as_deref(), Some("abc1234"));
        assert_eq!(snap.branch, None);
        assert!(snap.log.is_empty());
        assert!(snap.is_clean());
    }

    #[test]
    fn discovery_maps_git_dirs_to_roots_sorted_deduped() {
        let out = "@@veyhost:git-version@@\ngit version 2.43.0\n@@veyhost:exit:git-version:0@@\n@@veyhost:repos@@\n/home/u/b/.git\n/home/u/a/.git\n/home/u/a/.git\n/home/u/wt/.git\n@@veyhost:exit:repos:0@@\n";
        let found = parse_discover_output(out);
        assert_eq!(found.repos, ["/home/u/a", "/home/u/b", "/home/u/wt"]);
        assert!(!found.truncated);
        assert_eq!(
            parse_discover_output("@@veyhost:missing@@\nmissing\n").failure,
            Some(GitFailure::GitMissing)
        );
    }

    #[test]
    fn branch_validation() {
        for ok in ["main", "feature/x-1.2", "release_2026", "a"] {
            assert!(validate_branch_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-rf",
            "--force",
            "a b",
            "a..b",
            "a@{b}",
            "a~1",
            "a:b",
            "a?b",
            "a*b",
            "a[b",
            "a\\b",
            ".hidden",
            "a/.hidden",
            "a.lock",
            "a/",
            "/a",
            "a//b",
            "@",
            "a\nb",
        ] {
            assert!(validate_branch_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn clone_url_allowlist() {
        for ok in [
            "https://github.com/Soozism/Veyhost.git",
            "git@github.com:Soozism/Veyhost.git",
            "ssh://git@example.com/repo.git",
            "git://example.com/repo.git",
            "/srv/repos/x.git",
            "../x",
            "~/x",
        ] {
            assert!(validate_clone_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-c",
            "--upload-pack=touch /tmp/x",
            "ext::sh -c id",
            "fd::17",
            "ftp://example.com/x",
            "https://example.com/a b",
            "example.com/repo",
            "https://example.com/x\ny",
        ] {
            assert!(validate_clone_url(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rel_path_and_message_validation() {
        assert!(validate_rel_path("src/main.rs").is_ok());
        for bad in ["", "/etc/passwd", "../secret", "a/../b", "-rf"] {
            assert!(validate_rel_path(bad).is_err(), "{bad:?}");
        }
        assert!(validate_commit_message("  fix: x  ").is_ok());
        assert!(validate_commit_message("   ").is_err());
    }

    #[test]
    fn action_commands_escape_and_never_prompt() {
        let pull = build_git_action_command(&GitAction::Pull {
            repo: "/home/u/my app".into(),
        })
        .unwrap();
        assert_eq!(
            pull,
            "env GIT_TERMINAL_PROMPT=0 GIT_EDITOR=true git --no-pager \
             -c protocol.ext.allow=never -C '/home/u/my app' pull --ff-only"
        );
        let commit = build_git_action_command(&GitAction::Commit {
            repo: "/r".into(),
            message: "it's $(reboot); done".into(),
        })
        .unwrap();
        assert!(
            commit.contains("commit -m 'it'\\''s $(reboot); done'"),
            "{commit}"
        );
        let clone = build_git_action_command(&GitAction::Clone {
            parent: "/srv".into(),
            url: "https://example.com/x.git".into(),
            dir: Some("x".into()),
        })
        .unwrap();
        assert!(
            clone.ends_with("clone -- 'https://example.com/x.git' 'x'"),
            "{clone}"
        );
        // Injection attempts are refused before escaping matters.
        assert!(
            build_git_action_command(&GitAction::Checkout {
                repo: "/r".into(),
                branch: "--force".into(),
            })
            .is_err()
        );
        assert!(
            build_git_action_command(&GitAction::Clone {
                parent: "/srv".into(),
                url: "ext::sh -c id".into(),
                dir: None,
            })
            .is_err()
        );
        assert!(GitAction::Push { repo: "/r".into() }.needs_confirmation());
        assert!(!GitAction::Fetch { repo: "/r".into() }.needs_confirmation());
    }

    #[test]
    fn classify_result_hints() {
        assert_eq!(
            classify_git_result("Already up to date.\n", "", Some(0)).unwrap(),
            "Already up to date."
        );
        let auth = classify_git_result(
            "",
            "git@github.com: Permission denied (publickey).\nfatal: Could not read from remote repository.",
            Some(128),
        )
        .unwrap_err();
        assert!(auth.contains("server login's own SSH keys"), "{auth}");
        let rejected =
            classify_git_result("", "! [rejected] main -> main (non-fast-forward)", Some(1))
                .unwrap_err();
        assert!(rejected.contains("Pull (fast-forward) first"), "{rejected}");
        assert!(
            classify_git_result("", "", Some(3))
                .unwrap_err()
                .contains("status 3")
        );
    }

    #[test]
    fn scripts_are_lf_and_bounded() {
        for script in [SNAPSHOT_SCRIPT, DISCOVER_SCRIPT] {
            assert!(!script.contains('\r'));
        }
        assert!(SNAPSHOT_SCRIPT.contains("head -n 1501"));
        assert!(DISCOVER_SCRIPT.contains("-maxdepth 5"));
        assert_eq!(
            build_snapshot_command("/a b").unwrap(),
            "exec sh -s -- '/a b'"
        );
        assert!(build_discover_command("").is_err());
    }
}
