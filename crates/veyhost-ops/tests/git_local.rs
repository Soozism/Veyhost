//! End-to-end Git backend checks against the local `git`
//! (issue #122): the exact command strings and script bytes the
//! SSH exec channel carries, run through a local `sh` against a
//! throwaway bare remote. Skips quietly when git is absent.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use veyhost_ops::git::{
    GitAction, build_discover_command, build_git_action_command, build_snapshot_command,
    classify_git_result, discover_script_bytes, parse_discover_output, parse_snapshot_output,
    snapshot_script_bytes,
};

fn sh(command: &str, stdin: Option<&[u8]>) -> (String, String, Option<i32>) {
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(command)
        .env("GIT_AUTHOR_NAME", "Veyhost Test")
        .env("GIT_AUTHOR_EMAIL", "test@veyhost.invalid")
        .env("GIT_COMMITTER_NAME", "Veyhost Test")
        .env("GIT_COMMITTER_EMAIL", "test@veyhost.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("sh exists");
    if let Some(bytes) = stdin {
        child.stdin.take().unwrap().write_all(bytes).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.code(),
    )
}

fn sh_ok(command: &str) -> String {
    let (stdout, stderr, code) = sh(command, None);
    assert_eq!(
        code,
        Some(0),
        "{command}\nstdout: {stdout}\nstderr: {stderr}"
    );
    stdout
}

fn action(action: GitAction) -> String {
    let command = build_git_action_command(&action).unwrap();
    let (stdout, stderr, code) = sh(&command, None);
    classify_git_result(&stdout, &stderr, code)
        .unwrap_or_else(|e| panic!("{action:?} via {command}: {e}"))
}

fn snapshot(repo: &Path) -> veyhost_ops::git::GitSnapshot {
    let repo = repo.to_string_lossy().into_owned();
    let command = build_snapshot_command(&repo).unwrap();
    let (stdout, stderr, code) = sh(&command, Some(&snapshot_script_bytes()));
    assert_eq!(code, Some(0), "snapshot stderr: {stderr}");
    parse_snapshot_output(&stdout, &repo)
}

#[test]
fn git_backend_against_real_git() {
    if Command::new("git").arg("--version").output().is_err() {
        return; // no git on this machine; parsers are unit-tested
    }
    let root: PathBuf = std::env::temp_dir().join(format!(
        "veyhost-git-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _cleanup = scopeguard(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = |p: &Path| p.to_string_lossy().into_owned();

    // Bare remote + seed commit.
    sh_ok(&format!(
        "git init -q --bare -b main '{}/origin.git' && git init -q -b main '{}/seed'",
        path(&root),
        path(&root)
    ));
    std::fs::write(root.join("seed/a.txt"), "one\n").unwrap();
    sh_ok(&format!(
        "git -C '{}/seed' add -A && git -C '{}/seed' commit -qm init && \
         git -C '{}/seed' remote add origin '{}/origin.git' && \
         git -C '{}/seed' push -q -u origin main",
        path(&root),
        path(&root),
        path(&root),
        path(&root),
        path(&root)
    ));

    // Clone through the action builder (local path URL).
    let work = root.join("work");
    std::fs::create_dir_all(&work).unwrap();
    action(GitAction::Clone {
        parent: path(&work),
        url: path(&root.join("origin.git")),
        dir: Some("app".into()),
    });
    let app = work.join("app");
    assert!(app.join("a.txt").exists());

    // Discovery finds seed + clone (bare origin has no .git entry
    // under itself at this depth naming, seed/app do).
    let command = build_discover_command(&path(&root)).unwrap();
    let (stdout, _, code) = sh(&command, Some(&discover_script_bytes()));
    assert_eq!(code, Some(0));
    let discovery = parse_discover_output(&stdout);
    assert!(discovery.failure.is_none(), "{discovery:?}");
    assert!(discovery.repos.contains(&path(&app)), "{discovery:?}");
    assert!(discovery.repos.contains(&path(&root.join("seed"))));

    // Clean snapshot: branch, upstream, log.
    let snap = snapshot(&app);
    assert!(snap.failure.is_none(), "{snap:?}");
    assert_eq!(snap.branch.as_deref(), Some("main"));
    assert_eq!(snap.upstream.as_deref(), Some("origin/main"));
    assert!(snap.is_clean());
    assert_eq!(snap.log.len(), 1);
    assert_eq!(snap.log[0].subject, "init");

    // Modify + untracked: status/diff, stage, commit, push.
    std::fs::write(app.join("a.txt"), "one\ntwo\n").unwrap();
    std::fs::write(app.join("b.txt"), "new\n").unwrap();
    let snap = snapshot(&app);
    assert_eq!(snap.status.len(), 2);
    assert!(snap.diff.contains("+two"), "{}", snap.diff);
    action(GitAction::StageAll { repo: path(&app) });
    assert_eq!(snapshot(&app).staged_count(), 2);
    action(GitAction::Commit {
        repo: path(&app),
        message: "feat: two".into(),
    });
    let snap = snapshot(&app);
    assert!(snap.is_clean());
    assert_eq!(snap.ahead, 1);
    action(GitAction::Push { repo: path(&app) });
    assert_eq!(snapshot(&app).ahead, 0);

    // Advance the remote from seed; pull fast-forwards.
    sh_ok(&format!("git -C '{}/seed' pull -q", path(&root)));
    std::fs::write(root.join("seed/c.txt"), "three\n").unwrap();
    sh_ok(&format!(
        "git -C '{}/seed' add -A && git -C '{}/seed' commit -qm three && \
         git -C '{}/seed' push -q",
        path(&root),
        path(&root),
        path(&root)
    ));
    action(GitAction::Fetch { repo: path(&app) });
    assert_eq!(snapshot(&app).behind, 1);
    action(GitAction::Pull { repo: path(&app) });
    assert!(app.join("c.txt").exists());
    assert_eq!(snapshot(&app).behind, 0);

    // Create + checkout branches; discard a change.
    action(GitAction::CreateBranch {
        repo: path(&app),
        branch: "feature/x".into(),
    });
    assert_eq!(snapshot(&app).branch.as_deref(), Some("feature/x"));
    std::fs::write(app.join("a.txt"), "dirty\n").unwrap();
    action(GitAction::Discard {
        repo: path(&app),
        path: "a.txt".into(),
    });
    assert!(snapshot(&app).is_clean());
    action(GitAction::Checkout {
        repo: path(&app),
        branch: "main".into(),
    });
    assert_eq!(snapshot(&app).branch.as_deref(), Some("main"));

    // Not-a-repository is a typed state, not an error.
    let snap = snapshot(&work);
    assert!(matches!(
        snap.failure,
        Some(veyhost_ops::git::GitFailure::NotARepository(_))
    ));
}

/// Tiny RAII temp-dir cleanup (no dev-dependency for one test).
struct Cleanup(PathBuf);
fn scopeguard(path: &Path) -> Cleanup {
    Cleanup(path.to_path_buf())
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
