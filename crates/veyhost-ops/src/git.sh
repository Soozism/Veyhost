#!/bin/sh
# Veyhost Git snapshot (issue #122): one read-only round trip over
# an SSH exec channel. $1 is the repository folder on the server;
# the server's own git does all the work, nothing is installed and
# nothing is written. Output is @@veyhost:<name>@@ sections (see
# split_sections in lib.rs); the patch diff is last so a marker-like
# line inside a diff can only truncate the diff itself.
repo=$1
export GIT_TERMINAL_PROMPT=0
export GIT_EDITOR=true

section() { printf '@@veyhost:%s@@\n' "$1"; }
endsection() { printf '@@veyhost:exit:%s:%s@@\n' "$1" "$2"; }
g() { git --no-pager -C "$repo" "$@"; }

section git-version
git --version 2>&1
endsection git-version $?

if ! command -v git >/dev/null 2>&1; then
    section missing
    echo missing
    endsection missing 0
    exit 0
fi

section root
g rev-parse --show-toplevel 2>&1
endsection root $?

section branch
branch=$(g symbolic-ref --short -q HEAD 2>/dev/null)
if [ -n "$branch" ]; then
    echo "$branch"
else
    sha=$(g rev-parse --short HEAD 2>/dev/null)
    if [ -n "$sha" ]; then
        echo "detached:$sha"
    fi
fi
endsection branch 0

section upstream
g rev-parse --abbrev-ref --symbolic-full-name '@{upstream}' 2>/dev/null
endsection upstream $?

section ahead-behind
g rev-list --left-right --count 'HEAD...@{upstream}' 2>/dev/null
endsection ahead-behind $?

section status
g -c core.quotepath=false status --porcelain=v1 --untracked-files=normal 2>&1
endsection status $?

section branches
g for-each-ref --format='%(HEAD)%09%(refname)%09%(objectname:short)%09%(upstream:short)' refs/heads refs/remotes 2>&1
endsection branches $?

section log
g log -n 30 --date=short --format='%h%x09%ad%x09%an%x09%s' 2>&1
endsection log $?

section remotes
g remote -v 2>&1
endsection remotes $?

section diff-stat
g diff --stat 2>&1
g diff --cached --stat 2>&1
endsection diff-stat 0

# One line past the cap so the parser can say the diff was cut.
section diff
{ g diff 2>/dev/null; g diff --cached 2>/dev/null; } | head -n 1501
endsection diff 0
