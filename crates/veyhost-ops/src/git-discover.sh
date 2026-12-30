#!/bin/sh
# Veyhost Git discovery (issue #122): find repository working
# trees under $1 on the server, bounded so a huge home directory
# cannot hang the tab: depth 5, .git internals and the usual
# dependency/cache trees pruned, one past the 200 cap printed so
# the parser can say the list was cut. Read-only; permission
# errors are skipped silently (those folders are not ours to read).
root=$1

section() { printf '@@veyhost:%s@@\n' "$1"; }
endsection() { printf '@@veyhost:exit:%s:%s@@\n' "$1" "$2"; }

section git-version
git --version 2>&1
endsection git-version $?

if ! command -v git >/dev/null 2>&1; then
    section missing
    echo missing
    endsection missing 0
    exit 0
fi

section repos
find "$root" -maxdepth 5 \
    \( -name .git -prune -print \) -o \
    \( -type d \( -name node_modules -o -name .cache -o -name target \) -prune \) \
    2>/dev/null | head -n 201
endsection repos 0
