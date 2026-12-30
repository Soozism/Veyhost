# veyhost agentless services snapshot v1: systemd services (loaded
# state merged with unit-file enablement) and timers, in one exec
# round trip. Installs nothing, writes nothing, changes nothing:
# list-units/list-unit-files/list-timers only read. Output is
# sectioned with @@veyhost:<name>@@ markers and
# @@veyhost:exit:<name>:<code>@@ after each command, stderr merged
# into its section so "not booted with systemd" / permission errors
# stay attributable. Actions (start/stop/...) are separate commands
# built by build_service_action_command, never part of this script.
export LC_ALL=C

section() {
  printf '@@veyhost:%s@@\n' "$1"
}
exit_marker() {
  printf '@@veyhost:exit:%s:%s@@\n' "$1" "$2"
}

# The three systemctl reads and the crontab read are independent;
# run them in parallel (each capped at 8 s when timeout(1) exists)
# instead of serial D-Bus round trips on a loaded host. Output
# sections and exit markers are identical to the sequential form.
command -v timeout >/dev/null 2>&1 || timeout() { shift; "$@"; }
tmp=$(mktemp -d 2>/dev/null) || tmp=""
run_section() {
  # $1 = section name, rest = command
  name=$1; shift
  if [ -n "$tmp" ]; then
    ( timeout 8 "$@" >"$tmp/$name.out" 2>&1; echo $? >"$tmp/$name.code" ) &
  else
    section "$name"
    timeout 8 "$@" 2>&1
    exit_marker "$name" $?
  fi
}
emit_section() {
  [ -n "$tmp" ] || return 0
  section "$1"
  cat "$tmp/$1.out" 2>/dev/null
  exit_marker "$1" "$(cat "$tmp/$1.code" 2>/dev/null || echo 1)"
}

if ! command -v systemctl >/dev/null 2>&1; then
  section systemctl-missing
  printf '%s\n' 'systemctl: command not found (systemd is not installed)'
  exit_marker systemctl-missing 127
else
  run_section units systemctl list-units --type=service --all --no-legend --plain --no-pager
  run_section unit-files systemctl list-unit-files --type=service --no-legend --plain --no-pager
  run_section timers systemctl list-timers --all --no-legend --plain --no-pager
fi
if command -v crontab >/dev/null 2>&1; then
  run_section crontab-user crontab -l
fi
wait
if command -v systemctl >/dev/null 2>&1; then
  emit_section units
  emit_section unit-files
  emit_section timers
fi

# Cron schedules (issue #14): independent of systemd, read-only.
# "no crontab for <user>" (exit 1) is an empty list, parsed as such.
if command -v crontab >/dev/null 2>&1; then
  emit_section crontab-user
else
  section crontab-user
  printf '%s\n' 'crontab: command not found'
  exit_marker crontab-user 127
fi

section crontab-system
if [ -r /etc/crontab ]; then
  cat /etc/crontab 2>&1
  exit_marker crontab-system $?
else
  exit_marker crontab-system 0
fi

section cron-d
if [ -d /etc/cron.d ]; then
  for f in /etc/cron.d/*; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    printf '@@file:%s@@\n' "${f##*/}"
    cat "$f" 2>&1
  done
fi
exit_marker cron-d 0

[ -n "$tmp" ] && rm -rf "$tmp"
