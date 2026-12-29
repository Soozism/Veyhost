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

if ! command -v systemctl >/dev/null 2>&1; then
  section systemctl-missing
  printf '%s\n' 'systemctl: command not found (systemd is not installed)'
  exit_marker systemctl-missing 127
  exit 0
fi

section units
systemctl list-units --type=service --all --no-legend --plain --no-pager 2>&1
exit_marker units $?

section unit-files
systemctl list-unit-files --type=service --no-legend --plain --no-pager 2>&1
exit_marker unit-files $?

section timers
systemctl list-timers --all --no-legend --plain --no-pager 2>&1
exit_marker timers $?
