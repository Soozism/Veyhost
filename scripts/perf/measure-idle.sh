#!/bin/bash
# Idle CPU/RAM + startup measurement for veyhost-app (issue #38).
# Usage: scripts/perf/measure-idle.sh [binary] [seconds] [env assignments...]
# Needs an X display (Xvfb is fine): DISPLAY=:98 scripts/perf/measure-idle.sh
set -u
BIN=${1:-target/release/veyhost-app}
SECS=${2:-10}
shift 2 2>/dev/null || true
export LIBGL_ALWAYS_SOFTWARE=1
export VEYHOST_DATA_DIR=$(mktemp -d)

START=$(date +%s.%N)
env "$@" "$BIN" &
PID=$!
# Startup: time until the process has a mapped window (xdotool) or 10s cap.
if command -v xdotool >/dev/null; then
  for _ in $(seq 1 200); do
    if [ -n "$(xdotool search --pid $PID 2>/dev/null)" ]; then break; fi
    sleep 0.05
  done
fi
END=$(date +%s.%N)
awk -v a="$START" -v b="$END" 'BEGIN{printf "startup_to_window_s=%.3f\n", b-a}'

sleep 2  # settle: first frames, font load
read_ticks() { awk '{print $14+$15}' /proc/$PID/stat; }
T0=$(read_ticks); sleep "$SECS"; T1=$(read_ticks)
HZ=$(getconf CLK_TCK)
CPU=$(awk -v d=$((T1-T0)) -v hz=$HZ -v s=$SECS 'BEGIN{printf "%.3f", d/hz/s*100}')
RSS=$(awk '/VmRSS/{print $2}' /proc/$PID/status)
echo "idle_cpu_percent_one_core=$CPU"
awk -v r=$RSS 'BEGIN{printf "idle_rss_mib=%.1f\n", r/1024}'
echo "binary_bytes=$(stat -c%s "$BIN")"
kill $PID 2>/dev/null; wait $PID 2>/dev/null
