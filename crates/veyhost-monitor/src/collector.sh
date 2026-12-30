# veyhost agentless collector v1: reads /proc + /sys, prints one JSON
# object per line every $veyhost_interval seconds (2, 10 or 15;
# set by the client before this script, default 2). Installs
# nothing, writes nothing.
# Exits when the SSH channel closes (SIGPIPE on the next sample), when
# the session process that launched it dies (parent check), or on
# HUP/TERM/INT.
export LC_ALL=C
trap 'exit 0' TERM INT HUP PIPE
# Cadence allowlist (issue #90): anything else falls back to 2s.
case ${veyhost_interval:-2} in 2|10|15) ;; *) veyhost_interval=2 ;; esac
orig_ppid=$PPID
hz=$(getconf CLK_TCK 2>/dev/null || echo 100)
case $hz in ''|*[!0-9]*) hz=100 ;; esac
export VEYHOST_HZ=$hz
command -v timeout >/dev/null 2>&1 || timeout() { shift; "$@"; }
failures=0
# SMART verdicts cached and re-emitted every sample; smartctl
# runs at most every 30 samples (~60s), only when present (#11).
smart_lines=""
# Logged-in users and pending updates change slowly; who(1) and
# the update-notifier read run every 5th sample, not every one.
users_lines=""
pending_line=""
loop_count=0
while :; do
  loop_count=$((loop_count + 1))
  if [ $((loop_count % 30)) -eq 2 ] && command -v smartctl >/dev/null 2>&1; then
    smart_lines=""
    for dev in /dev/sd[a-z] /dev/nvme[0-9]n[0-9]; do
      [ -e "$dev" ] || continue
      verdict=$(timeout 2 smartctl -H "$dev" 2>/dev/null | awk '
        /PASSED/ { print 1; exit }
        /FAILED/ { print 0; exit }')
      smart_lines="${smart_lines}S ${dev##*/} ${verdict:-null}
"
    done
  fi
  if [ $((loop_count % 5)) -eq 1 ]; then
    users_lines=$(who 2>/dev/null | awk '{ print "U", $1 }')
    pending_line=""
    if [ -r /var/lib/update-notifier/updates-available ]; then
      pending_line=$(awk 'NR==1 && $1 ~ /^[0-9]+$/ { print "A", $1 }' \
        /var/lib/update-notifier/updates-available 2>/dev/null)
    fi
  fi
  # Parent-death check: if sshd/the session went away we were
  # reparented; do not linger as an orphan on someone's server.
  ppid_now=$(awk '{print $4}' /proc/$$/stat 2>/dev/null)
  if [ -n "$ppid_now" ] && [ "$ppid_now" != "$orig_ppid" ]; then
    exit 0
  fi
  {
    df -P -k -l 2>/dev/null
    printf '@@DF@@\n'
    for f in /sys/class/thermal/thermal_zone*/temp \
             /sys/class/hwmon/hwmon*/temp*_input; do
      [ -e "$f" ] && printf 'T %s\n' "$f"
    done
    for f in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_cur_freq; do
      [ -e "$f" ] && printf 'F %s\n' "$f"
    done
    for d in /sys/block/*; do
      [ -e "$d" ] && printf 'B %s\n' "${d##*/}"
    done
    for d in /proc/[0-9]*; do
      [ -d "$d" ] && printf 'P %s\n' "${d#/proc/}"
    done
    # Logged-in users (issue #11), cached above; who reads
    # utmp, installs nothing.
    [ -n "$users_lines" ] && printf '%s\n' "$users_lines"
    [ -e /var/run/reboot-required ] && printf 'R 1\n'
    # Pending updates from the update-notifier stamp, cached
    # above. Absent = unknown.
    [ -n "$pending_line" ] && printf '%s\n' "$pending_line"
    printf '%s' "$smart_lines"
    printf '@@END@@\n'
  } | awk -f /dev/fd/3 3<<'VEYHOST_AWK'
function esc(s,   out, i, c) {
  # Fast path: most strings (command lines, names) need no
  # escaping; the per-character loop below is the collector's
  # hot spot on hosts with many/long process command lines.
  if (s !~ /["\\]/ && s !~ /[\001-\037\177]/) return s
  out = ""
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    if (c == "\"") out = out "\\\""
    else if (c == "\\") out = out "\\\\"
    else if (c == "\n") out = out "\\n"
    else if (c == "\r") out = out "\\r"
    else if (c == "\t") out = out "\\t"
    else if (c < " ") out = out " "
    else out = out c
  }
  return out
}
function qs(s) { return "\"" esc(s) "\"" }
function first_line(path,   line) {
  if ((getline line < path) > 0) { close(path); return line }
  close(path)
  return ""
}
BEGIN { state = 0; nfs = 0; ntemp = 0; nfreq = 0; npid = 0 }
state == 0 && $0 == "@@DF@@" { state = 1; next }
state == 0 {
  if ($1 == "Filesystem" || NF < 6) next
  rest = $0
  for (i = 0; i < 5; i++) sub(/^[ \t]*[^ \t]+[ \t]*/, "", rest)
  nfs++
  fs_src[nfs] = $1; fs_total[nfs] = $2; fs_used[nfs] = $3
  fs_avail[nfs] = $4; fs_mount[nfs] = rest
  next
}
state == 1 && $0 == "@@END@@" { state = 2; next }
state == 1 && $1 == "T" { ntemp++; temp_path[ntemp] = $2; next }
state == 1 && $1 == "F" { nfreq++; freq_path[nfreq] = $2; next }
state == 1 && $1 == "B" { block[$2] = 1; nblock++; next }
state == 1 && $1 == "P" { npid++; pids[npid] = $2; next }
state == 1 && $1 == "U" { if (!($2 in seen_user)) { seen_user[$2] = 1; nuser++; users[nuser] = $2 } next }
state == 1 && $1 == "R" { reboot = 1; next }
state == 1 && $1 == "A" { pending = $2; next }
state == 1 && $1 == "S" { nsmart++; smart_dev[nsmart] = $2; smart_ok[nsmart] = $3; next }
END {
  # /proc/stat: aggregate + per-core counters.
  ncpu = 0
  while ((getline line < "/proc/stat") > 0) {
    # The intr line carries thousands of counters on many-core
    # hosts; never split a line we are going to skip.
    if (line !~ /^cpu/) continue
    split(line, f, " ")
    if (f[1] == "cpu" || (f[1] ~ /^cpu[0-9]+$/)) {
      ncpu++
      cpu_line[ncpu] = "[" f[2] "," f[3] "," f[4] "," f[5] "," f[6] "," f[7] "," f[8] "," f[9] "]"
    }
  }
  close("/proc/stat")
  if (ncpu == 0) {
    print "{\"v\":1,\"error\":\"no /proc/stat: agentless monitoring needs a Linux server\"}"
    fflush()
    exit 3
  }
  # /proc/meminfo (kB).
  while ((getline line < "/proc/meminfo") > 0) {
    split(line, f, ":")
    key = f[1]
    if (key !~ /^(MemTotal|MemFree|MemAvailable|Buffers|Cached|SwapTotal|SwapFree)$/) continue
    split(f[2], g, " ")
    mem[key] = g[1]
  }
  close("/proc/meminfo")
  split(first_line("/proc/loadavg"), load, " ")
  split(load[4], lt, "/")
  split(first_line("/proc/uptime"), up, " ")
  # Network interfaces.
  nnet = 0
  while ((getline line < "/proc/net/dev") > 0) {
    colon = index(line, ":")
    if (colon == 0) continue
    name = substr(line, 1, colon - 1)
    gsub(/[ \t]/, "", name)
    split(substr(line, colon + 1), f, " ")
    if (f[1] == "") continue
    nnet++
    net_line[nnet] = "[" qs(name) "," f[1] "," f[2] "," f[3] "," f[9] "," f[10] "," f[11] "]"
  }
  close("/proc/net/dev")
  # Whole-disk I/O counters (partitions filtered via /sys/block list).
  ndisk = 0
  while ((getline line < "/proc/diskstats") > 0) {
    split(line, f, " ")
    if (nblock > 0 && !(f[3] in block)) continue
    if (f[3] ~ /^(loop|ram)/) continue
    ndisk++
    disk_line[ndisk] = "[" qs(f[3]) "," f[4] "," f[6] "," f[8] "," f[10] "," f[13] "]"
  }
  close("/proc/diskstats")
  # Temperatures (millidegrees C) with sensor labels.
  ntemp_out = 0
  for (i = 1; i <= ntemp; i++) {
    path = temp_path[i]
    value = first_line(path)
    if (value == "") continue
    dir = path
    sub(/\/[^\/]*$/, "", dir)
    label = first_line(dir "/label")
    if (label == "") label = first_line(dir "/type")
    if (label == "") {
      label = first_line(dir "/name")
      base = path
      sub(/.*\//, "", base)
      sub(/_input$/, "", base)
      if (label != "") label = label " " base
      else label = base
    }
    ntemp_out++
    temp_line[ntemp_out] = "[" qs(label) "," value "]"
  }
  # Average CPU frequency (kHz), when cpufreq exposes it.
  freq_sum = 0; freq_n = 0
  for (i = 1; i <= nfreq; i++) {
    value = first_line(freq_path[i])
    if (value != "") { freq_sum += value; freq_n++ }
  }
  # Host facts.
  hostname = first_line("/proc/sys/kernel/hostname")
  kernel = first_line("/proc/sys/kernel/osrelease")
  os_name = ""; os_id = ""; os_id_like = ""; os_version = ""; os_found = 0
  while ((getline line < "/etc/os-release") > 0) {
    # Strip a stray CR so a CRLF os-release cannot poison values.
    sub(/\r$/, "", line)
    if (line ~ /^PRETTY_NAME=/) {
      os_name = substr(line, 13)
      gsub(/^"|"$/, "", os_name); os_found++
    } else if (line ~ /^ID_LIKE=/) {
      os_id_like = substr(line, 9)
      gsub(/^"|"$/, "", os_id_like); os_found++
    } else if (line ~ /^ID=/) {
      os_id = substr(line, 4)
      gsub(/^"|"$/, "", os_id); os_found++
    } else if (line ~ /^VERSION_ID=/) {
      os_version = substr(line, 12)
      gsub(/^"|"$/, "", os_version); os_found++
    }
    if (os_found >= 4) break
  }
  close("/etc/os-release")
  cpu_model = ""
  while ((getline line < "/proc/cpuinfo") > 0) {
    if (line ~ /^model name/) {
      colon = index(line, ":")
      cpu_model = substr(line, colon + 2)
      break
    }
  }
  close("/proc/cpuinfo")
  # uid -> username from /etc/passwd (numeric fallback for NSS users).
  while ((getline line < "/etc/passwd") > 0) {
    split(line, f, ":")
    passwd[f[3]] = f[1]
  }
  close("/etc/passwd")
  # Processes.
  nproc = 0
  for (i = 1; i <= npid; i++) {
    pid = pids[i]
    stat_path = "/proc/" pid "/stat"
    if ((getline line < stat_path) <= 0) { close(stat_path); continue }
    close(stat_path)
    lp = index(line, "(")
    rp = length(line)
    while (rp > lp && substr(line, rp, 1) != ")") rp--
    comm = substr(line, lp + 1, rp - lp - 1)
    split(substr(line, rp + 2), f, " ")
    state_c = f[1]; ppid = f[2]; utime = f[12]; stime = f[13]; threads = f[18]
    uid = ""; rss = 0; rss_found = 0
    status_path = "/proc/" pid "/status"
    while ((getline sline < status_path) > 0) {
      if (sline ~ /^Uid:/) { split(sline, g, " "); uid = g[2] }
      else if (sline ~ /^VmRSS:/) { split(sline, g, " "); rss = g[2]; rss_found = 1 }
      # Uid and VmRSS are all we read; the remaining ~30 lines
      # of status are not worth scanning per process per sample.
      if (uid != "" && rss_found) break
    }
    close(status_path)
    cmd = ""
    cmdline_path = "/proc/" pid "/cmdline"
    if ((getline cmd < cmdline_path) > 0) {
      gsub(/\0/, " ", cmd)
      sub(/ +$/, "", cmd)
    }
    close(cmdline_path)
    if (cmd == "") cmd = "[" comm "]"
    user = (uid in passwd) ? passwd[uid] : uid
    # Per-process storage I/O (issue #12); unreadable for other
    # users' processes without privilege -> null, never faked.
    io_read = "null"; io_write = "null"
    io_path = "/proc/" pid "/io"
    while ((getline io_line < io_path) > 0) {
      if (io_line ~ /^read_bytes:/) { split(io_line, io_f, " "); io_read = io_f[2] }
      else if (io_line ~ /^write_bytes:/) { split(io_line, io_f, " "); io_write = io_f[2] }
      if (io_read != "null" && io_write != "null") break
    }
    close(io_path)
    nproc++
    proc_line[nproc] = "[" pid "," ppid "," (uid == "" ? 0 : uid) "," qs(user) "," qs(state_c) "," utime "," stime "," threads "," rss "," qs(cmd) "," io_read "," io_write "]"
  }
  # Emit one JSON object.
  printf "{\"v\":1,\"hz\":%s,\"uptime\":%s,\"load\":[%s,%s,%s,%s,%s],\"cpu\":[", ENVIRON["VEYHOST_HZ"], up[1], load[1], load[2], load[3], lt[1], lt[2]
  for (i = 1; i <= ncpu; i++) printf "%s%s", (i > 1 ? "," : ""), cpu_line[i]
  printf "],\"mem\":[%s,%s,%s,%s,%s,%s,%s]", mem["MemTotal"], mem["MemFree"], mem["MemAvailable"], mem["Buffers"], mem["Cached"], mem["SwapTotal"], mem["SwapFree"]
  printf ",\"net\":["
  for (i = 1; i <= nnet; i++) printf "%s%s", (i > 1 ? "," : ""), net_line[i]
  printf "],\"disk\":["
  for (i = 1; i <= ndisk; i++) printf "%s%s", (i > 1 ? "," : ""), disk_line[i]
  printf "],\"fs\":["
  for (i = 1; i <= nfs; i++) printf "%s[%s,%s,%s,%s,%s]", (i > 1 ? "," : ""), qs(fs_src[i]), fs_total[i], fs_used[i], fs_avail[i], qs(fs_mount[i])
  printf "],\"temp\":["
  for (i = 1; i <= ntemp_out; i++) printf "%s%s", (i > 1 ? "," : ""), temp_line[i]
  printf "],\"freq_khz\":%s", (freq_n > 0 ? sprintf("%.0f", freq_sum / freq_n) : "null")
  printf ",\"host\":[%s,%s,%s,%s,%s,%s,%s]", qs(hostname), qs(kernel), qs(os_name), qs(cpu_model), qs(os_id), qs(os_id_like), qs(os_version)
  printf ",\"procs\":["
  for (i = 1; i <= nproc; i++) printf "%s%s", (i > 1 ? "," : ""), proc_line[i]
  printf "],\"users\":["
  for (i = 1; i <= nuser; i++) printf "%s%s", (i > 1 ? "," : ""), qs(users[i])
  printf "],\"reboot_required\":%s", (reboot ? "true" : "false")
  printf ",\"pending_updates\":%s", (pending == "" ? "null" : pending)
  printf ",\"smart\":["
  for (i = 1; i <= nsmart; i++) printf "%s[%s,%s]", (i > 1 ? "," : ""), qs(smart_dev[i]), smart_ok[i]
  printf "]}\n"
  fflush()
}
VEYHOST_AWK
  status=$?
  if [ "$status" -eq 3 ]; then
    exit 3
  fi
  # awk died by signal (SIGPIPE when the channel closed, HUP/TERM when
  # sshd tears the session down): the collector's job is over.
  if [ "$status" -gt 128 ]; then
    exit 0
  fi
  if [ "$status" -ne 0 ]; then
    failures=$((failures + 1))
    if [ "$failures" -ge 3 ]; then
      exit "$status"
    fi
  else
    failures=0
  fi
  sleep "$veyhost_interval" >/dev/null 2>&1 &
  sleep_pid=$!
  wait $sleep_pid 2>/dev/null
done
