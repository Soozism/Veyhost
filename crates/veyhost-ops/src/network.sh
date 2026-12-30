# veyhost agentless network snapshot v1: listening sockets, established
# connections, interfaces and read-only firewall detection, in one exec
# round trip. Installs nothing, writes nothing, changes nothing: every
# command below only reads state (ss/ip/ufw status/firewall-cmd --state/
# nft list/iptables -S). Output is sectioned with @@veyhost:<name>@@
# markers and @@veyhost:exit:<name>:<code>@@ after each tool, stderr
# merged into its section so permission errors stay attributable.
export LC_ALL=C

section() {
  printf '@@veyhost:%s@@\n' "$1"
}
exit_marker() {
  printf '@@veyhost:exit:%s:%s@@\n' "$1" "$2"
}

# Listening TCP+UDP with process names (process column is empty for
# other users' sockets without root/CAP_NET_ADMIN; the parser reports
# that honestly instead of inventing a process).
section ss-listening
if command -v ss >/dev/null 2>&1; then
  ss -tulnp 2>&1
  exit_marker ss-listening $?
else
  printf '%s\n' 'ss: command not found (iproute2 is not installed)'
  exit_marker ss-listening 127
fi

# All TCP+UDP sockets (established, time-wait, unconnected UDP, ...).
section ss-connections
if command -v ss >/dev/null 2>&1; then
  ss -tunp 2>&1
  exit_marker ss-connections $?
else
  printf '%s\n' 'ss: command not found (iproute2 is not installed)'
  exit_marker ss-connections 127
fi

# Interfaces: JSON when iproute2 supports it, plain text otherwise.
# The section name says which one the parser is looking at.
if command -v ip >/dev/null 2>&1; then
  if ip -j addr >/dev/null 2>&1; then
    section ip-json
    ip -j addr 2>&1
    exit_marker ip-json $?
  else
    section ip-text
    ip addr 2>&1
    exit_marker ip-text $?
  fi
else
  section ip-text
  printf '%s\n' 'ip: command not found (iproute2 is not installed)'
  exit_marker ip-text 127
fi

# Firewall detection, read-only. One subsection per tool that exists;
# ufw/firewalld are front-ends and nft/iptables the layer under them,
# so several may legitimately report at once. nft/iptables rulesets
# can be huge, so awk summarizes counts (and passes error lines
# through) instead of shipping the whole ruleset over SSH.
section firewall
found=0
if command -v ufw >/dev/null 2>&1; then
  found=1
  section fw-ufw
  ufw status 2>&1
  exit_marker fw-ufw $?
fi
if command -v firewall-cmd >/dev/null 2>&1; then
  found=1
  section fw-firewalld
  # --state exits 252 when firewalld is not running; that is a state,
  # not a failure, and the parser treats it as one.
  firewall-cmd --state 2>&1
  exit_marker fw-firewalld $?
fi
if command -v nft >/dev/null 2>&1; then
  found=1
  section fw-nft
  nft list ruleset 2>&1 | awk '
    /^table / { tables++ }
    /^[[:space:]]*chain / { chains++; in_chain = 1; next }
    /^[[:space:]]*}/ { in_chain = 0; next }
    /not permitted|Permission denied|Operation not permitted/ { print; err = 1 }
    in_chain && NF && $0 !~ /^[[:space:]]*(type|policy|comment) / { rules++ }
    END {
      if (!err) printf "tables=%d\nchains=%d\nrules=%d\n", tables, chains, rules
    }'
  exit_marker fw-nft $?
fi
if command -v iptables >/dev/null 2>&1; then
  found=1
  section fw-iptables
  iptables -S 2>&1 | awk '
    /^-A / { rules++ }
    /^-P / { print }
    /not permitted|Permission denied|Operation not permitted|Permission denied \(you must be root\)/ { print; err = 1 }
    END { if (!err) printf "rules=%d\n", rules }'
  exit_marker fw-iptables $?
fi
if [ "$found" -eq 0 ]; then
  section fw-none
  printf '%s\n' 'no firewall tool found (ufw, firewall-cmd, nft, iptables)'
  exit_marker fw-none 0
fi

# Routes and DNS configuration (issue #19), read-only.
section ip-route
if command -v ip >/dev/null 2>&1; then
  ip route 2>&1
  exit_marker ip-route $?
else
  printf '%s\n' 'ip: command not found (iproute2 is not installed)'
  exit_marker ip-route 127
fi

section resolv-conf
if [ -r /etc/resolv.conf ]; then
  cat /etc/resolv.conf 2>&1
  exit_marker resolv-conf $?
else
  exit_marker resolv-conf 0
fi
