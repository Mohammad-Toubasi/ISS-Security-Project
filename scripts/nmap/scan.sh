#!/usr/bin/env bash
# Nmap inspection of the lab host. Only point this at our own project machine.
# usage: scripts/nmap/scan.sh [target]      (default: TARGET_HOST from config/lab.env)
set -u
cd "$(dirname "$0")/../.." || exit 1
[ -f config/lab.env ] && . config/lab.env

T=${1:-${TARGET_HOST:-localhost}}
PORTS=8080,5000,5001,8025
OUT=evidence/nmap/$(date +%Y%m%d-%H%M%S)
mkdir -p "$OUT"
echo "target: $T   output: $OUT"

# 1) project ports + service versions
nmap -Pn -sV -p "$PORTS" -oA "$OUT/01-project-ports" "$T"

# 2) every tcp port, catches undocumented stuff (db 5432, smtp 1025, kc mgmt 9000, debug ports)
nmap -Pn -p- -T4 --open -oA "$OUT/02-all-tcp" "$T"

# 3) http scripts on the web ports
nmap -Pn -p "$PORTS" \
  --script http-title,http-headers,http-methods,http-security-headers,http-cors \
  -oA "$OUT/03-http-scripts" "$T"

# 4) udp top ports, needs root, skipped otherwise
if [ "$(id -u)" -eq 0 ]; then
  nmap -Pn -sU --top-ports 20 -oA "$OUT/04-udp-top20" "$T"
else
  echo "(not root, skipping udp scan: sudo $0 $T)"
fi

echo
echo "open ports found:"
grep -h "/open/" "$OUT"/02-all-tcp.gnmap | tr ',' '\n' | grep -o '[0-9]*/open/[a-z]*//[^/]*' || true
echo "write NET-01 / NET-02 into evidence/results/manual.csv"
