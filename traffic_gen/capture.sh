#!/usr/bin/env bash
# Record one session on the Ubuntu victim (run BEFORE starting the generator on Kali).
#
#   sudo ./traffic_gen/capture.sh synflood_01          # Ctrl+C when Kali's script has finished
#   sudo ./traffic_gen/capture.sh normal_01 ens37      # other interface
#   sudo ./traffic_gen/capture.sh normal_01 ens37 920  # stop by itself after 920 s
#
# The name MUST be the same as the --session given to the Kali script,
# so data/labels.csv matches the PCAP file.
set -euo pipefail

SESSION="${1:?usage: sudo $0 <session_name> [interface] [seconds]}"
IFACE="${2:-ens37}"                 # Ubuntu interface on VMnet1 (192.168.138.20)
SECONDS_MAX="${3:-}"                # empty = until Ctrl+C
[[ "$SESSION" =~ ^[A-Za-z0-9_-]+$ ]] || { echo "Session name: letters, digits, _ and - only."; exit 1; }
LAB_NET="192.168.138.0/24"
CONTROL_HOST="192.168.138.1"       # Windows: its SSH session drives the lab, it is not dataset traffic
FILTER="net $LAB_NET and not (host $CONTROL_HOST and tcp port 22)"
OUT_DIR="$(cd "$(dirname "$0")/.." && pwd)/data/pcaps"
OUT="$OUT_DIR/$SESSION.pcap"

if [[ $EUID -ne 0 ]]; then echo "Run with sudo."; exit 1; fi
if [[ -e "$OUT" ]]; then echo "$OUT already exists, choose another session name."; exit 1; fi
mkdir -p "$OUT_DIR"

echo "[capture] $IFACE -> $OUT   (filter: $FILTER)"
echo "[capture] now start the script on Kali with --session $SESSION ; Ctrl+C here when it is done"
# -s 0: full packets   -U: write each packet immediately   -n: no DNS resolution
if [[ -n "$SECONDS_MAX" ]]; then
  timeout -s INT "$SECONDS_MAX" tcpdump -i "$IFACE" -s 0 -U -n -w "$OUT" "$FILTER" || true
else
  tcpdump -i "$IFACE" -s 0 -U -n -w "$OUT" "$FILTER" || true
fi
chown "${SUDO_USER:-root}": "$OUT" 2>/dev/null || true
echo "[capture] saved $OUT ($(du -h "$OUT" | cut -f1))"
