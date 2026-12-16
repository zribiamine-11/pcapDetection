#!/usr/bin/env bash
# Record one session on the Ubuntu victim (run BEFORE starting the generator on Kali).
#
#   sudo ./traffic_gen/capture.sh synflood_01          # Ctrl+C when Kali's script has finished
#   sudo ./traffic_gen/capture.sh normal_01 ens37      # other interface
#
# The name MUST be the same as the --session given to the Kali script,
# so data/labels.csv matches the PCAP file.
set -euo pipefail

SESSION="${1:?usage: sudo $0 <session_name> [interface]}"
IFACE="${2:-ens37}"                 # Ubuntu interface on VMnet1 (192.168.138.20)
LAB_NET="192.168.138.0/24"
OUT_DIR="$(cd "$(dirname "$0")/.." && pwd)/data/pcaps"
OUT="$OUT_DIR/$SESSION.pcap"

if [[ $EUID -ne 0 ]]; then echo "Run with sudo."; exit 1; fi
if [[ -e "$OUT" ]]; then echo "$OUT already exists, choose another session name."; exit 1; fi
mkdir -p "$OUT_DIR"

echo "[capture] $IFACE -> $OUT   (only lab traffic: net $LAB_NET)"
echo "[capture] now start the script on Kali with --session $SESSION ; Ctrl+C here when it is done"
# -s 0: full packets   -U: write each packet immediately   -n: no DNS resolution
tcpdump -i "$IFACE" -s 0 -U -n -w "$OUT" net "$LAB_NET" || true
chown "${SUDO_USER:-root}": "$OUT" 2>/dev/null || true
echo "[capture] saved $OUT ($(du -h "$OUT" | cut -f1))"
