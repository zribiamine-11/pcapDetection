#!/usr/bin/env bash
# Record one session on the Ubuntu victim (run BEFORE starting the generator on Kali).
#
#   sudo ./traffic_gen/capture.sh synflood_01          # Ctrl+C when Kali's script has finished
#   sudo ./traffic_gen/capture.sh normal_01 ens37      # other interface
#   sudo ./traffic_gen/capture.sh normal_01 ens37 920  # stop by itself after 920 s
#   sudo ./traffic_gen/capture.sh --delete normal_01   # delete a bad recording to redo it
#
# Only the first SNAPLEN bytes of each packet are kept: headers + the start of
# the payload are all the feature extractor reads (lengths come from the IP/TCP
# headers), and full 1500-byte packets made tcpdump drop packets during large
# downloads.
#
# The name MUST be the same as the --session given to the Kali script,
# so data/labels.csv matches the PCAP file.
set -euo pipefail

DELETE=0
if [[ "${1:-}" == "--delete" ]]; then DELETE=1; shift; fi
SESSION="${1:?usage: sudo $0 [--delete] <session_name> [interface] [seconds]}"
IFACE="${2:-ens37}"                 # Ubuntu interface on VMnet1 (192.168.138.20)
SECONDS_MAX="${3:-}"                # empty = until Ctrl+C
[[ "$SESSION" =~ ^[A-Za-z0-9_-]+$ ]] || { echo "Session name: letters, digits, _ and - only."; exit 1; }
LAB_NET="192.168.138.0/24"
CONTROL_HOST="192.168.138.1"       # Windows: its SSH session drives the lab, it is not dataset traffic
FILTER="net $LAB_NET and not (host $CONTROL_HOST and tcp port 22)"
SNAPLEN=128                         # bytes kept per packet (Ethernet+IP+TCP headers + payload start)
BUFFER_KB=65536                     # 64 MB kernel buffer: absorbs bursts
OUT_DIR="$(cd "$(dirname "$0")/.." && pwd)/data/pcaps"
OUT="$OUT_DIR/$SESSION.pcap"

if [[ $EUID -ne 0 ]]; then echo "Run with sudo."; exit 1; fi
mkdir -p "$OUT_DIR"
chown "${SUDO_USER:-root}": "$OUT_DIR" 2>/dev/null || true
if [[ $DELETE -eq 1 ]]; then rm -f "$OUT" && echo "[capture] deleted $OUT"; exit 0; fi
if [[ -e "$OUT" ]]; then echo "$OUT already exists, choose another session name."; exit 1; fi

echo "[capture] $IFACE -> $OUT   (filter: $FILTER)"
echo "[capture] now start the script on Kali with --session $SESSION ; Ctrl+C here when it is done"
# -s: bytes per packet   -B: kernel buffer (KB)   -n: no DNS resolution
TCPDUMP=(tcpdump -i "$IFACE" -s "$SNAPLEN" -B "$BUFFER_KB" -n -w "$OUT" "$FILTER")
if [[ -n "$SECONDS_MAX" ]]; then
  timeout -s INT "$SECONDS_MAX" "${TCPDUMP[@]}" || true
else
  "${TCPDUMP[@]}" || true
fi
chown "${SUDO_USER:-root}": "$OUT" 2>/dev/null || true
echo "[capture] saved $OUT ($(du -h "$OUT" | cut -f1))"
