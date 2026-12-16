# Traffic generators (Scapy) — normal + attacks

| Script | Label | Runs on |
|---|---|---|
| `normal.py` | Normal | Kali |
| `portscan.py` | PortScan | Kali |
| `synflood.py` | SYN_Flood | Kali |
| `httpflood.py` | HTTP_Flood | Kali |
| `capture.sh` | — (records the PCAP) | Ubuntu |

Every script: refuses targets outside `192.168.138.0/24`, needs `sudo`, and appends
its session to `data/labels.csv` (used by `extractor/build_dataset.py`).
Run `sudo python3 traffic_gen/<script>.py --help` for all options.

## Recording one session
1. **Ubuntu**: `sudo ./traffic_gen/capture.sh synflood_01`
2. **Kali**: `sudo python3 traffic_gen/synflood.py --session synflood_01 --rate 500`
3. **Ubuntu**: Ctrl+C when Kali has finished -> `data/pcaps/synflood_01.pcap`

The session name must be identical on both machines.
Never mix two classes from Kali in the same session.

## Suggested sessions (variety = a model that generalises)
| Session | Kali command (`sudo python3 traffic_gen/...`) |
|---|---|
| normal_01 | `normal.py --session normal_01 --duration 900` |
| normal_02 | `normal.py --session normal_02 --duration 900 --users 6 --think 0.5-5` |
| normal_03 | `normal.py --session normal_03 --duration 900 --users 2 --think 5-20` |
| portscan_01 | `portscan.py --session portscan_01 --mode syn --ports 1-1024 --rate 200` |
| portscan_02 | `portscan.py --session portscan_02 --mode mixed --ports 1-65535 --rate 1000` |
| portscan_03 | `portscan.py --session portscan_03 --mode null --ports 1-1024 --rate 50` |
| portscan_04 | `portscan.py --session portscan_04 --mode xmas --ports 1-500 --rate 20` |
| synflood_01 | `synflood.py --session synflood_01 --rate 500` |
| synflood_02 | `synflood.py --session synflood_02 --rate 2000 --drop-rst` |
| synflood_03 | `synflood.py --session synflood_03 --rate 100 --dport 22` |
| httpflood_01 | `httpflood.py --session httpflood_01 --rate 100` |
| httpflood_02 | `httpflood.py --session httpflood_02 --rate 300 --workers 16 --requests 5` |
| httpflood_03 | `httpflood.py --session httpflood_03 --rate 30 --random-paths` |

Then copy `data/pcaps/*.pcap` (Ubuntu) and `data/labels.csv` (Kali) to Windows and run:
```
.venv\Scripts\python.exe -m extractor.build_dataset data/pcaps --labels data/labels.csv --out data/csv/dataset.csv
```

## Automatic mode (all sessions, one after the other, from Windows)
`run_sessions.py` runs on Windows and drives both VMs over SSH: for each session it
starts the capture on Ubuntu, runs the generator on Kali, stops the capture; at the
end it copies the PCAPs and labels.csv to `data/` and builds `data/csv/dataset.csv`.

One-time setup (needs the SSH keys already installed):
- **Ubuntu**: a large file for the legitimate "download" activity of normal.py
  ```
  sudo mkdir -p /var/www/html/files && sudo dd if=/dev/urandom of=/var/www/html/files/big.bin bs=1M count=20
  ```
- **Ubuntu**: allow the capture without a password
  ```
  echo 'ubuntu ALL=(root) NOPASSWD: /home/ubuntu/pcapDetection/traffic_gen/capture.sh, /usr/bin/pkill' | sudo tee /etc/sudoers.d/pcap-lab
  sudo chmod 440 /etc/sudoers.d/pcap-lab && sudo visudo -c
  ```
- **Kali**: allow the generators without a password
  ```
  echo 'kali ALL=(root) NOPASSWD: /usr/bin/python3' | sudo tee /etc/sudoers.d/pcap-lab
  sudo chmod 440 /etc/sudoers.d/pcap-lab && sudo visudo -c
  ```
  (Lab VMs only: this lets the kali user run any Python script as root.)

Run (Windows, repo root):
```
.venv\Scripts\python.exe traffic_gen\run_sessions.py --pilot       # 4 short sessions first (~5 min)
.venv\Scripts\python.exe traffic_gen\run_sessions.py --dry-run     # show the plan
.venv\Scripts\python.exe traffic_gen\run_sessions.py               # ~1 hour
.venv\Scripts\python.exe traffic_gen\run_sessions.py --only synflood_01
```
Already recorded sessions are skipped, so the script can be restarted after a failure.

## Data quality safeguards
- **Labels**: only flows *Kali -> victim, TCP* get the attack label; Kali's
  background traffic (multicast...) and every other flow stay Normal.
- **No control traffic**: the Windows <-> Ubuntu SSH session that drives the lab
  is excluded from the capture (`capture.sh` filter).
- **No "Scapy signature"**: attacks use random real-world TCP fingerprints
  (Linux / Windows / nmap: TTL, window, options); 30 % of HTTP-flood connections
  use the kernel's real TCP stack and close with FIN.
- **Realistic normal traffic**: besides slow browsing, normal.py produces
  legitimate heavy traffic (parallel page loads, 20 MB downloads, keep-alive API
  calls) so the model does not learn "a lot of traffic = attack".
- **Checks**: `run_sessions.py` logs dropped packets and failed connections to
  `data/session_log.csv`; `python -m extractor.validate` flags every session where
  the attack is missing or does not look as expected (FAIL = record it again).
