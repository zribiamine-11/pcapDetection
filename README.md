# PCAP Anomaly Detection — ML IDS/IPS

Plan (professor's subject):

```
Scapy traffic (normal + attacks) ──▶ raw PCAP ──▶ CSV dataset (normal, attacks)
   ──▶ supervised multiclass ML: KNN, RF, DT, XGB, SVM, NB ──▶ best IDS ──▶ IPS (Python)
```
Real time: the IDS sniffs live traffic with Scapy; the IPS blocks the attacker.

| Folder | Step of the plan | Runs on |
|---|---|---|
| `traffic_gen/` | Scapy code: normal + attacks (PortScan, SYN Flood, HTTP Flood) | Kali (attacker) |
| `extractor/` | Scapy flow feature extractor; PCAP raw → CSV dataset | Windows (offline) and Ubuntu (live) |
| `ml/` | Train and compare KNN, RF, DT, XGB, SVM, NB; keep the best | Windows |
| `ids/` | Real-time IDS: Scapy sniff → extractor → best model → alert | Ubuntu (victim) |
| `ips/` | IPS: block the attacker IP (iptables) | Ubuntu (victim) |
| `react_frontend/` | Live web dashboard (alerts, blocked IPs), served by the IDS with `--api` | built on Windows, served by Ubuntu |
| `data/` | PCAPs and CSV datasets (not committed) | — |
| `docs/` | Design documents (classes, features) | — |
| `DAILY_LOG.md` | Work log | — |

Lab: Kali 192.168.138.10 → Ubuntu 192.168.138.20, Windows host 192.168.138.1 (VMware VMnet1).
See `docs/classes_features.md` for the classes and features.

## Run it

```
# Windows: dataset, training, model comparison (results in ml/results/)
python -m extractor.build_dataset data/pcaps/*.pcap --labels data/labels.csv --out data/csv/dataset.csv
python -m ml.prepare data/csv/dataset.csv --test-sessions httpflood_01.pcap normal_01.pcap portscan_03.pcap synflood_01.pcap
python -m ml.train --choose XGB

# Ubuntu: real-time IDS + IPS + dashboard, then open http://192.168.138.20:8000
sudo .venv/bin/python -m ids.live_ids --iface ens37 --ips --ttl 60 --api
```

The first version of the project (27 static rules, FastAPI + tshark) is in the Git history
before the `ml-idps` work.
