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
| `data/` | PCAPs and CSV datasets (not committed) | — |
| `docs/` | Design documents (classes, features) | — |
| `backend/`, `react_frontend/` | Earlier rule-based analyzer and dashboard (to be reused for the UI) | Windows |

Lab: Kali 192.168.138.10 → Ubuntu 192.168.138.20, Windows host 192.168.138.1 (VMware VMnet1).
See `docs/classes_features.md` for the classes and features.
