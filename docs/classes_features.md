# ML-based IDS/IPS — Classes, Analysis Unit and Features

## 1. Goal
Detect attacks in network traffic **in real time** using a supervised multiclass
classifier (KNN, RF, DT, XGBoost, SVM, Naive Bayes compared; best one deployed),
then block the attacker (IPS). Traffic (normal and attacks) is generated with
Scapy in an isolated VMware lab.

## 2. Lab

| Machine | IP (VMnet1, host-only) | Role |
|---|---|---|
| Kali Linux | 192.168.138.10 | Attacker — runs the Scapy traffic scripts |
| Ubuntu | 192.168.138.20 | Victim (Apache, SSH) + capture + live IDS/IPS |
| Windows host | 192.168.138.1 | Development, model training, dashboard |

## 3. Classes (4)

| Label | Layer | Description | How it is generated (Scapy) |
|---|---|---|---|
| `Normal` | — | Legitimate traffic: web browsing, SSH sessions, DNS, ping | Scapy scripts + real use of the services |
| `PortScan` | Network | One source probes many ports of the victim | SYN / NULL / FIN / Xmas / Connect scans over a port range |
| `SYN_Flood` | Transport | One source sends a large number of SYN to **one** port without completing the handshake | Scapy SYN packets at high rate to port 80 |
| `HTTP_Flood` | Application | One source opens many complete connections and sends many HTTP requests | Scapy TCP handshake + HTTP GET in a loop |

**Labeling:** each session is recorded in its own PCAP and each attack script logs
`(PCAP, class, attacker IP, victim IP, protocol)`. A flow gets the attack label only
if it goes from the attacker IP to the victim IP over TCP; every other flow
(background traffic, victim's own traffic) is labeled `Normal`.

## 4. Analysis unit: the flow
A **flow** = all packets sharing the same
`(IP A, IP B, port A, port B, protocol)`, in both directions.

A flow is closed and classified when one of these happens:
- TCP FIN or RST seen (connection ended),
- no packet for **2 s** (idle timeout),
- the flow has lasted **5 s** (active timeout — so a long attack is detected
  within 5 s instead of waiting for it to finish).

**Why flows alone are not enough:** a single port-scan probe and a single SYN-flood
packet look the same (one SYN, no handshake). The difference is visible only by
looking at **everything the same source did recently**: many *different ports*
(scan) vs. *the same port* hammered (flood). So every flow also receives
**host-context features** computed over the last **5 s** of traffic from its source IP.

## 5. Features

### 5.1 Flow features (computed on the flow itself)

| # | Feature | Meaning | Mainly helps detect |
|---|---|---|---|
| 1 | `protocol` | TCP / UDP / ICMP | all |
| 2 | `dst_port_well_known` | destination port < 1024 | PortScan (high ports) |
| 3 | `duration` | last − first packet (s) | floods (very short) |
| 4 | `fwd_pkts`, `bwd_pkts` | packets source→dest / dest→source | SYN_Flood (bwd ≈ 0–1) |
| 5 | `fwd_bytes`, `bwd_bytes` | bytes in each direction | HTTP_Flood vs Normal |
| 6 | `pkt_len_min/max/mean/std` | packet size statistics | HTTP_Flood, Normal |
| 7 | `iat_mean/std/max` | time between packets | floods (regular, tiny gaps) |
| 8 | `pkts_per_sec`, `bytes_per_sec` | flow rate | floods |
| 9 | `syn_cnt`, `synack_cnt`, `ack_cnt`, `fin_cnt`, `rst_cnt`, `psh_cnt`, `urg_cnt` | TCP flag counts | PortScan, SYN_Flood |
| 10 | `first_flags` | flags of the first packet (SYN, NULL, FIN, FIN+PSH+URG…) | PortScan (NULL/FIN/Xmas) |
| 11 | `handshake_complete` | SYN → SYN-ACK → ACK observed | SYN_Flood, PortScan vs HTTP_Flood |
| 12 | `payload_bytes` | application data carried | HTTP_Flood vs scans |
| 13 | `http_requests` | number of HTTP requests in the flow | HTTP_Flood |

### 5.2 Host-context features (same source IP, last 5 s)

| # | Feature | Meaning | Mainly helps detect |
|---|---|---|---|
| 14 | `src_flow_count` | flows started by this source | all attacks |
| 15 | `src_distinct_dst_ports` | different destination ports contacted | **PortScan** (high) vs SYN_Flood (1) |
| 16 | `src_distinct_dst_ips` | different destination hosts | horizontal scans |
| 17 | `src_same_port_ratio` | share of flows going to the most-used port | **SYN_Flood / HTTP_Flood** (≈1) |
| 18 | `src_half_open_ratio` | share of flows with SYN but no completed handshake | **SYN_Flood, PortScan** |
| 19 | `src_rst_ratio` | share of flows answered with RST | PortScan (closed ports) |
| 20 | `src_http_req_rate` | HTTP requests per second | **HTTP_Flood** |
| 21 | `src_pkts_per_sec` | packet rate of the source | floods |

### 5.3 Deliberately excluded
IP addresses, MAC addresses, source port, timestamps. They identify *machines of
the lab*, not *behaviour*; keeping them would let the model memorise "10.x = attacker"
and fail on new traffic.

## 6. How the classes are separated (expected)

| | `src_distinct_dst_ports` | `src_same_port_ratio` | `handshake_complete` | `http_requests` |
|---|---|---|---|---|
| Normal | low | mixed | yes | low |
| PortScan | **high** | low | no | 0 |
| SYN_Flood | 1 | **≈ 1** | **no** | 0 |
| HTTP_Flood | 1 | ≈ 1 | **yes** | **high** |

## 7. Same code offline and online
The feature extractor processes packets **one at a time**. The same code is used:
- **offline**: PCAP files → CSV dataset (training),
- **online**: Scapy `sniff()` on the victim → model → alert → block (IDS/IPS).

This guarantees that the live system computes exactly the features the model was
trained on.
