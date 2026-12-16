"""
Shared helpers for the Scapy traffic generators (run on Kali, as root).

- Safety: every script refuses any target outside the lab network.
- Labels: every script appends its session to data/labels.csv, which
  extractor/build_dataset.py uses to label the flows of the matching PCAP.
"""
import argparse
import csv
import ipaddress
import os
import random
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

LAB_NETWORK = ipaddress.ip_network("192.168.138.0/24")
DEFAULT_TARGET = "192.168.138.20"     # Ubuntu victim
DEFAULT_IFACE = "eth1"                # Kali interface on VMnet1
ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LABELS = ROOT / "data" / "labels.csv"
LABEL_FIELDS = ["pcap", "label", "attacker_ip", "target_ip", "protocol",
                "start", "end", "generator", "params"]


def base_parser(description, default_duration=60):
    p = argparse.ArgumentParser(description=description)
    p.add_argument("--session", required=True,
                   help="session name, must match the capture name on Ubuntu (e.g. synflood_01)")
    p.add_argument("--target", default=DEFAULT_TARGET, help="victim IP (lab network only)")
    p.add_argument("--iface", default=DEFAULT_IFACE, help="Kali interface on the lab network")
    p.add_argument("--duration", type=float, default=default_duration, help="seconds")
    p.add_argument("--labels", default=str(DEFAULT_LABELS), help="labels CSV to append to")
    return p


def check_environment(args):
    """Refuse to run outside the lab or without root."""
    if os.name != "posix" or os.geteuid() != 0:
        sys.exit("Run on Kali with sudo: sudo python3 traffic_gen/<script>.py ...")
    try:
        target = ipaddress.ip_address(args.target)
    except ValueError:
        sys.exit(f"Invalid target IP: {args.target}")
    if target not in LAB_NETWORK:
        sys.exit(f"Refused: {target} is outside the lab network {LAB_NETWORK}.")
    src = source_ip(args.iface)
    if ipaddress.ip_address(src) not in LAB_NETWORK:
        sys.exit(f"Refused: interface {args.iface} ({src}) is not on the lab network {LAB_NETWORK}.")
    return src


def source_ip(iface):
    from scapy.all import get_if_addr
    return get_if_addr(iface)


def write_label(args, label, attacker_ip, start, end, generator, params, protocol="tcp"):
    """
    Append one session line. Only flows attacker_ip -> target_ip using `protocol`
    get the label; every other flow of the PCAP (Kali background traffic such as
    multicast, the victim's own traffic...) stays Normal.
    start/end are informational (Kali clock), so a clock difference between Kali
    and Ubuntu cannot mislabel flows.
    """
    path = Path(args.labels)
    path.parent.mkdir(parents=True, exist_ok=True)
    new_file = not path.exists()
    with open(path, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=LABEL_FIELDS)
        if new_file:
            writer.writeheader()
        writer.writerow({
            "pcap": f"{args.session}.pcap",
            "label": label,
            "attacker_ip": attacker_ip,
            "target_ip": args.target,
            "protocol": protocol,
            "start": "",
            "end": "",
            "generator": generator,
            "params": f"{params} kali_start={start:.3f} kali_end={end:.3f}",
        })
    print(f"[label] {args.session}.pcap -> {label} (source {attacker_ip}) written to {path}")


@contextmanager
def drop_kernel_rst(target, dport):
    """
    Scapy builds TCP connections the Kali kernel knows nothing about, so the
    kernel answers the victim with RST and kills them. While this context is
    active, drop the kernel's pure RST (RST set, ACK not set) to the target.
    RST+ACK packets sent by our own scripts still go out.
    """
    rule = ["OUTPUT", "-p", "tcp", "-d", target, "--dport", str(dport),
            "--tcp-flags", "RST,ACK", "RST", "-j", "DROP"]
    subprocess.run(["iptables", "-I", *rule], check=True)
    print(f"[iptables] dropping kernel RST to {target}:{dport}")
    try:
        yield
    finally:
        subprocess.run(["iptables", "-D", *rule], check=False)
        print("[iptables] rule removed")


# TCP fingerprints of real systems, so the model cannot learn "Scapy packet = attack".
# (TCP options -> SYN size: none 40 B, nmap 44 B, Windows 52 B, Linux 60 B)
_SYN_PROFILES = [
    {"ttl": 64,  "window": 64240, "options": "linux"},
    {"ttl": 128, "window": 64240, "options": "windows"},
    {"ttl": 64,  "window": 1024,  "options": "nmap"},
    {"ttl": 64,  "window": 512,   "options": "none"},
    {"ttl": 255, "window": 8192,  "options": "nmap"},
]


def tcp_options(kind):
    if kind == "linux":
        return [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (random.getrandbits(32), 0)),
                ("NOP", None), ("WScale", 7)]
    if kind == "windows":
        return [("MSS", 1460), ("NOP", None), ("WScale", 8), ("NOP", None), ("NOP", None),
                ("SAckOK", b"")]
    if kind == "nmap":
        return [("MSS", 1460)]
    return []


def random_profile():
    """(ttl, window, TCP options) of a randomly chosen real-world TCP stack."""
    prof = random.choice(_SYN_PROFILES)
    return prof["ttl"], prof["window"], tcp_options(prof["options"])


class RateLimiter:
    """Sleep so that wait() is called at most `rate` times per second."""

    def __init__(self, rate):
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self.next = time.perf_counter()

    def wait(self):
        if not self.interval:
            return
        self.next += self.interval
        delay = self.next - time.perf_counter()
        if delay > 0:
            time.sleep(delay)
        elif delay < -1.0:          # far behind: do not burst to catch up
            self.next = time.perf_counter()
