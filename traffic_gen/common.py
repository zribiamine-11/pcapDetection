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
LABEL_FIELDS = ["pcap", "label", "attacker_ip", "start", "end", "generator", "params"]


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


def write_label(args, label, attacker_ip, start, end, generator, params):
    """
    Append one session line. start/end are informational (Kali clock):
    the extractor labels the whole PCAP by attacker IP, so a clock difference
    between Kali and Ubuntu cannot mislabel flows.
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
