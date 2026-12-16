"""
PCAP raw -> CSV dataset (normal + attacks).

Every PCAP is read packet by packet with the same FlowExtractor used by the live
IDS, so training data and live data are computed the same way.

Labels come from a CSV file (one line per attack session), for example:

    pcap,label,attacker_ip,start,end
    synflood_01.pcap,SYN_Flood,192.168.138.10,1765440000.0,1765440060.0
    portscan_01.pcap,PortScan,192.168.138.10,,
    normal_01.pcap,Normal,,,

A flow gets the session's label when:
  - its file matches `pcap`, and
  - its source IP is `attacker_ip` (empty = any source), and
  - it starts between `start` and `end` (empty = whole file).
Every other flow is labeled "Normal".

Usage:
    python -m extractor.build_dataset data/pcaps --labels data/labels.csv --out data/csv/dataset.csv
"""
import argparse
import csv
import glob
import os
import sys
import time

from scapy.utils import PcapReader

from extractor.flow_extractor import FlowExtractor, META_COLUMNS, FEATURE_COLUMNS

DEFAULT_LABEL = "Normal"
OUT_COLUMNS = ["session"] + META_COLUMNS + FEATURE_COLUMNS + ["label"]


def load_labels(path):
    """labels.csv -> {pcap file name: [(label, attacker_ip, start, end), ...]}"""
    rules = {}
    if not path:
        return rules
    with open(path, newline="") as f:
        for line in csv.DictReader(f):
            start = float(line["start"]) if line.get("start") else None
            end = float(line["end"]) if line.get("end") else None
            ip = (line.get("attacker_ip") or "").strip() or None
            rules.setdefault(line["pcap"].strip(), []).append(
                (line["label"].strip(), ip, start, end)
            )
    return rules


def label_for(row, rules):
    for label, ip, start, end in rules:
        if ip and row["src_ip"] != ip:
            continue
        if start is not None and row["flow_start"] < start:
            continue
        if end is not None and row["flow_start"] > end:
            continue
        return label
    return DEFAULT_LABEL


def extract_pcap(path):
    """Yield one feature row per flow of the PCAP file."""
    extractor = FlowExtractor()   # fresh state: each file is an independent session
    with PcapReader(path) as reader:
        for pkt in reader:
            yield from extractor.process(pkt)
    yield from extractor.flush_all()


def build(pcap_paths, labels_path, out_path):
    rules = load_labels(labels_path)
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    counts = {}
    with open(out_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=OUT_COLUMNS)
        writer.writeheader()
        for path in pcap_paths:
            name = os.path.basename(path)
            file_rules = rules.get(name, [])
            t0 = time.time()
            n = 0
            for row in extract_pcap(path):
                row["session"] = name
                row["label"] = label_for(row, file_rules)
                writer.writerow(row)
                counts[row["label"]] = counts.get(row["label"], 0) + 1
                n += 1
            print(f"{name}: {n} flows ({time.time() - t0:.1f}s)")
    print(f"\nSaved {out_path}")
    for label, n in sorted(counts.items()):
        print(f"  {label:<12} {n}")
    return counts


def main(argv=None):
    p = argparse.ArgumentParser(description="PCAP raw -> labeled CSV dataset")
    p.add_argument("inputs", nargs="+", help="PCAP files or folders containing .pcap/.pcapng")
    p.add_argument("--labels", help="labels CSV (pcap,label,attacker_ip,start,end)")
    p.add_argument("--out", default="data/csv/dataset.csv")
    args = p.parse_args(argv)

    paths = []
    for item in args.inputs:
        if os.path.isdir(item):
            for ext in ("*.pcap", "*.pcapng", "*.cap"):
                paths.extend(glob.glob(os.path.join(item, ext)))
        else:
            paths.append(item)
    paths = sorted(set(paths))
    if not paths:
        sys.exit("No PCAP file found.")
    build(paths, args.labels, args.out)


if __name__ == "__main__":
    main()
