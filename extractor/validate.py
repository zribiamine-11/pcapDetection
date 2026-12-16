"""
Quality check of the dataset, session by session, BEFORE training.

For every session it verifies that:
  - the capture lost no packets (from data/session_log.csv, if present)
  - an attack session really contains the attack, with the expected behaviour
  - a normal session contains no attack-labeled flow
A FAIL means the session should be deleted and recorded again.

    .venv\\Scripts\\python.exe -m extractor.validate data/csv/dataset.csv
"""
import argparse
import csv
import os
import sys

import pandas as pd

# label -> list of (description, test on the attack flows of the session)
EXPECTED = {
    "PortScan": [
        ("many ports per source (median src_distinct_dst_ports >= 10)",
         lambda a: a["src_distinct_dst_ports"].median() >= 10),
        ("connections never completed (handshake_complete < 20%)",
         lambda a: a["handshake_complete"].mean() < 0.2),
    ],
    "SYN_Flood": [
        ("half-open connections (handshake_complete < 5%)",
         lambda a: a["handshake_complete"].mean() < 0.05),
        ("one target port (median src_same_port_ratio > 0.9)",
         lambda a: a["src_same_port_ratio"].median() > 0.9),
    ],
    "HTTP_Flood": [
        ("HTTP requests present (>= 50% of flows with http_requests > 0)",
         lambda a: (a["http_requests"] > 0).mean() >= 0.5),
        ("completed handshakes (handshake_complete > 50%)",
         lambda a: a["handshake_complete"].mean() > 0.5),
    ],
}
MIN_NORMAL_FLOWS = 100
MIN_ATTACK_FLOWS = 50


def load_session_log(path):
    if not path or not os.path.exists(path):
        return {}
    with open(path, newline="") as f:
        return {row["session"]: row for row in csv.DictReader(f)}


def session_class(df_session):
    labels = set(df_session["label"]) - {"Normal"}
    return labels.pop() if len(labels) == 1 else ("Normal" if not labels else "MIXED")


def check(dataset_path, log_path):
    df = pd.read_csv(dataset_path)
    log = load_session_log(log_path)
    failures = 0
    print(f"{dataset_path}: {len(df)} flows, {df['session'].nunique()} sessions\n")
    print("Flows per label:")
    print(df["label"].value_counts().to_string(), "\n")

    for session, s in df.groupby("session"):
        name = session.removesuffix(".pcap")
        cls = session_class(s)
        attack = s[s["label"] != "Normal"]
        results = []                          # (status, message)

        info = log.get(name)
        if info:
            captured, dropped = int(info.get("captured") or 0), int(info.get("dropped") or 0)
            if dropped:
                status = "FAIL" if dropped > 0.01 * max(captured, 1) else "WARN"
                results.append((status, f"capture dropped {dropped}/{captured} packets"))
            else:
                results.append(("OK", f"capture: {captured} packets, none dropped"))
            failed = int(info.get("failed") or 0)
            total = int(info.get("attempts") or 0)
            if total and failed / total > 0.2:
                results.append(("WARN", f"generator: {failed}/{total} failed connections"))

        if cls == "MIXED":
            results.append(("FAIL", f"several attack labels in one session: {sorted(set(attack['label']))}"))
        elif cls == "Normal":
            n = len(s)
            results.append(("OK" if n >= MIN_NORMAL_FLOWS else "WARN", f"{n} normal flows"))
        else:
            if len(attack) < MIN_ATTACK_FLOWS:
                results.append(("FAIL", f"only {len(attack)} {cls} flows: the attack did not really happen"))
            else:
                results.append(("OK", f"{len(attack)} {cls} flows + {len(s) - len(attack)} background normal"))
                for text, test in EXPECTED.get(cls, []):
                    results.append(("OK" if test(attack) else "FAIL", text))

        worst = "FAIL" if any(r[0] == "FAIL" for r in results) else (
            "WARN" if any(r[0] == "WARN" for r in results) else "OK")
        failures += worst == "FAIL"
        print(f"[{worst:<4}] {name}  ({cls})")
        for status, msg in results:
            print(f"         {status:<4} {msg}")

    print(f"\n{'All sessions OK' if not failures else f'{failures} session(s) to record again'}")
    return failures


def main(argv=None):
    p = argparse.ArgumentParser(description="Check the dataset before training")
    p.add_argument("dataset", nargs="?", default="data/csv/dataset.csv")
    p.add_argument("--log", default="data/session_log.csv", help="capture/generator stats per session")
    args = p.parse_args(argv)
    sys.exit(1 if check(args.dataset, args.log) else 0)


if __name__ == "__main__":
    main()
