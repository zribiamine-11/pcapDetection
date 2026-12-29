"""
Real-time IDS (+ optional IPS) — Scapy.

    live traffic --sniff()--> FlowExtractor --35 features--> best model --> decision
                                (same code as the dataset)                  alert / block

Decision: one misclassified flow must not block anybody, so an ALERT is raised
for a source IP only when, during the last `--window` seconds, at least
`--min-flows` of its flows were classified as the same attack with an average
confidence >= `--threshold`. With --ips the source is then blocked (iptables).
Flows are judged in batches (~0.5 s): per source, only the attack it shows most in the
batch is considered, and a blocked source keeps the attack it was blocked for.

Every alert is printed and stored in SQLite (ids/alerts.db) for the dashboard.

Live, on the Ubuntu victim (root needed to sniff and to block):
    sudo .venv/bin/python -m ids.live_ids --iface ens37 --model ml/models/best_model.joblib --ips
With the web dashboard (react_frontend/dist copied to the victim), open http://192.168.138.20:8000:
    sudo .venv/bin/python -m ids.live_ids --iface ens37 --ips --ttl 60 --api
Replay a recording as if it were live (any OS, used for tests):
    python -m ids.live_ids --pcap data/pcaps/pilot_synflood.pcap --model ml/models/pilot_model.joblib --ips --dry-run
"""
import argparse
import os
import sqlite3
import sys
import threading
import time
from collections import Counter, defaultdict, deque

import joblib
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from extractor.flow_extractor import FEATURE_COLUMNS, FlowExtractor  # noqa: E402
from ips.blocker import DEFAULT_WHITELIST, Blocker  # noqa: E402

DEFAULT_DB = "ids/alerts.db"
BATCH_SIZE = 256       # flows sent to the model at once (one call per flow is far too slow)
BATCH_DELAY = 0.5      # s max a finished flow waits before being classified
TIMELINE_KEEP = 3600   # seconds of per-second flow counts kept for the dashboard chart


class AlertStore:
    """SQLite table of alerts (read later by the dashboard)."""

    def __init__(self, path):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("""CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, time REAL, src_ip TEXT, dst_ip TEXT,
            label TEXT, confidence REAL, flows INTEGER, action TEXT, model TEXT)""")
        self.db.commit()
        self.lock = threading.Lock()

    def add(self, **row):
        with self.lock:
            self.db.execute("INSERT INTO alerts (time, src_ip, dst_ip, label, confidence, flows, action, model)"
                            " VALUES (:time, :src_ip, :dst_ip, :label, :confidence, :flows, :action, :model)", row)
            self.db.commit()


class LiveIDS:
    def __init__(self, bundle, threshold=0.8, min_flows=3, window=10.0, cooldown=10.0,
                 blocker=None, store=None, whitelist=(), log=print):
        self.model = bundle["model"]
        self.transformer = bundle["transformer"]
        self.features = bundle["features"]
        self.classes = bundle["classes"]
        self.model_name = bundle.get("name", "model")
        if self.features != FEATURE_COLUMNS:
            raise ValueError("The model was trained on other features than this extractor computes.")
        self.normal = self.classes.index("Normal")
        self.threshold, self.min_flows, self.window, self.cooldown = threshold, min_flows, window, cooldown
        self.blocker, self.store, self.log = blocker, store, log
        self.whitelist = set(whitelist)
        self.extractor = FlowExtractor()
        self.lock = threading.Lock()           # extractor + pending batch
        self.model_lock = threading.Lock()     # classify(): the sniffer thread and tick() both call it
        self.recent = defaultdict(deque)       # (src, label) -> deque of (t, confidence, dst)
        self.last_alert = {}                   # (src, label) -> t
        self.flows_by_class = Counter()
        self.timeline = {}                     # int second -> Counter of classified flows (dashboard)
        self.alerts = []
        self.packets = 0
        self.started = time.time()
        self.capture_restarts = 0
        self.pending = []                      # finished flows waiting to be classified
        self.pending_since = None

    # ---------------------------------------------------------- input side
    def on_packet(self, pkt):
        with self.lock:
            self.packets += 1
            rows = self.extractor.process(pkt)
            batch = self._queue(rows, float(pkt.time))
        if batch:
            self.classify(batch)

    def tick(self, now=None):
        """Every second when live: emit idle flows, classify waiting flows, release blocks."""
        with self.lock:
            rows = self.extractor.flush(now)
            batch = self._queue(rows, now, force=True)
        if batch:
            self.classify(batch)
        if self.blocker:
            with self.model_lock:              # consider() may be blocking an IP at the same time
                self.blocker.expire(now)

    def finish(self):
        with self.lock:
            rows = self.extractor.flush_all()
            batch = self._queue(rows, None, force=True)
        if batch:
            self.classify(batch)

    def _queue(self, rows, now, force=False):
        """Add finished flows; return a batch when it is big or old enough (lock held)."""
        if rows:
            if not self.pending:
                self.pending_since = now
            self.pending.extend(rows)
        if not self.pending:
            return None
        old = now is not None and self.pending_since is not None and now - self.pending_since >= BATCH_DELAY
        if force or old or len(self.pending) >= BATCH_SIZE:
            batch, self.pending = self.pending, []
            return batch
        return None

    # ------------------------------------------------------- model side
    def predict(self, rows):
        X = self.transformer.transform(pd.DataFrame(rows)[self.features])
        if hasattr(self.model, "predict_proba"):
            proba = self.model.predict_proba(X)
            return proba.argmax(axis=1), proba.max(axis=1)
        pred = self.model.predict(X)
        return pred, np.ones(len(pred))

    def classify(self, rows):
        # One batch at a time: consider() changes the per-source deques, and two threads
        # doing it together crashed the sniffer ("deque mutated during iteration").
        with self.model_lock:
            pred, conf = self.predict(rows)
            batch = defaultdict(Counter)                   # src -> attack label -> flows in this batch
            for row, p, c in zip(rows, pred, conf):
                label = self.classes[int(p)]
                self.flows_by_class[label] += 1
                sec = int(row["flow_end"])
                self.timeline.setdefault(sec, Counter())[label] += 1
                if int(p) == self.normal or row["src_ip"] in self.whitelist:
                    continue
                label = self.attack_label(row["src_ip"], label)
                self.remember(row, label, float(c))
                batch[row["src_ip"]][label] += 1
            # One decision per source and batch, for its dominant attack: the first probes of a
            # port scan can look like a SYN flood, they must not raise a SYN_Flood alert of their own.
            for src, counts in batch.items():
                self.consider(src, counts.most_common(1)[0][0])
            if len(self.timeline) > TIMELINE_KEEP:        # keep the last hour only
                for sec in sorted(self.timeline)[:-TIMELINE_KEEP]:
                    del self.timeline[sec]

    def timeline_since(self, start):
        """[(second, {label: flows})] for seconds >= start (copy, safe for the API thread)."""
        with self.model_lock:
            return [(s, dict(c)) for s, c in sorted(self.timeline.items()) if s >= start]

    def attack_label(self, src, label):
        """Once a source is blocked, the victim no longer answers it, so its flows look like
        half-open connections (a blocked port scan looks like a SYN flood). Keep the attack
        that caused the block for as long as the block lasts."""
        if self.blocker:
            info = self.blocker.blocked.get(src)
            if info:
                return info["label"]
        return label

    def remember(self, row, label, confidence):
        q = self.recent[(row["src_ip"], label)]
        q.append((row["flow_end"], confidence, row["dst_ip"]))

    def consider(self, src, label):
        key = (src, label)
        q = self.recent[key]
        t = q[-1][0]
        while q and q[0][0] < t - self.window:
            q.popleft()
        mean_conf = sum(c for _, c, _ in q) / len(q)
        if len(q) < self.min_flows or mean_conf < self.threshold:
            return
        if t - self.last_alert.get(key, -1e18) < self.cooldown:
            return
        self.last_alert[key] = t
        action = "alert"
        if self.blocker:
            action = self.blocker.block(src, label, mean_conf)   # blocked / extended / whitelisted
        alert = {"time": t, "src_ip": src, "dst_ip": q[-1][2], "label": label,
                 "confidence": round(mean_conf, 4), "flows": len(q), "action": action,
                 "model": self.model_name}
        self.alerts.append(alert)
        if self.store:
            self.store.add(**alert)
        self.log(f"[ALERT] {time.strftime('%H:%M:%S', time.localtime(t))}  {label:<10} "
                 f"from {src} -> {alert['dst_ip']}  ({len(q)} flows in {self.window:.0f}s, "
                 f"confidence {mean_conf:.0%})  action={action}")

    def summary(self):
        with self.model_lock:                  # also read by the dashboard API thread
            return {"packets": self.packets, "flows": dict(self.flows_by_class), "alerts": len(self.alerts)}


# ---------------------------------------------------------------- runners
def run_pcap(ids, path):
    from scapy.utils import PcapReader
    t0 = time.perf_counter()
    with PcapReader(path) as reader:
        for pkt in reader:
            ids.on_packet(pkt)
    ids.finish()
    elapsed = time.perf_counter() - t0
    s = ids.summary()
    print(f"\n{path}: {s['packets']} packets, {sum(s['flows'].values())} flows classified "
          f"in {elapsed:.1f}s ({s['packets'] / max(elapsed, 1e-9):.0f} packets/s)")
    print(f"flows per predicted class: {s['flows']}")
    print(f"alerts: {s['alerts']}")


def run_live(ids, iface, stats_every=10):
    from scapy.all import AsyncSniffer
    def start():
        s = AsyncSniffer(iface=iface, prn=ids.on_packet, store=False, filter="ip")
        s.start()
        return s

    sniffer = start()
    print(f"[ids] listening on {iface} (Ctrl+C to stop)")
    last_stats = time.time()
    try:
        while True:
            time.sleep(1.0)
            if not sniffer.running:                    # Scapy closes the socket on any callback error
                print("[ids] WARNING: capture stopped, restarting it")
                ids.capture_restarts += 1
                sniffer = start()
            ids.tick(time.time())
            if time.time() - last_stats >= stats_every:
                last_stats = time.time()
                s = ids.summary()
                print(f"[ids] {s['packets']} packets | flows {s['flows']} | alerts {s['alerts']}")
    except KeyboardInterrupt:
        print("\n[ids] stopping")
    finally:
        if sniffer.running:
            sniffer.stop()
        ids.finish()


def start_api(ids, args):
    from ids.api import DashboardAPI
    host = args.api_host
    if not host:
        host = "127.0.0.1"
        if args.iface:                             # lab interface only: unblock has no login
            from scapy.all import get_if_addr
            host = get_if_addr(args.iface)
    settings = {"model": ids.model_name, "mode": "live" if args.iface else "replay",
                "source": args.iface or os.path.basename(args.pcap), "threshold": args.threshold,
                "min_flows": args.min_flows, "window": args.window,
                "whitelist": list(args.whitelist)}
    DashboardAPI(ids, args.db, settings).serve(host, args.api_port)
    print(f"[ids] dashboard on http://{host}:{args.api_port}")


def main(argv=None):
    p = argparse.ArgumentParser(description="Real-time ML IDS / IPS")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--iface", help="sniff this interface live (e.g. ens37)")
    src.add_argument("--pcap", help="replay a PCAP file instead of sniffing")
    p.add_argument("--model", default="ml/models/best_model.joblib")
    p.add_argument("--threshold", type=float, default=0.8, help="min average confidence to alert")
    p.add_argument("--min-flows", type=int, default=3, help="min attack flows from one source")
    p.add_argument("--window", type=float, default=10.0, help="seconds considered per source")
    p.add_argument("--cooldown", type=float, default=10.0, help="seconds between two alerts (same source+attack)")
    p.add_argument("--ips", action="store_true", help="block the attackers (iptables)")
    p.add_argument("--dry-run", action="store_true", help="IPS prints iptables commands instead of running them")
    p.add_argument("--ttl", type=int, default=300, help="seconds an attacker stays blocked")
    p.add_argument("--whitelist", nargs="*", default=DEFAULT_WHITELIST, help="never alert on / block these IPs")
    p.add_argument("--db", default=DEFAULT_DB)
    p.add_argument("--api", action="store_true", help="serve the web dashboard + its API")
    p.add_argument("--api-host", help="address to listen on (default: the --iface address, else 127.0.0.1)")
    p.add_argument("--api-port", type=int, default=8000)
    args = p.parse_args(argv)

    bundle = joblib.load(args.model)
    print(f"[ids] model {bundle.get('name')} ({args.model}), classes {bundle['classes']}")
    blocker = Blocker(ttl=args.ttl, whitelist=args.whitelist, dry_run=args.dry_run) if args.ips else None
    ids = LiveIDS(bundle, args.threshold, args.min_flows, args.window, args.cooldown,
                  blocker=blocker, store=AlertStore(args.db), whitelist=args.whitelist)
    if args.api:
        start_api(ids, args)
    try:
        if args.pcap:
            run_pcap(ids, args.pcap)
            if args.api:                           # keep the dashboard up to look at the replay
                print("[ids] replay done, dashboard still running (Ctrl+C to stop)")
                while True:
                    time.sleep(1.0)
                    ids.tick(time.time())
        else:
            run_live(ids, args.iface)
    except KeyboardInterrupt:
        print("\n[ids] stopping")
    finally:
        if blocker:
            blocker.teardown()          # never leave the victim with stale blocks


if __name__ == "__main__":
    main()
