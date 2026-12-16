"""
Normal (legitimate) traffic generator — Scapy + standard Python.

Simulates a few users working on the victim server, with human think times:
  web       : load the web page and its image with a real browser-like client
  burst     : open a page that loads many resources in parallel (5-15 connections)
  download  : download a large file (/files/big.bin, see README) -> long, heavy flow
  api       : several requests on one keep-alive connection, like a web app
  scapy_web : one HTTP request over a Scapy-built connection, at human pace
              (so the model does not learn "Scapy packet = attack")
  ping      : a few ICMP echo requests (Scapy)
  ssh       : open an SSH session (handshake + key exchange) and leave
  dns       : DNS queries (Scapy), only if --dns-server is given

Examples (on Kali, from the repo root):
  sudo python3 traffic_gen/normal.py --session normal_01 --duration 600
  sudo python3 traffic_gen/normal.py --session normal_02 --duration 600 --users 6 --think 0.5-5
"""
import contextlib
import http.client
import random
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from types import SimpleNamespace

from common import base_parser, check_environment, drop_kernel_rst, write_label

ACTIVITIES = {          # activity -> weight
    "web": 30,
    "burst": 12,
    "download": 8,
    "api": 10,
    "scapy_web": 8,
    "ping": 12,
    "ssh": 8,
    "dns": 12,
}
BIG_FILE = "/files/big.bin"     # create it on Ubuntu (traffic_gen/README.md); "/" is used if missing
DOMAINS = ["example.com", "ubuntu.com", "kali.org", "python.org", "github.com", "wikipedia.org"]
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"


def act_web(args, ctx):
    base = f"http://{args.target}"
    for path in ["/", "/icons/ubuntu-logo.png"]:          # page + its image, like a browser
        req = urllib.request.Request(base + path, headers={"User-Agent": BROWSER_UA})
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()
        time.sleep(random.uniform(0.05, 0.3))


def _get(args, path, timeout=10):
    req = urllib.request.Request(f"http://{args.target}{path}", headers={"User-Agent": BROWSER_UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return len(resp.read())
    except urllib.error.HTTPError:
        return 0


def act_burst(args, ctx):
    """A page with many images/scripts: the browser opens several connections at once."""
    paths = ["/", "/icons/ubuntu-logo.png", "/icons/", f"/?page={random.randint(1, 50)}"]
    threads = [threading.Thread(target=_get, args=(args, random.choice(paths), 5))
               for _ in range(random.randint(5, 15))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


def act_download(args, ctx):
    """Legitimate large transfer: many packets and bytes on one connection."""
    if not _get(args, BIG_FILE, timeout=60):
        _get(args, "/")


def act_api(args, ctx):
    """A web app polling the server: several requests on one keep-alive connection."""
    conn = http.client.HTTPConnection(args.target, 80, timeout=5)
    try:
        for _ in range(random.randint(3, 10)):
            conn.request("GET", f"/?api={random.randint(1, 1000)}", headers={"User-Agent": BROWSER_UA})
            conn.getresponse().read()
            time.sleep(random.uniform(0.2, 2.0))
    finally:
        conn.close()


def act_scapy_web(args, ctx):
    import httpflood
    from scapy.all import IP, TCP

    polite = SimpleNamespace(target=args.target, dport=80, requests=1, random_paths=False)
    httpflood.one_connection(ctx["sock"], IP, TCP, polite)


def act_ping(args, ctx):
    from scapy.all import ICMP, IP
    ident = random.getrandbits(16)
    for seq in range(random.randint(1, 4)):
        ctx["sock"].sr1(IP(dst=args.target) / ICMP(id=ident, seq=seq) / (b"x" * 56),
                        timeout=1, verbose=0)
        time.sleep(1.0)


def act_ssh(args, ctx):
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
           "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
           f"{args.ssh_user}@{args.target}", "exit"]
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)


def act_dns(args, ctx):
    if not args.dns_server:
        return act_web(args, ctx)
    from scapy.all import DNS, DNSQR, IP, UDP
    ctx["sock"].sr1(IP(dst=args.dns_server) / UDP(sport=random.randint(1024, 65535), dport=53) /
                    DNS(id=random.getrandbits(16), rd=1, qd=DNSQR(qname=random.choice(DOMAINS))),
                    timeout=2, verbose=0)


HANDLERS = {"web": act_web, "burst": act_burst, "download": act_download, "api": act_api,
            "scapy_web": act_scapy_web, "ping": act_ping, "ssh": act_ssh, "dns": act_dns}


def user(args, stop_at, stats, lock, think):
    from scapy.all import conf
    ctx = {"sock": conf.L3socket(iface=args.iface)}
    names, weights = list(ACTIVITIES), list(ACTIVITIES.values())
    try:
        while time.time() < stop_at and not stats["stop"]:
            name = random.choices(names, weights)[0]
            try:
                HANDLERS[name](args, ctx)
                ok = True
            except (OSError, socket.timeout, subprocess.TimeoutExpired, http.client.HTTPException):
                ok = False
            with lock:
                stats[name] = stats.get(name, 0) + 1
                stats["errors"] += 0 if ok else 1
            time.sleep(random.uniform(*think))             # human think time
    finally:
        ctx["sock"].close()


def main():
    p = base_parser("Normal traffic generator (label: Normal)", default_duration=600)
    p.add_argument("--users", type=int, default=3, help="simulated users in parallel")
    p.add_argument("--think", default="1-10", help="think time range in seconds, e.g. 1-10")
    p.add_argument("--ssh-user", default="ubuntu", help="user name for the SSH sessions")
    p.add_argument("--dns-server", default="", help="lab DNS server IP (DNS activity skipped if empty)")
    args = p.parse_args()
    src = check_environment(args)
    lo, hi = (float(x) for x in args.think.split("-"))

    stats = {"errors": 0, "stop": False}
    lock = threading.Lock()
    start = time.time()
    stop_at = start + args.duration
    print(f"[normal] {src} -> {args.target}, {args.users} users, think {lo}-{hi}s, {args.duration}s")
    guard = drop_kernel_rst(args.target, 80) if ACTIVITIES["scapy_web"] else contextlib.nullcontext()
    try:
        with guard:
            threads = [threading.Thread(target=user, args=(args, stop_at, stats, lock, (lo, hi)),
                                        daemon=True) for _ in range(args.users)]
            for t in threads:
                t.start()
                time.sleep(random.uniform(0, hi))           # users do not all start together
            while any(t.is_alive() for t in threads):
                time.sleep(0.5)
    except KeyboardInterrupt:
        stats["stop"] = True
        print("\n[normal] stopping...")
        time.sleep(2)
    finally:
        stop = time.time()
        done = {k: v for k, v in stats.items() if k not in ("stop",)}
        print(f"[normal] {stop - start:.0f}s, activities: {done}")
        write_label(args, "Normal", src, start, stop, "normal",
                    f"users={args.users} think={args.think} dns={bool(args.dns_server)}")


if __name__ == "__main__":
    main()
