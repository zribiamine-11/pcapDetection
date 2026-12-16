"""
IPS: block attacker IPs with iptables (Linux, run as root on the victim).

All rules live in a dedicated chain, IDPS_BLOCK, hooked at the top of INPUT,
so the IPS never touches other firewall rules and can be removed in one go.
  - whitelist : these IPs are never blocked (lab host, gateway, the victim itself)
  - ttl       : a blocked IP is released automatically after `ttl` seconds
  - dry_run   : print the iptables commands instead of running them (tests)

Command line (on Ubuntu):
    sudo python3 -m ips.blocker --list
    sudo python3 -m ips.blocker --unblock 192.168.138.10
    sudo python3 -m ips.blocker --flush          # remove the chain and every block
"""
import argparse
import ipaddress
import shutil
import subprocess
import threading
import time

CHAIN = "IDPS_BLOCK"
DEFAULT_WHITELIST = ["127.0.0.1", "192.168.138.1"]   # localhost, Windows lab host (dashboard/SSH)


class Blocker:
    def __init__(self, ttl=300, whitelist=None, dry_run=False, log=print):
        self.ttl = ttl
        self.dry_run = dry_run or shutil.which("iptables") is None
        self.log = log
        self.whitelist = set()
        for item in (whitelist if whitelist is not None else DEFAULT_WHITELIST):
            self.whitelist.add(ipaddress.ip_network(item, strict=False))
        self.blocked = {}            # ip -> {"until": t, "label": ..., "confidence": ..., "since": t}
        self._lock = threading.Lock()
        self._ready = False
        if dry_run is False and self.dry_run:
            self.log("[ips] iptables not found: running in DRY-RUN mode (nothing is blocked)")

    # ------------------------------------------------------------ iptables
    def _run(self, *args, check=True):
        cmd = ["iptables", "-w", *args]
        if self.dry_run:
            self.log("[ips] (dry-run) " + " ".join(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.run(cmd, check=check, capture_output=True, text=True)

    def setup(self):
        """Create the chain and hook it at the top of INPUT (idempotent)."""
        if self._ready:
            return
        if self._run("-n", "-L", CHAIN, check=False).returncode != 0:
            self._run("-N", CHAIN)
        if self._run("-C", "INPUT", "-j", CHAIN, check=False).returncode != 0 or self.dry_run:
            self._run("-I", "INPUT", "1", "-j", CHAIN)
        self._ready = True

    def teardown(self):
        """Remove every block and the chain itself."""
        if self.dry_run and not self._ready:
            return
        with self._lock:
            self._run("-D", "INPUT", "-j", CHAIN, check=False)
            self._run("-F", CHAIN, check=False)
            self._run("-X", CHAIN, check=False)
            self.blocked.clear()
            self._ready = False

    # ------------------------------------------------------------- actions
    def is_whitelisted(self, ip):
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in self.whitelist)

    def block(self, ip, label="", confidence=0.0, now=None):
        """Block `ip` (or extend its block). Returns 'blocked', 'extended' or 'whitelisted'."""
        now = time.time() if now is None else now
        if self.is_whitelisted(ip):
            return "whitelisted"
        with self._lock:
            self.setup()
            if ip in self.blocked:
                self.blocked[ip]["until"] = now + self.ttl
                return "extended"
            self._run("-A", CHAIN, "-s", ip, "-j", "DROP")
            self.blocked[ip] = {"until": now + self.ttl, "since": now,
                                "label": label, "confidence": confidence}
        self.log(f"[ips] BLOCKED {ip} for {self.ttl}s ({label}, confidence {confidence:.0%})")
        return "blocked"

    def unblock(self, ip):
        with self._lock:
            self._run("-D", CHAIN, "-s", ip, "-j", "DROP", check=False)
            info = self.blocked.pop(ip, None)
        self.log(f"[ips] unblocked {ip}" + (f" (was {info['label']})" if info else ""))

    def expire(self, now=None):
        """Release the IPs whose ttl is over. Call regularly (the IDS does it every second)."""
        now = time.time() if now is None else now
        for ip in [ip for ip, info in self.blocked.items() if info["until"] <= now]:
            self.unblock(ip)

    def snapshot(self, now=None):
        """Blocked IPs for the dashboard: [{ip, label, confidence, since, until, remaining}]."""
        now = time.time() if now is None else now
        with self._lock:
            items = [dict(info, ip=ip) for ip, info in self.blocked.items()]
        for item in items:
            item["remaining"] = max(0.0, item["until"] - now)
        return sorted(items, key=lambda i: i["since"], reverse=True)

    def list_kernel_rules(self):
        return self._run("-n", "-L", CHAIN, "--line-numbers", check=False).stdout


def main(argv=None):
    p = argparse.ArgumentParser(description="Manage the IDS/IPS iptables blocks")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--list", action="store_true", help="show the blocked IPs")
    g.add_argument("--unblock", metavar="IP")
    g.add_argument("--flush", action="store_true", help="remove every block and the chain")
    args = p.parse_args(argv)
    b = Blocker()
    if args.list:
        print(b.list_kernel_rules() or f"(chain {CHAIN} does not exist: nothing blocked)")
    elif args.unblock:
        b.unblock(args.unblock)
    else:
        b.teardown()
        print(f"chain {CHAIN} removed")


if __name__ == "__main__":
    main()
