"""
Scripted IDS/IPS demo (run on Windows, for the video and the screenshots).

Plays the scenes one after the other: normal traffic, port scan, SYN flood, HTTP flood,
unblock, automatic unblock. The attacks really run on Kali (Scapy, over SSH); the IDS/IPS
really runs on Ubuntu (live_ids --api). This console shows each scene and Kali's output.

    .venv\\Scripts\\python.exe demo\\run_demo.py [--shots demo/screenshots] [--fast]

Before: on Ubuntu, start the IDS with a fresh alert database, e.g.
    sudo .venv/bin/python -m ids.live_ids --iface ens37 --ips --ttl 60 --api --db ids/demo.db
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

KALI = "kali@192.168.138.10"
API = "http://192.168.138.20:8000"
ATTACKER = "192.168.138.10"
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

BOLD, CYAN, GREEN, YELLOW, RED, DIM, RESET = ("\033[1m", "\033[96m", "\033[92m", "\033[93m",
                                              "\033[91m", "\033[2m", "\033[0m")


def api(path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)


def scene(n, title, text):
    print(f"\n{BOLD}{CYAN}━━━ Scène {n} · {title} ━━━{RESET}")
    print(f"{DIM}{text}{RESET}")


def kali(cmd, log):
    """Run a generator on Kali and stream its output into this console (and the log)."""
    full = f"cd ~/pcapDetection && sudo -n python3 {cmd} --labels /tmp/demo_labels.csv"
    print(f"{YELLOW}kali$ sudo python3 {cmd.split(' --session')[0]}{RESET}")
    proc = subprocess.Popen(["ssh", "-o", "BatchMode=yes", KALI, full], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    for line in proc.stdout:
        line = line.rstrip()
        if not line or line.startswith("**") or line.startswith("[label]"):
            continue
        print(f"  {line}")
        log.write(line + "\n")
    proc.wait()


def report(after_id):
    """Print the new alerts and the blocked IPs, as the dashboard shows them."""
    alerts = [a for a in api("/api/alerts?limit=50")["alerts"] if a["id"] > after_id]
    for a in reversed(alerts):
        colour = RED if a["action"] in ("blocked", "extended") else YELLOW
        print(f"  {colour}ALERTE {a['label']:<10}{RESET} depuis {a['src_ip']}  confiance {a['confidence']:.0%}"
              f"  → {a['action']}")
    for b in api("/api/blocked")["blocked"]:
        print(f"  {RED}IPS : {b['ip']} BLOQUÉ{RESET} ({b['label']}), déblocage auto dans {b['remaining']:.0f} s")
    if not alerts:
        print(f"  {GREEN}Aucune alerte{RESET}")
    return max([a["id"] for a in alerts], default=after_id)


def unblock():
    if any(b["ip"] == ATTACKER for b in api("/api/blocked")["blocked"]):
        api("/api/unblock", {"ip": ATTACKER})
        print(f"  {GREEN}Bouton « Unblock » : {ATTACKER} débloqué{RESET}")


def shoot(folder, name, pages=(("dashboard", "/"), ("alerts", "/alerts"), ("ips", "/ips"))):
    """Headless screenshots of the dashboard pages (independent of the screen recording)."""
    if not folder:
        return
    os.makedirs(folder, exist_ok=True)
    for page, path in pages:
        out = os.path.abspath(os.path.join(folder, f"{name}_{page}.png"))
        subprocess.run([EDGE, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--window-size=1600,1000",
                        "--virtual-time-budget=5000", f"--screenshot={out}", API + path],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait(seconds, fast):
    time.sleep(seconds / 4 if fast else seconds)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--shots", default="demo/screenshots", help="folder for the screenshots ('' = none)")
    p.add_argument("--log", default="demo/demo_output.txt")
    p.add_argument("--fast", action="store_true", help="shorter pauses (rehearsal)")
    p.add_argument("--start-delay", type=int, default=0, help="seconds before the first scene")
    p.add_argument("--hold", type=int, default=0, help="seconds to keep the window open at the end")
    args = p.parse_args()
    if args.shots.lower() == "none":
        args.shots = ""
    os.system("")                                   # enable colours in the Windows console
    for left in range(args.start_delay, 0, -1):
        print(f"\r{DIM}Démarrage dans {left} s…{RESET} ", end="", flush=True)
        time.sleep(1)
    if args.start_delay:
        print("\r" + " " * 30 + "\r", end="")
    os.makedirs(os.path.dirname(args.log), exist_ok=True)
    log = open(args.log, "w", encoding="utf-8")

    s = api("/api/status")
    print(f"{BOLD}Démonstration IDS / IPS par Machine Learning{RESET}")
    print(f"Attaquant : Kali {ATTACKER}  →  Victime : Ubuntu 192.168.138.20")
    print(f"IDS : modèle {s['model']} en temps réel sur {s['source']} · IPS : "
          f"{'activé' if s['ips_enabled'] else 'désactivé'} (blocage {s['ttl']} s)")
    last = max([a["id"] for a in api("/api/alerts?limit=1")["alerts"]], default=0)
    wait(8, args.fast)

    scene(1, "Trafic normal", "Navigation web, téléchargements, API, SSH, ping et DNS : aucune alerte attendue.")
    kali("traffic_gen/normal.py --session demo_normal --duration 45", log)
    wait(3, args.fast)
    last = report(last)
    shoot(args.shots, "1_normal")
    wait(4, args.fast)

    scene(2, "Port Scan", "Scan SYN des ports 1-1024 de la victime (Scapy).")
    kali("traffic_gen/portscan.py --session demo_scan --duration 15", log)
    wait(4, args.fast)
    last = report(last)
    shoot(args.shots, "2_portscan")
    wait(6, args.fast)
    unblock()
    wait(4, args.fast)

    scene(3, "SYN Flood", "500 paquets SYN par seconde sur le port 80, connexions jamais terminées.")
    kali("traffic_gen/synflood.py --session demo_syn --duration 15", log)
    wait(4, args.fast)
    last = report(last)
    shoot(args.shots, "3_synflood")
    wait(6, args.fast)
    unblock()
    wait(4, args.fast)

    scene(4, "HTTP Flood", "Rafale de requêtes HTTP GET complètes vers le serveur web (Scapy + sockets).")
    kali("traffic_gen/httpflood.py --session demo_http --duration 15", log)
    wait(4, args.fast)
    last = report(last)
    shoot(args.shots, "4_httpflood")

    scene(5, "Déblocage automatique", "L'IPS libère l'attaquant 60 s après sa dernière alerte.")
    while any(b["ip"] == ATTACKER for b in api("/api/blocked")["blocked"]):
        left = next(b["remaining"] for b in api("/api/blocked")["blocked"] if b["ip"] == ATTACKER)
        print(f"\r  déblocage dans {left:4.0f} s ", end="", flush=True)
        time.sleep(1)
    print(f"\r  {GREEN}{ATTACKER} débloqué automatiquement{RESET}        ")
    ok = subprocess.run(["ssh", "-o", "BatchMode=yes", KALI,
                         "curl -s -o /dev/null -m 3 -w %{http_code} http://192.168.138.20/"],
                        capture_output=True, text=True).stdout.strip()
    print(f"  Kali → serveur web d'Ubuntu : HTTP {ok} {'(accès rétabli)' if ok == '200' else ''}")
    shoot(args.shots, "5_end")

    s = api("/api/status")
    n = lambda v: f"{v:,}".replace(",", " ")          # French thousands separator
    print(f"\n{BOLD}Bilan{RESET} : {n(s['packets'])} paquets analysés, {n(s['flows_total'])} connexions classées, "
          f"{s['alerts_session']} alertes")
    print(f"  par classe : {s['flows']}")
    subprocess.run(["ssh", "-o", "BatchMode=yes", KALI, "rm -f /tmp/demo_labels.csv"], capture_output=True)
    log.close()
    print(f"\n{DIM}Fin de la démonstration.{RESET}")
    time.sleep(args.hold)


if __name__ == "__main__":
    if not shutil.which("ssh"):
        sys.exit("ssh not found")
    main()
