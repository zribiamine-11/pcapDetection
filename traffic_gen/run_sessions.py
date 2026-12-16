"""
Run every recording session automatically, ONE AFTER THE OTHER (run on Windows).

For each session:
  1. Ubuntu starts capture.sh      (through SSH)
  2. Kali runs the generator        (through SSH)
  3. the capture stops, next session
At the end: PCAPs (Ubuntu) and labels.csv (Kali) are copied to data/ and the
CSV dataset is built with extractor/build_dataset.py.

Sessions run one at a time on purpose: a PCAP is labeled by attacker IP, so two
classes sent from Kali at the same time would be mixed up.

Needs: SSH keys to both VMs and passwordless sudo for the two lab commands
(see traffic_gen/README.md, "Automatic mode").

    .venv\\Scripts\\python.exe traffic_gen\\run_sessions.py              # all sessions
    .venv\\Scripts\\python.exe traffic_gen\\run_sessions.py --only synflood_01 httpflood_01
    .venv\\Scripts\\python.exe traffic_gen\\run_sessions.py --dry-run
"""
import argparse
import subprocess
import sys
import time
from pathlib import Path

KALI = "kali@192.168.138.10"
UBUNTU = "ubuntu@192.168.138.20"
KALI_REPO = "~/pcapDetection"
UBUNTU_REPO = "/home/ubuntu/pcapDetection"
UBUNTU_IFACE = "ens37"
ROOT = Path(__file__).resolve().parents[1]

# (session, generator, arguments, duration in seconds)
SESSIONS = [
    ("normal_01",    "normal.py",    "--users 3", 900),
    ("normal_02",    "normal.py",    "--users 6 --think 0.5-5", 900),
    ("normal_03",    "normal.py",    "--users 2 --think 5-20", 900),
    ("portscan_01",  "portscan.py",  "--mode syn --ports 1-1024 --rate 200", 60),
    ("portscan_02",  "portscan.py",  "--mode mixed --ports 1-65535 --rate 1000", 60),
    ("portscan_03",  "portscan.py",  "--mode null --ports 1-1024 --rate 50", 60),
    ("portscan_04",  "portscan.py",  "--mode xmas --ports 1-500 --rate 20", 60),
    ("synflood_01",  "synflood.py",  "--rate 500", 60),
    ("synflood_02",  "synflood.py",  "--rate 2000 --drop-rst", 60),
    ("synflood_03",  "synflood.py",  "--rate 100 --dport 22", 60),
    ("httpflood_01", "httpflood.py", "--rate 100", 60),
    ("httpflood_02", "httpflood.py", "--rate 300 --workers 16 --requests 5", 60),
    ("httpflood_03", "httpflood.py", "--rate 30 --random-paths", 60),
]
CAPTURE_MARGIN = 40      # s the capture keeps running after the planned duration (max)
SSH = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]


def ssh(host, command, check=True, **kw):
    return subprocess.run([*SSH, host, command], check=check, text=True, **kw)


def preflight():
    print("== Checking the lab")
    for host, repo, cmd in [
        (UBUNTU, UBUNTU_REPO, f"sudo -n -l {UBUNTU_REPO}/traffic_gen/capture.sh"),
        (KALI, KALI_REPO, "sudo -n -l /usr/bin/python3"),
    ]:
        out = ssh(host, f"cd {repo} && GIT_TERMINAL_PROMPT=0 git pull -q && git log --oneline -1 "
                        f"&& {cmd} >/dev/null && echo SUDO_OK", check=False,
                  capture_output=True)
        ok = "SUDO_OK" in out.stdout
        print(f"  {host}: {'ready' if ok else 'NOT READY'}  {out.stdout.strip().splitlines()[0] if out.stdout.strip() else ''}")
        if not ok:
            print(out.stderr.strip())
            sys.exit(f"{host}: git pull or passwordless sudo failed (see README, 'Automatic mode').")


def exists_on_ubuntu(session):
    return ssh(UBUNTU, f"test -e {UBUNTU_REPO}/data/pcaps/{session}.pcap", check=False).returncode == 0


def run_session(session, script, args, duration):
    seconds = duration + CAPTURE_MARGIN
    print(f"\n== {session}: {script} {args} --duration {duration}  ({time.strftime('%H:%M:%S')})")
    capture = subprocess.Popen(
        [*SSH, UBUNTU, f"sudo -n {UBUNTU_REPO}/traffic_gen/capture.sh {session} {UBUNTU_IFACE} {seconds}"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(3)                                     # tcpdump is listening
    if capture.poll() is not None:
        print(capture.stdout.read())
        raise RuntimeError(f"capture for {session} did not start")
    try:
        ssh(KALI, f"cd {KALI_REPO} && sudo -n python3 traffic_gen/{script} "
                  f"--session {session} {args} --duration {duration}")
    finally:
        time.sleep(3)                                 # last answers of the victim
        ssh(UBUNTU, f"sudo -n /usr/bin/pkill -INT -f 'tcpdump.*{session}.pcap'", check=False)
        out, _ = capture.communicate(timeout=seconds + 30)
        print("  " + out.strip().splitlines()[-1] if out.strip() else "  (no capture output)")


def collect_and_build():
    print("\n== Copying files to Windows")
    (ROOT / "data" / "pcaps").mkdir(parents=True, exist_ok=True)
    subprocess.run(["scp", "-q", "-o", "BatchMode=yes", f"{UBUNTU}:{UBUNTU_REPO}/data/pcaps/*.pcap",
                    str(ROOT / "data" / "pcaps")], check=True)
    subprocess.run(["scp", "-q", "-o", "BatchMode=yes", f"{KALI}:{KALI_REPO}/data/labels.csv",
                    str(ROOT / "data" / "labels.csv")], check=True)
    print("\n== Building the CSV dataset")
    subprocess.run([sys.executable, "-m", "extractor.build_dataset", "data/pcaps",
                    "--labels", "data/labels.csv", "--out", "data/csv/dataset.csv"],
                   cwd=ROOT, check=True)


def main():
    p = argparse.ArgumentParser(description="Record all sessions one after the other")
    p.add_argument("--only", nargs="+", help="run only these sessions")
    p.add_argument("--dry-run", action="store_true", help="show the plan and exit")
    p.add_argument("--no-build", action="store_true", help="do not copy files / build the CSV at the end")
    args = p.parse_args()

    plan = [s for s in SESSIONS if not args.only or s[0] in args.only]
    total = sum(d + 15 for *_, d in plan)
    print(f"{len(plan)} sessions, about {total / 60:.0f} minutes")
    for name, script, a, d in plan:
        print(f"  {name:<13} {script:<13} {a} --duration {d}")
    if args.dry_run:
        return

    preflight()
    done, skipped = [], []
    for name, script, a, d in plan:
        if exists_on_ubuntu(name):
            print(f"\n== {name}: already recorded, skipped (delete data/pcaps/{name}.pcap on Ubuntu to redo)")
            skipped.append(name)
            continue
        run_session(name, script, a, d)
        done.append(name)
        time.sleep(5)                                  # quiet gap between sessions
    print(f"\nRecorded: {done or '-'}\nSkipped: {skipped or '-'}")
    if not args.no_build:
        collect_and_build()


if __name__ == "__main__":
    main()
