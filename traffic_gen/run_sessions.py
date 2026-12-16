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
    .venv\\Scripts\\python.exe traffic_gen\\run_sessions.py --pilot         # 4 short sessions, ~5 min

After building the CSV, extractor/validate.py checks every session (dropped
packets, attack really present, expected behaviour) before any training.
"""
import argparse
import csv
import re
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
    # httpflood_02 is left out of the dataset: with the VMs short of RAM, Kali missed most
    # SYN-ACKs and the flows looked like a SYN flood (see extractor/validate.py)
    ("httpflood_02", "httpflood.py", "--rate 100 --workers 8 --requests 5", 60),
    ("httpflood_03", "httpflood.py", "--rate 30 --random-paths", 60),
]
# Short sessions to check the whole chain before the full recording
PILOT = [
    ("pilot_normal",    "normal.py",    "--users 4 --think 0.5-5", 120),
    ("pilot_portscan",  "portscan.py",  "--mode mixed --ports 1-1024 --rate 200", 30),
    ("pilot_synflood",  "synflood.py",  "--rate 500", 30),
    ("pilot_httpflood", "httpflood.py", "--rate 100", 30),
]
SESSION_LOG = ROOT / "data" / "session_log.csv"
LOG_FIELDS = ["session", "script", "args", "duration", "captured", "dropped", "attempts", "failed", "ended"]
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
    gen_out = ""
    try:
        gen = ssh(KALI, f"cd {KALI_REPO} && sudo -n python3 traffic_gen/{script} "
                        f"--session {session} {args} --duration {duration}",
                  check=False, capture_output=True)
        gen_out = gen.stdout + gen.stderr
        print("\n".join("  kali   | " + line for line in gen_out.strip().splitlines()))
        if gen.returncode:
            raise RuntimeError(f"generator for {session} failed (exit {gen.returncode})")
    finally:
        time.sleep(3)                                 # last answers of the victim
        # "[t]cpdump" so the pattern does not match this pkill command line itself
        ssh(UBUNTU, f"sudo -n /usr/bin/pkill -INT -f '[t]cpdump .*/{session}.pcap'", check=False)
        cap_out, _ = capture.communicate(timeout=seconds + 30)
        print("\n".join("  ubuntu | " + line for line in cap_out.strip().splitlines()[-4:]))
        log_session(session, script, args, duration, cap_out, gen_out)


def _num(pattern, text):
    m = re.search(pattern, text)
    return int(m.group(1)) if m else ""


def log_session(session, script, args, duration, cap_out, gen_out):
    """Append capture/generator statistics, read by extractor/validate.py."""
    SESSION_LOG.parent.mkdir(parents=True, exist_ok=True)
    new = not SESSION_LOG.exists()
    with open(SESSION_LOG, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=LOG_FIELDS)
        if new:
            w.writeheader()
        w.writerow({
            "session": session, "script": script, "args": args, "duration": duration,
            "captured": _num(r"(\d+) packets captured", cap_out),
            "dropped": _num(r"(\d+) packets dropped by kernel", cap_out),
            "attempts": _num(r"(\d+) connections,", gen_out),
            "failed": _num(r"(\d+) failed handshakes", gen_out),
            "ended": time.strftime("%Y-%m-%d %H:%M:%S"),
        })


def collect_and_build(names, out_csv):
    print("\n== Copying files to Windows")
    pcap_dir = ROOT / "data" / "pcaps"
    pcap_dir.mkdir(parents=True, exist_ok=True)
    remote = [f"{UBUNTU}:{UBUNTU_REPO}/data/pcaps/{n}.pcap" for n in names]   # one argument per file
    subprocess.run(["scp", "-q", "-o", "BatchMode=yes", *remote, str(pcap_dir)], check=True)
    subprocess.run(["scp", "-q", "-o", "BatchMode=yes", f"{KALI}:{KALI_REPO}/data/labels.csv",
                    str(ROOT / "data" / "labels.csv")], check=True)
    print(f"\n== Building {out_csv}")
    subprocess.run([sys.executable, "-m", "extractor.build_dataset",
                    *[f"data/pcaps/{n}.pcap" for n in names],
                    "--labels", "data/labels.csv", "--out", out_csv], cwd=ROOT, check=True)
    print("\n== Checking the dataset")
    subprocess.run([sys.executable, "-m", "extractor.validate", out_csv], cwd=ROOT, check=False)


def main():
    p = argparse.ArgumentParser(description="Record all sessions one after the other")
    p.add_argument("--only", nargs="+", help="run only these sessions")
    p.add_argument("--dry-run", action="store_true", help="show the plan and exit")
    p.add_argument("--no-build", action="store_true", help="do not copy files / build the CSV at the end")
    p.add_argument("--pilot", action="store_true", help="run the 4 short pilot sessions only")
    args = p.parse_args()

    sessions = PILOT if args.pilot else SESSIONS
    plan = [s for s in sessions if not args.only or s[0] in args.only]
    out_csv = "data/csv/pilot.csv" if args.pilot else "data/csv/dataset.csv"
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
        collect_and_build([name for name, *_ in plan], out_csv)


if __name__ == "__main__":
    main()
