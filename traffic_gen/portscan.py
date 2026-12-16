"""
PortScan generator (network layer) — Scapy.

Probes many TCP ports of the victim, like nmap:
  syn  : SYN            (nmap -sS)  open port -> SYN-ACK, closed -> RST
  null : no flag        (nmap -sN)
  fin  : FIN            (nmap -sF)
  xmas : FIN+PSH+URG    (nmap -sX)
  mixed: a different scan type for every pass

Examples (on Kali, from the repo root):
  sudo python3 traffic_gen/portscan.py --session portscan_01 --mode syn --ports 1-1024 --rate 200
  sudo python3 traffic_gen/portscan.py --session portscan_02 --mode mixed --ports 1-65535 --rate 1000 --duration 120
  sudo python3 traffic_gen/portscan.py --session portscan_03 --mode xmas --rate 20      # slow, stealthy scan
"""
import random
import time

from common import RateLimiter, base_parser, check_environment, random_profile, write_label

FLAGS = {"syn": "S", "null": "", "fin": "F", "xmas": "FPU"}


def parse_ports(text):
    ports = set()
    for part in text.split(","):
        if "-" in part:
            lo, hi = part.split("-")
            ports.update(range(int(lo), int(hi) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p < 65536)


def main():
    p = base_parser("Scapy port scan generator (label: PortScan)", default_duration=60)
    p.add_argument("--mode", choices=[*FLAGS, "mixed"], default="syn")
    p.add_argument("--ports", default="1-1024", help="e.g. 1-1024 or 22,80,443,8000-8100")
    p.add_argument("--rate", type=float, default=200, help="probes per second")
    p.add_argument("--passes", type=int, default=0,
                   help="number of passes over the port list (0 = until --duration ends)")
    args = p.parse_args()
    src = check_environment(args)

    from scapy.all import IP, TCP, conf

    ports = parse_ports(args.ports)
    sock = conf.L3socket(iface=args.iface)
    limiter = RateLimiter(args.rate)
    sport = random.randint(30000, 60000)       # nmap keeps one source port per scan
    start = time.time()
    end = start + args.duration
    sent = passes = 0
    modes_used = set()
    print(f"[portscan] {src} -> {args.target}, {len(ports)} ports, mode={args.mode}, "
          f"{args.rate}/s, {args.duration}s")
    try:
        while time.time() < end and (args.passes == 0 or passes < args.passes):
            mode = random.choice(list(FLAGS)) if args.mode == "mixed" else args.mode
            modes_used.add(mode)
            ttl, window, options = random_profile()     # one fingerprint per pass
            order = ports[:]
            random.shuffle(order)               # nmap randomises the port order
            for port in order:
                if time.time() >= end:
                    break
                pkt = IP(dst=args.target, ttl=ttl) / TCP(sport=sport, dport=port, flags=FLAGS[mode],
                                                         seq=random.getrandbits(32), window=window,
                                                         options=options)
                sock.send(pkt)
                sent += 1
                limiter.wait()
            passes += 1
    except KeyboardInterrupt:
        print("\n[portscan] stopped")
    finally:
        sock.close()
        stop = time.time()
        print(f"[portscan] {sent} probes in {stop - start:.1f}s ({passes} passes)")
        write_label(args, "PortScan", src, start, stop, "portscan",
                    f"mode={args.mode} used={'/'.join(sorted(modes_used))} "
                    f"ports={args.ports} rate={args.rate}")


if __name__ == "__main__":
    main()
