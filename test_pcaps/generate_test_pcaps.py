"""
Generate test pcaps for every rule of the PCAP Anomaly Analyzer.

Usage:  python generate_test_pcaps.py [output_dir]
Needs:  pip install scapy
Each file is named <RULE_ID>_<short_name>.pcap and is built to trip that rule.
ALL_RULES.pcap contains every scenario (separate IP ranges, staggered in time).
"""
import os
import random
import sys

from scapy.all import (
    Ether, IP, TCP, UDP, ICMP, Raw, BOOTP, DHCP, DNS, DNSQR, DNSRR,
    PcapWriter,
)
from scapy.layers.tls.all import TLS, TLSClientHello

random.seed(7)
BASE_T = 1765440000.0  # 2025-12-11 08:00 UTC

MAC_CLIENT = "00:11:22:33:44:01"
MAC_SERVER = "00:11:22:33:44:02"


def mac_for(ip):
    """Stable fake MAC derived from the IP address."""
    parts = [int(x) for x in ip.split(".")]
    return "02:00:%02x:%02x:%02x:%02x" % tuple(parts)


def eth(src_ip, dst_ip):
    return Ether(src=mac_for(src_ip), dst=mac_for(dst_ip))


# ---------------------------------------------------------------------------
# TCP session helper (keeps seq/ack numbers coherent so tshark is happy)
# ---------------------------------------------------------------------------
class TcpSession:
    def __init__(self, cip, sip, cport, sport, t):
        self.cip, self.sip, self.cport, self.sport = cip, sip, cport, sport
        self.cseq = random.randint(1000, 10**9)
        self.sseq = random.randint(1000, 10**9)
        self.t = t
        self.pkts = []

    def _add(self, p, dt=0.001):
        p.time = self.t
        self.t += dt
        self.pkts.append(p)
        return p

    def c(self, flags, payload=b"", dt=0.001):
        p = eth(self.cip, self.sip) / IP(src=self.cip, dst=self.sip) / TCP(
            sport=self.cport, dport=self.sport, flags=flags,
            seq=self.cseq, ack=self.sseq if "A" in flags else 0)
        if payload:
            p = p / Raw(payload)
        self.cseq += len(payload) + (1 if ("S" in flags or "F" in flags) else 0)
        return self._add(p, dt)

    def s(self, flags, payload=b"", dt=0.001):
        p = eth(self.sip, self.cip) / IP(src=self.sip, dst=self.cip) / TCP(
            sport=self.sport, dport=self.cport, flags=flags,
            seq=self.sseq, ack=self.cseq if "A" in flags else 0)
        if payload:
            p = p / Raw(payload)
        self.sseq += len(payload) + (1 if ("S" in flags or "F" in flags) else 0)
        return self._add(p, dt)

    def handshake(self):
        self.c("S"); self.s("SA"); self.c("A")

    def close(self):
        self.c("FA"); self.s("FA"); self.c("A")


def http_exchange(cip, sip, cport, sport, t, ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64)", path="/"):
    s = TcpSession(cip, sip, cport, sport, t)
    s.handshake()
    req = (f"GET {path} HTTP/1.1\r\nHost: {sip}\r\nUser-Agent: {ua}\r\n"
           f"Accept: */*\r\n\r\n").encode()
    s.c("PA", req)
    body = b"<html><body>ok</body></html>"
    resp = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n\r\n" + body)
    s.s("PA", resp)
    s.c("A")
    s.close()
    return s.pkts


def tls_hello_exchange(cip, sip, cport, sport, t):
    s = TcpSession(cip, sip, cport, sport, t)
    s.handshake()
    hello = bytes(TLS(msg=[TLSClientHello(gmt_unix_time=int(t))]))
    s.c("PA", hello)
    s.s("A")
    s.c("RA")
    return s.pkts


def ssh_exchange(cip, sip, cport, sport, t):
    s = TcpSession(cip, sip, cport, sport, t)
    s.handshake()
    s.s("PA", b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
    s.c("PA", b"SSH-2.0-libssh_0.9.6\r\n")
    s.s("A")
    s.close()
    return s.pkts


def ftp_control(cip, sip, cport, sport, t):
    s = TcpSession(cip, sip, cport, sport, t)
    s.handshake()
    s.s("PA", b"220 (vsFTPd 3.0.5)\r\n")
    s.c("PA", b"USER alice\r\n")
    s.s("PA", b"331 Please specify the password.\r\n")
    s.c("PA", b"PASS secret\r\n")
    s.s("PA", b"230 Login successful.\r\n")
    s.c("PA", b"RETR backup.tar\r\n")
    s.s("PA", b"150 Opening BINARY mode data connection.\r\n")
    s.close()
    return s.pkts


def dns_query(cip, sip, cport, sport, t, name="example.com", qid=1):
    q = eth(cip, sip) / IP(src=cip, dst=sip) / UDP(sport=cport, dport=sport) / DNS(
        id=qid, rd=1, qd=DNSQR(qname=name))
    q.time = t
    r = eth(sip, cip) / IP(src=sip, dst=cip) / UDP(sport=sport, dport=cport) / DNS(
        id=qid, qr=1, aa=0, rd=1, ra=1, qd=DNSQR(qname=name),
        an=DNSRR(rrname=name, ttl=300, rdata="93.184.216.34"))
    r.time = t + 0.01
    return [q, r]


def dhcp_pkt(src_mac, src_ip, dst_ip, sport, dport, msg_type, xid, t,
             yiaddr="0.0.0.0", client_mac=None, server_id=None):
    client_mac = client_mac or src_mac
    opts = [("message-type", msg_type)]
    if server_id:
        opts.append(("server_id", server_id))
    opts.append("end")
    p = (Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")
         / IP(src=src_ip, dst=dst_ip)
         / UDP(sport=sport, dport=dport)
         / BOOTP(op=1 if msg_type in ("discover", "request") else 2,
                 chaddr=bytes.fromhex(client_mac.replace(":", "")) + b"\x00" * 10,
                 xid=xid, yiaddr=yiaddr)
         / DHCP(options=opts))
    p.time = t
    return p


# ---------------------------------------------------------------------------
# Scenarios: each returns (list_of_packets, extra_wirelen_map or None)
# t0 = start time, net = third octet used to keep scenarios apart
# ---------------------------------------------------------------------------
def tcp001_incomplete_handshake(t0, net):
    pk = []
    c, s = f"10.{net}.0.10", f"10.{net}.0.20"
    # stream 1: SYN with no reply, stream 2: SYN, SYN-ACK, no final ACK
    a = TcpSession(c, s, 40001, 8081, t0); a.c("S"); a.c("S", dt=1.0)
    a.cseq -= 1  # retransmission keeps same seq
    b = TcpSession(c, s, 40002, 8081, t0 + 3); b.c("S"); b.s("SA")
    pk += a.pkts + b.pkts
    return pk


def tcp002_null_scan(t0, net):
    pk = []
    c, s = f"10.{net}.0.10", f"10.{net}.0.20"
    for i, port in enumerate([21, 22, 23, 25, 80, 110, 139, 443, 445, 3389]):
        p = eth(c, s) / IP(src=c, dst=s) / TCP(sport=51000, dport=port, flags=0, seq=1000)
        p.time = t0 + i * 0.05
        pk.append(p)
        if port in (22, 80):  # closed ports answer RST, open ports stay silent
            continue
        r = eth(s, c) / IP(src=s, dst=c) / TCP(sport=port, dport=51000, flags="RA", seq=0, ack=1000)
        r.time = p.time + 0.001
        pk.append(r)
    return pk


def _flag_scan(t0, net, flags):
    pk = []
    c, s = f"10.{net}.0.10", f"10.{net}.0.20"
    for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 443, 3306, 8080]):
        p = eth(c, s) / IP(src=c, dst=s) / TCP(sport=52000 + i, dport=port, flags=flags, seq=2000)
        p.time = t0 + i * 0.05
        pk.append(p)
        if port in (22, 80):
            continue
        r = eth(s, c) / IP(src=s, dst=c) / TCP(sport=port, dport=52000 + i, flags="RA", seq=0, ack=2001)
        r.time = p.time + 0.001
        pk.append(r)
    return pk


def tcp003_fin_scan(t0, net):
    return _flag_scan(t0, net, "F")


def tcp004_xmas_scan(t0, net):
    return _flag_scan(t0, net, "FPU")


def udp001_oversized(t0, net):
    c, s = f"10.{net}.0.10", f"10.{net}.0.20"
    pk = []
    for i, size in enumerate([200, 6000, 300, 8000]):
        p = eth(c, s) / IP(src=c, dst=s) / UDP(sport=47000, dport=47001) / Raw(b"\xab" * size)
        p.time = t0 + i * 0.2
        pk.append(p)
    return pk


def udp002_flood(t0, net):
    c, s = f"10.{net}.0.10", f"10.{net}.0.20"
    pk = []
    for i in range(700):  # 700 packets in ~3.5 s  (> 500 / 10 s)
        p = eth(c, s) / IP(src=c, dst=s) / UDP(sport=random.randint(20000, 60000), dport=47777) / Raw(b"\x00" * 64)
        p.time = t0 + i * 0.005
        pk.append(p)
    return pk


def udp003_port_scan(t0, net):
    c, s = f"10.{net}.0.10", f"10.{net}.0.20"
    pk = []
    ports = list(range(1100, 1140))  # 40 ports (> 20)
    for i, port in enumerate(ports):
        p = eth(c, s) / IP(src=c, dst=s) / UDP(sport=55555, dport=port) / Raw(b"")
        p.time = t0 + i * 0.05
        pk.append(p)
        # closed port -> ICMP port unreachable (makes it realistic)
        r = eth(s, c) / IP(src=s, dst=c) / ICMP(type=3, code=3) / bytes(p[IP])[:28]
        r.time = p.time + 0.001
        pk.append(r)
    return pk


def icmp001_oversized(t0, net):
    c, s = f"10.{net}.0.10", f"10.{net}.0.20"
    pk = []
    for i, size in enumerate([56, 1400, 56]):
        p = eth(c, s) / IP(src=c, dst=s) / ICMP(type=8, id=1, seq=i) / Raw(b"A" * size)
        p.time = t0 + i
        r = eth(s, c) / IP(src=s, dst=c) / ICMP(type=0, id=1, seq=i) / Raw(b"A" * size)
        r.time = t0 + i + 0.002
        pk += [p, r]
    return pk


def icmp002_echo_flood(t0, net):
    c, s = f"10.{net}.0.10", f"10.{net}.0.20"
    pk = []
    for i in range(150):  # 150 echo requests in 3 s (> 100 / 10 s)
        p = eth(c, s) / IP(src=c, dst=s) / ICMP(type=8, id=0x77, seq=i) / Raw(b"x" * 32)
        p.time = t0 + i * 0.02
        pk.append(p)
    return pk


def icmp003_ping_sweep(t0, net):
    c = f"10.{net}.0.10"
    pk = []
    for i in range(1, 31):  # 30 hosts in 3 s (> 20 / 10 s)
        d = f"10.{net}.1.{i}"
        p = eth(c, d) / IP(src=c, dst=d) / ICMP(type=8, id=0x99, seq=i) / Raw(b"p" * 32)
        p.time = t0 + i * 0.1
        pk.append(p)
        if i % 5 == 0:  # a few hosts are alive
            r = eth(d, c) / IP(src=d, dst=c) / ICMP(type=0, id=0x99, seq=i) / Raw(b"p" * 32)
            r.time = p.time + 0.002
            pk.append(r)
    return pk


def dns001_oversized(t0, net):
    c, s = f"10.{net}.0.10", f"10.{net}.0.53"
    name = "big.example.com"
    q = eth(c, s) / IP(src=c, dst=s) / UDP(sport=33333, dport=53) / DNS(id=7, rd=1, qd=DNSQR(qname=name, qtype="TXT"))
    q.time = t0
    txts = [b"A" * 250 for _ in range(20)]  # ~5 KB answer (> 4096)
    r = eth(s, c) / IP(src=s, dst=c) / UDP(sport=53, dport=33333) / DNS(
        id=7, qr=1, rd=1, ra=1, qd=DNSQR(qname=name, qtype="TXT"),
        an=DNSRR(rrname=name, type="TXT", ttl=60, rdata=txts))
    r.time = t0 + 0.02
    return [q, r]


def dns002_non_default_port(t0, net):
    # DNS spoken on UDP/5353 (not 53) – tshark decodes it as mDNS -> 'dns'
    c, s = f"10.{net}.0.10", f"10.{net}.0.20"
    pk = []
    for i in range(3):
        pk += dns_query(c, s, 40000 + i, 5353, t0 + i, name=f"host{i}.local", qid=100 + i)
    return pk


def dns003_high_rate(t0, net):
    c, s = f"10.{net}.0.10", f"10.{net}.0.53"
    pk = []
    for i in range(80):  # 80 queries + 80 answers = 160 DNS packets in 4 s (> 100 / 10 s)
        name = "%08x.tunnel.example.net" % random.getrandbits(32)
        pk += dns_query(c, s, 20000 + i, 53, t0 + i * 0.05, name=name, qid=i)
    return pk


def dhcp001_non_default_port(t0, net):
    # rogue relay speaking BOOTP/DHCP on 67 -> 4011 (PXE proxy port): one side non-default
    # tshark decodes 4011 as DHCP; the rule fires only when NEITHER port is 67/68,
    # so we use 4011 <-> 4011
    c, s = f"10.{net}.0.10", f"10.{net}.0.20"
    pk = []
    for i in range(2):
        pk.append(dhcp_pkt(mac_for(c), c, s, 4011, 4011, "request", 0x5000 + i, t0 + i,
                           client_mac=mac_for(c)))
    return pk


def dhcp002_multiple_servers(t0, net):
    pk = []
    client = "aa:bb:cc:00:%02x:01" % net
    xid = 0x1234 + net
    pk.append(dhcp_pkt(client, "0.0.0.0", "255.255.255.255", 68, 67, "discover", xid, t0))
    # legit server and rogue server both answer with an OFFER
    pk.append(dhcp_pkt("aa:bb:cc:00:%02x:a1" % net, f"10.{net}.0.1", "255.255.255.255", 67, 68,
                       "offer", xid, t0 + 0.05, yiaddr=f"10.{net}.0.100", client_mac=client,
                       server_id=f"10.{net}.0.1"))
    pk.append(dhcp_pkt("de:ad:be:ef:%02x:66" % net, f"10.{net}.0.66", "255.255.255.255", 67, 68,
                       "offer", xid, t0 + 0.06, yiaddr=f"10.{net}.0.200", client_mac=client,
                       server_id=f"10.{net}.0.66"))
    return pk


def dhcp003_starvation(t0, net):
    pk = []
    for i in range(30):  # 30 DISCOVERs in 3 s with spoofed MACs (> 10 / 10 s)
        mac = "02:%02x:%02x:%02x:%02x:%02x" % (net, random.randint(0, 255), random.randint(0, 255),
                                              random.randint(0, 255), i)
        pk.append(dhcp_pkt(mac, "0.0.0.0", "255.255.255.255", 68, 67, "discover",
                           random.getrandbits(32), t0 + i * 0.1))
    return pk


def http001_non_default_port(t0, net):
    return http_exchange(f"10.{net}.0.10", f"10.{net}.0.80", 41000, 8080, t0)


def http002_request_flood(t0, net):
    pk = []
    c, s = f"10.{net}.0.10", f"10.{net}.0.80"
    for i in range(130):  # 130 requests in ~6.5 s (> 100 / 10 s)
        pk += http_exchange(c, s, 30000 + i, 80, t0 + i * 0.05, path=f"/index.php?id={i}")
    return pk


def http003_suspicious_ua(t0, net):
    pk = []
    c, s = f"10.{net}.0.10", f"10.{net}.0.80"
    uas = ["sqlmap/1.7.2#stable (https://sqlmap.org)",
           "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)",
           "curl/8.4.0",
           "python-requests/2.31.0"]
    for i, ua in enumerate(uas):
        pk += http_exchange(c, s, 42000 + i, 80, t0 + i * 0.5, ua=ua, path=f"/login?u={i}")
    return pk


def https001_non_default_port(t0, net):
    return tls_hello_exchange(f"10.{net}.0.10", f"10.{net}.0.43", 43000, 8443, t0)


def https002_tls_flood(t0, net):
    pk = []
    c, s = f"10.{net}.0.10", f"10.{net}.0.43"
    for i in range(70):  # 70 Client Hellos in 3.5 s (> 50 / 10 s)
        pk += tls_hello_exchange(c, s, 31000 + i, 443, t0 + i * 0.05)
    return pk


def ftp001_non_default_port(t0, net):
    return ftp_control(f"10.{net}.0.10", f"10.{net}.0.21", 44000, 2121, t0)


def _ftp_big(t0, net, n_chunks):
    """
    Control channel on 21 + active-mode data channel from port 20.
    The data packets are stored truncated (snaplen) but keep their real
    on-the-wire length, so frame.len adds up to > 500 MB / > 1 GB while the
    pcap file itself stays small.
    """
    c, s = f"10.{net}.0.10", f"10.{net}.0.21"
    pk = ftp_control(c, s, 45000, 21, t0)
    wire = {}
    d = TcpSession(s, c, 20, 45001, pk[-1].time + 0.01)
    d.handshake()
    seg = 65000
    for i in range(n_chunks):
        p = d.c("PA", b"\x00" * 64, dt=0.0005)
        d.cseq += seg - 64  # account for the bytes that were "on the wire"
        wire[id(p)] = 54 + seg + 0  # eth+ip+tcp headers + payload
    d.close()
    pk += d.pkts
    return pk, wire


def ftp002_large_transfer_medium(t0, net):
    return _ftp_big(t0, net, 8500)    # ~553 MB  -> Medium


def ftp002_large_transfer_high(t0, net):
    return _ftp_big(t0, net, 17000)   # ~1.1 GB  -> High


def ssh001_non_default_port(t0, net):
    return ssh_exchange(f"10.{net}.0.10", f"10.{net}.0.22", 46000, 2222, t0)


def ssh002_bruteforce(t0, net):
    pk = []
    c, s = f"10.{net}.0.66", f"10.{net}.0.22"
    for i in range(20):  # 20 SSH connections in 30 s (> 10 / 60 s)
        pk += ssh_exchange(c, s, 33000 + i, 22, t0 + i * 1.5)
    return pk


SCENARIOS = [
    ("TCP-001", "incomplete_handshake", tcp001_incomplete_handshake),
    ("TCP-002", "null_scan", tcp002_null_scan),
    ("TCP-003", "fin_scan", tcp003_fin_scan),
    ("TCP-004", "xmas_scan", tcp004_xmas_scan),
    ("UDP-001", "oversized_udp", udp001_oversized),
    ("UDP-002", "udp_flood", udp002_flood),
    ("UDP-003", "udp_port_scan", udp003_port_scan),
    ("ICMP-001", "oversized_icmp", icmp001_oversized),
    ("ICMP-002", "icmp_echo_flood", icmp002_echo_flood),
    ("ICMP-003", "icmp_ping_sweep", icmp003_ping_sweep),
    ("DNS-001", "oversized_dns", dns001_oversized),
    ("DNS-002", "dns_non_default_port", dns002_non_default_port),
    ("DNS-003", "dns_high_query_rate", dns003_high_rate),
    ("DHCP-001", "dhcp_non_default_port", dhcp001_non_default_port),
    ("DHCP-002", "multiple_dhcp_servers", dhcp002_multiple_servers),
    ("DHCP-003", "dhcp_starvation", dhcp003_starvation),
    ("HTTP-001", "http_non_default_port", http001_non_default_port),
    ("HTTP-002", "http_request_flood", http002_request_flood),
    ("HTTP-003", "http_suspicious_user_agent", http003_suspicious_ua),
    ("HTTPS-001", "https_non_default_port", https001_non_default_port),
    ("HTTPS-002", "tls_connection_flood", https002_tls_flood),
    ("FTP-001", "ftp_non_default_port", ftp001_non_default_port),
    ("FTP-002", "ftp_large_transfer_500MB", ftp002_large_transfer_medium),
    ("FTP-002", "ftp_large_transfer_1GB", ftp002_large_transfer_high),
    ("SSH-001", "ssh_non_default_port", ssh001_non_default_port),
    ("SSH-002", "ssh_bruteforce", ssh002_bruteforce),
]


def write_pcap(path, pkts, wire=None):
    pkts = sorted(pkts, key=lambda p: float(p.time))
    w = PcapWriter(path, linktype=1, sync=False, snaplen=262144)
    for p in pkts:
        if wire and id(p) in wire:
            p.wirelen = wire[id(p)]
        w.write(p)
    w.close()


def build(name_fn, t0, net):
    res = name_fn(t0, net)
    if isinstance(res, tuple):
        return res
    return res, None


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "test_pcaps"
    os.makedirs(out, exist_ok=True)

    all_pkts, all_wire = [], {}
    for idx, (rule, short, fn) in enumerate(SCENARIOS):
        net = 10 + idx
        # individual file
        pk, wire = build(fn, BASE_T, net)
        fname = f"{rule}_{short}.pcap"
        write_pcap(os.path.join(out, fname), pk, wire)
        print("wrote", fname, len(pk), "packets")

        # combined file: skip the 1 GB FTP variant (500 MB one already covers FTP-002)
        if short == "ftp_large_transfer_1GB":
            continue
        pk2, wire2 = build(fn, BASE_T + idx * 60, net)  # one minute apart
        all_pkts += pk2
        if wire2:
            all_wire.update(wire2)

    write_pcap(os.path.join(out, "ALL_RULES.pcap"), all_pkts, all_wire)
    print("wrote ALL_RULES.pcap", len(all_pkts), "packets")


if __name__ == "__main__":
    main()
