"""
Streaming flow feature extractor built on Scapy.

Packets are fed ONE AT A TIME, so the exact same code is used:
  - offline : PCAP file  -> rows of the CSV dataset   (see build_dataset.py)
  - online  : Scapy sniff() on the victim -> model    (real-time IDS)

A flow = all packets with the same (IP A, IP B, port A, port B, protocol), both
directions. The "source" of a flow is the host that sent its first packet.

A flow is closed (and one feature row is emitted) when:
  - a TCP RST is seen, or both sides sent FIN           (end_reason "rst"/"fin")
  - no packet for IDLE_TIMEOUT seconds                   (end_reason "idle")
  - it has lasted ACTIVE_TIMEOUT seconds; the rest of a long
    connection continues in a new flow                   (end_reason "active")

Each row also gets host-context features: what the same source did during the
last HOST_WINDOW seconds (needed to tell a port scan from a SYN flood).
See docs/classes_features.md for the meaning of every feature.
"""
from collections import Counter, deque
import math

from scapy.layers.inet import IP, TCP, UDP, ICMP

IDLE_TIMEOUT = 2.0     # s without packets -> flow closed
ACTIVE_TIMEOUT = 5.0   # s max per flow row -> long attacks detected within 5 s
HOST_WINDOW = 5.0      # s of history per source IP for host-context features
TOMBSTONE = 1.0        # s a closed TCP flow ignores trailing packets (last ACK...)
SWEEP_EVERY = 0.5      # s between two idle/active timeout checks
MIN_DURATION = 0.01    # s, avoids dividing by 0 for single-packet flows

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ")

# Columns that identify the flow: kept in the CSV for labeling and splitting,
# NEVER given to the model.
META_COLUMNS = [
    "flow_start", "flow_end", "src_ip", "dst_ip",
    "src_port", "dst_port", "end_reason",
]

# Columns given to the model (order matters: same order offline and online).
FEATURE_COLUMNS = [
    # flow features
    "protocol", "dst_port_well_known", "duration",
    "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes",
    "pkt_len_min", "pkt_len_max", "pkt_len_mean", "pkt_len_std",
    "iat_mean", "iat_std", "iat_max",
    "pkts_per_sec", "bytes_per_sec",
    "syn_cnt", "synack_cnt", "ack_cnt", "fin_cnt", "rst_cnt", "psh_cnt", "urg_cnt",
    "first_flags", "handshake_complete", "payload_bytes", "http_requests",
    # host-context features (same source IP, last HOST_WINDOW seconds)
    "src_flow_count", "src_distinct_dst_ports", "src_distinct_dst_ips",
    "src_same_port_ratio", "src_half_open_ratio", "src_rst_ratio",
    "src_http_req_rate", "src_pkts_per_sec",
]


class _RunningStats:
    """Count / mean / std / min / max without storing every value."""
    __slots__ = ("n", "total", "total_sq", "min", "max")

    def __init__(self):
        self.n = 0
        self.total = 0.0
        self.total_sq = 0.0
        self.min = 0.0
        self.max = 0.0

    def add(self, x):
        if self.n == 0:
            self.min = self.max = x
        else:
            self.min = min(self.min, x)
            self.max = max(self.max, x)
        self.n += 1
        self.total += x
        self.total_sq += x * x

    def mean(self):
        return self.total / self.n if self.n else 0.0

    def std(self):
        if self.n < 2:
            return 0.0
        var = self.total_sq / self.n - self.mean() ** 2
        return math.sqrt(var) if var > 0 else 0.0


class _Flow:
    def __init__(self, ts, proto, src, sport, dst, dport, handshake_done=False):
        self.start = ts
        self.last = ts
        self.proto = proto
        self.src, self.sport = src, sport      # initiator
        self.dst, self.dport = dst, dport      # responder
        self.fwd_pkts = self.bwd_pkts = 0
        self.fwd_bytes = self.bwd_bytes = 0
        self.lengths = _RunningStats()
        self.iats = _RunningStats()
        self.syn = self.synack = self.ack = self.fin = self.rst = self.psh = self.urg = 0
        self.first_flags = None
        self.fin_fwd = self.fin_bwd = False
        self.rst_from_dst = False
        # handshake: SYN (src) -> SYN-ACK (dst) -> ACK (src)
        self.hs_syn = self.hs_synack = False
        self.handshake_complete = handshake_done   # True for the continuation of a long connection
        self.payload_bytes = 0
        self.http_requests = 0

    def half_open(self):
        return self.proto == 6 and not self.handshake_complete and (self.hs_syn or self.syn > 0)


class _HostHistory:
    """Sliding window of what one source IP did recently. All counters are O(1)."""

    def __init__(self):
        self.starts = deque()          # (t, dst_ip, dst_port) of flows started
        self.dst_ports = Counter()
        self.dst_ips = Counter()
        self.ends = deque()            # (t, half_open, rst_from_dst) of flows closed
        self.half_open_sum = 0
        self.rst_sum = 0
        self.pkts = deque()            # t of every packet sent by this IP
        self.http = deque()            # t of every HTTP request sent by this IP

    def prune(self, now, window):
        limit = now - window
        while self.starts and self.starts[0][0] < limit:
            _, ip, port = self.starts.popleft()
            self.dst_ips[ip] -= 1
            if not self.dst_ips[ip]:
                del self.dst_ips[ip]
            self.dst_ports[port] -= 1
            if not self.dst_ports[port]:
                del self.dst_ports[port]
        while self.ends and self.ends[0][0] < limit:
            _, h, r = self.ends.popleft()
            self.half_open_sum -= h
            self.rst_sum -= r
        while self.pkts and self.pkts[0] < limit:
            self.pkts.popleft()
        while self.http and self.http[0] < limit:
            self.http.popleft()

    def empty(self):
        return not (self.starts or self.ends or self.pkts or self.http)


def _is_reply(proto, sport, dport, flags):
    """True if a packet opening a new flow is in fact a server -> client answer."""
    if proto == 6 and flags & SYN:
        return bool(flags & ACK)                 # SYN-ACK = answer, plain SYN = opening
    if proto in (6, 17):
        return 0 < sport < 1024 <= dport         # from a service port to a client port
    return False


def _parse(pkt):
    """Scapy packet -> plain tuple, or None if it is not IPv4 TCP/UDP/ICMP."""
    if IP not in pkt:
        return None
    ip = pkt[IP]
    ts = float(pkt.time)
    length = int(ip.len) if ip.len else len(ip)
    if TCP in pkt:
        tcp = pkt[TCP]
        payload_len = max(length - ip.ihl * 4 - tcp.dataofs * 4, 0)
        head = bytes(tcp.payload)[:8] if payload_len else b""
        return ts, ip.src, ip.dst, 6, tcp.sport, tcp.dport, int(tcp.flags), length, payload_len, head
    if UDP in pkt:
        udp = pkt[UDP]
        return ts, ip.src, ip.dst, 17, udp.sport, udp.dport, 0, length, max(udp.len - 8, 0), b""
    if ICMP in pkt:
        return ts, ip.src, ip.dst, 1, 0, 0, 0, length, max(length - ip.ihl * 4 - 8, 0), b""
    return None


class FlowExtractor:
    """
    Usage (offline and online are identical):
        ex = FlowExtractor()
        for pkt in packets:              # PcapReader(...) or sniff(prn=...)
            for row in ex.process(pkt):  # 0..n finished flows
                ...
        for row in ex.flush_all():       # end of file / shutdown
            ...
    Live: call ex.flush(time.time()) every second so idle flows are emitted
    even when no packet arrives.
    Each row is a dict with META_COLUMNS + FEATURE_COLUMNS.
    """

    def __init__(self, idle_timeout=IDLE_TIMEOUT, active_timeout=ACTIVE_TIMEOUT,
                 host_window=HOST_WINDOW):
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.host_window = host_window
        self.flows = {}          # key -> _Flow
        self.closed = {}         # key -> time closed (tombstones)
        self.continued = {}      # key -> (src, sport, dst, dport) of a flow cut by active timeout
        self.hosts = {}          # src ip -> _HostHistory
        self.now = 0.0
        self._last_sweep = None

    # ------------------------------------------------------------------ input
    def process(self, pkt):
        parsed = _parse(pkt)
        if parsed is None:
            return []
        return self.process_fields(*parsed)

    def process_fields(self, ts, src, dst, proto, sport, dport, flags, length, payload_len, head):
        self.now = max(self.now, ts)
        out = []
        if self._last_sweep is None:
            self._last_sweep = ts
        elif ts - self._last_sweep >= SWEEP_EVERY:
            out.extend(self.flush(ts))

        a, b = (src, sport), (dst, dport)
        key = (proto, a, b) if a <= b else (proto, b, a)

        flow = self.flows.get(key)
        if flow is None:
            closed_at = self.closed.get(key)
            if closed_at is not None:
                if proto == 6 and ts - closed_at < TOMBSTONE and not (flags & SYN):
                    return out           # trailing packet of a finished connection
                del self.closed[key]
            cont = self.continued.pop(key, None)
            if cont:
                flow = _Flow(ts, proto, cont[0], cont[1], cont[2], cont[3], handshake_done=True)
            elif _is_reply(proto, sport, dport, flags):
                # first packet seen is the SERVER's answer (e.g. a retransmitted SYN-ACK after
                # the original flow timed out): the client stays the source of the flow
                flow = _Flow(ts, proto, dst, dport, src, sport)
            else:
                flow = _Flow(ts, proto, src, sport, dst, dport)
            self.flows[key] = flow
            host = self._host(flow.src)
            host.starts.append((ts, flow.dst, flow.dport))
            host.dst_ips[flow.dst] += 1
            host.dst_ports[flow.dport] += 1

        self._update(flow, ts, src, flags, length, payload_len, head)

        if proto == 6 and (flow.rst or (flow.fin_fwd and flow.fin_bwd)):
            out.append(self._close(key, "rst" if flow.rst else "fin"))
        elif ts - flow.start >= self.active_timeout:
            out.append(self._close(key, "active"))
        return out

    def flush(self, now=None):
        """Emit flows that hit the idle or active timeout. Call every ~1 s when live."""
        now = self.now if now is None else max(now, self.now)
        self.now = now
        self._last_sweep = now
        out = []
        for key, flow in list(self.flows.items()):
            if now - flow.last >= self.idle_timeout:
                out.append(self._close(key, "idle"))
            elif now - flow.start >= self.active_timeout:
                out.append(self._close(key, "active"))
        for key, t in list(self.closed.items()):
            if now - t >= TOMBSTONE:
                del self.closed[key]
        active_sources = {f.src for f in self.flows.values()}
        for ip, host in list(self.hosts.items()):
            host.prune(now, self.host_window)
            if host.empty() and ip not in active_sources:
                del self.hosts[ip]
        return out

    def flush_all(self):
        """Emit every flow still open (end of a PCAP file)."""
        out = [self._close(key, "eof") for key in list(self.flows)]
        self.continued.clear()
        return out

    # --------------------------------------------------------------- internals
    def _host(self, ip):
        host = self.hosts.get(ip)
        if host is None:
            host = self.hosts[ip] = _HostHistory()
        return host

    def _update(self, flow, ts, sender, flags, length, payload_len, head):
        forward = sender == flow.src
        if flow.fwd_pkts + flow.bwd_pkts:
            flow.iats.add(ts - flow.last)
        flow.last = ts
        flow.lengths.add(length)
        if forward:
            flow.fwd_pkts += 1
            flow.fwd_bytes += length
            self._host(sender).pkts.append(ts)
        else:
            flow.bwd_pkts += 1
            flow.bwd_bytes += length
        flow.payload_bytes += payload_len

        if flow.proto != 6:
            return
        if flow.first_flags is None:
            flow.first_flags = flags
        if flags & SYN and flags & ACK:
            flow.synack += 1
        elif flags & SYN:
            flow.syn += 1
        if flags & ACK:
            flow.ack += 1
        if flags & FIN:
            flow.fin += 1
            if forward:
                flow.fin_fwd = True
            else:
                flow.fin_bwd = True
        if flags & RST:
            flow.rst += 1
            if not forward:
                flow.rst_from_dst = True
        if flags & PSH:
            flow.psh += 1
        if flags & URG:
            flow.urg += 1

        # 3-way handshake
        if not flow.handshake_complete:
            if forward and flags & SYN and not flags & ACK:
                flow.hs_syn = True
            elif not forward and flags & SYN and flags & ACK and flow.hs_syn:
                flow.hs_synack = True
            elif forward and flags & ACK and not flags & SYN and flow.hs_synack:
                flow.handshake_complete = True

        if forward and head.startswith(HTTP_METHODS):
            flow.http_requests += 1
            self._host(sender).http.append(ts)

    def _close(self, key, reason):
        flow = self.flows.pop(key)
        if reason in ("rst", "fin"):
            self.closed[key] = flow.last
        elif reason == "active":
            self.continued[key] = (flow.src, flow.sport, flow.dst, flow.dport)

        half_open = int(flow.half_open())
        rst = int(flow.rst_from_dst)
        host = self._host(flow.src)
        host.ends.append((flow.last, half_open, rst))
        host.half_open_sum += half_open
        host.rst_sum += rst
        host.prune(self.now, self.host_window)
        return self._row(flow, reason, host)

    def _row(self, f, reason, host):
        duration = f.last - f.start
        dur = max(duration, MIN_DURATION)
        total_pkts = f.fwd_pkts + f.bwd_pkts
        total_bytes = f.fwd_bytes + f.bwd_bytes
        n_starts = len(host.starts)
        n_ends = len(host.ends)
        return {
            # meta
            "flow_start": f.start,
            "flow_end": f.last,
            "src_ip": f.src,
            "dst_ip": f.dst,
            "src_port": f.sport,
            "dst_port": f.dport,
            "end_reason": reason,
            # flow features
            "protocol": f.proto,
            "dst_port_well_known": int(0 < f.dport < 1024),
            "duration": duration,
            "fwd_pkts": f.fwd_pkts,
            "bwd_pkts": f.bwd_pkts,
            "fwd_bytes": f.fwd_bytes,
            "bwd_bytes": f.bwd_bytes,
            "pkt_len_min": f.lengths.min,
            "pkt_len_max": f.lengths.max,
            "pkt_len_mean": f.lengths.mean(),
            "pkt_len_std": f.lengths.std(),
            "iat_mean": f.iats.mean(),
            "iat_std": f.iats.std(),
            "iat_max": f.iats.max,
            "pkts_per_sec": total_pkts / dur,
            "bytes_per_sec": total_bytes / dur,
            "syn_cnt": f.syn,
            "synack_cnt": f.synack,
            "ack_cnt": f.ack,
            "fin_cnt": f.fin,
            "rst_cnt": f.rst,
            "psh_cnt": f.psh,
            "urg_cnt": f.urg,
            "first_flags": f.first_flags or 0,
            "handshake_complete": int(f.handshake_complete),
            "payload_bytes": f.payload_bytes,
            "http_requests": f.http_requests,
            # host-context features
            "src_flow_count": n_starts,
            "src_distinct_dst_ports": len(host.dst_ports),
            "src_distinct_dst_ips": len(host.dst_ips),
            "src_same_port_ratio": (max(host.dst_ports.values()) / n_starts) if n_starts else 0.0,
            "src_half_open_ratio": host.half_open_sum / n_ends if n_ends else 0.0,
            "src_rst_ratio": host.rst_sum / n_ends if n_ends else 0.0,
            "src_http_req_rate": len(host.http) / self.host_window,
            "src_pkts_per_sec": len(host.pkts) / self.host_window,
        }
