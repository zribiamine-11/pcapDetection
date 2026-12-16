"""
Dashboard API, served by the running IDS itself (python standard library only).

Started by `live_ids --api`: it runs in a thread of the IDS process, so it reads
the live counters directly and can unblock an IP with the IDS's root rights.

    GET  /api/status              counters, model, IPS settings
    GET  /api/timeline?seconds=N  flows per second and per class, last N seconds
    GET  /api/alerts?limit=&label=&after_id=   alert history (SQLite) + totals
    GET  /api/blocked             IPs blocked right now, with the time left
    POST /api/unblock  {"ip": ...} release an IP before its ttl
    anything else                 the built React dashboard (react_frontend/dist)

It listens on the lab interface only by default: the unblock action has no login.
"""
import ipaddress
import json
import mimetypes
import os
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_STATIC = os.path.join(ROOT, "react_frontend", "dist")
MAX_TIMELINE = 3600
MAX_ALERTS = 1000


class DashboardAPI:
    def __init__(self, ids, db_path, settings, static_dir=DEFAULT_STATIC):
        self.ids = ids
        self.db_path = db_path
        self.settings = settings            # shown on the dashboard (model, iface, threshold, ...)
        self.static_dir = os.path.realpath(static_dir)

    # ------------------------------------------------------------ data
    def status(self):
        s = self.ids.summary()
        blocker = self.ids.blocker
        return {
            **self.settings,
            "now": time.time(),
            "started": self.ids.started,
            "packets": s["packets"],
            "flows": s["flows"],
            "flows_total": sum(s["flows"].values()),
            "alerts_session": s["alerts"],
            "classes": self.ids.classes,
            "ips_enabled": blocker is not None,
            "blocked_now": len(blocker.blocked) if blocker else 0,
            "ttl": blocker.ttl if blocker else None,
            "capture_restarts": getattr(self.ids, "capture_restarts", 0),
        }

    def timeline(self, seconds):
        seconds = max(10, min(int(seconds), MAX_TIMELINE))
        now = int(time.time())
        start = now - seconds + 1
        counts = dict(self.ids.timeline_since(start))
        return {"start": start, "end": now, "classes": self.ids.classes,
                "points": [{"t": sec, **counts.get(sec, {})} for sec in range(start, now + 1)]}

    def alerts(self, limit=200, label=None, after_id=0):
        limit = max(1, min(int(limit), MAX_ALERTS))
        if not os.path.exists(self.db_path):
            return {"alerts": [], "totals": {}, "actions": {}, "total": 0}
        db = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)
        db.row_factory = sqlite3.Row
        try:
            where, args = "WHERE id > ?", [int(after_id)]
            if label:
                where += " AND label = ?"
                args.append(label)
            rows = db.execute(f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?", [*args, limit])
            alerts = [dict(r) for r in rows]
            totals = dict(db.execute("SELECT label, COUNT(*) FROM alerts GROUP BY label").fetchall())
            actions = dict(db.execute("SELECT action, COUNT(*) FROM alerts GROUP BY action").fetchall())
        finally:
            db.close()
        return {"alerts": alerts, "totals": totals, "actions": actions, "total": sum(totals.values())}

    def blocked(self):
        b = self.ids.blocker
        return {"ips_enabled": b is not None, "ttl": b.ttl if b else None,
                "blocked": b.snapshot() if b else []}

    def unblock(self, ip):
        b = self.ids.blocker
        if b is None:
            return 409, {"error": "the IPS is not enabled (start the IDS with --ips)"}
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return 400, {"error": f"not an IP address: {ip!r}"}
        if ip not in b.blocked:
            return 404, {"error": f"{ip} is not blocked"}
        with self.ids.model_lock:               # the IDS may be extending the same block
            b.unblock(ip)
        return 200, {"unblocked": ip}

    # ------------------------------------------------------------ server
    def serve(self, host, port):
        api = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):       # keep the IDS console for alerts
                pass

            def _send(self, code, body, ctype="application/json"):
                data = json.dumps(body).encode() if ctype == "application/json" else body
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Access-Control-Allow-Origin", "*")    # Vite dev server on Windows
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
                self.end_headers()
                self.wfile.write(data)

            def do_OPTIONS(self):
                self._send(204, b"", "text/plain")

            def do_GET(self):
                url = urlparse(self.path)
                q = {k: v[0] for k, v in parse_qs(url.query).items()}
                try:
                    if url.path == "/api/status":
                        return self._send(200, api.status())
                    if url.path == "/api/timeline":
                        return self._send(200, api.timeline(q.get("seconds", 300)))
                    if url.path == "/api/alerts":
                        return self._send(200, api.alerts(q.get("limit", 200), q.get("label") or None,
                                                          q.get("after_id", 0)))
                    if url.path == "/api/blocked":
                        return self._send(200, api.blocked())
                    if url.path.startswith("/api/"):
                        return self._send(404, {"error": "unknown endpoint"})
                except (ValueError, sqlite3.Error) as e:
                    return self._send(400, {"error": str(e)})
                self._static(url.path)

            def do_POST(self):
                if urlparse(self.path).path != "/api/unblock":
                    return self._send(404, {"error": "unknown endpoint"})
                try:
                    length = min(int(self.headers.get("Content-Length", 0)), 1024)
                    ip = json.loads(self.rfile.read(length) or b"{}").get("ip", "")
                except (ValueError, AttributeError):
                    return self._send(400, {"error": "expected JSON {\"ip\": \"...\"}"})
                code, body = api.unblock(str(ip))
                self._send(code, body)

            def _static(self, path):
                if not os.path.isdir(api.static_dir):
                    return self._send(404, b"Dashboard not built: run 'npm run build' in react_frontend "
                                           b"and copy dist/ to the victim.", "text/plain")
                target = os.path.realpath(os.path.join(api.static_dir, path.lstrip("/")))
                inside = target.startswith(api.static_dir + os.sep)
                if not (inside and os.path.isfile(target)):
                    target = os.path.join(api.static_dir, "index.html")   # React routes
                with open(target, "rb") as f:
                    data = f.read()
                ctype = mimetypes.guess_type(target)[0] or "application/octet-stream"
                self._send(200, data, ctype)

        server = ThreadingHTTPServer((host, port), Handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True, name="dashboard-api").start()
        return server
