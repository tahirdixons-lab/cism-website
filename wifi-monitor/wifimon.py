#!/usr/bin/env python3
"""
WiFi Monitor - watch the devices (endpoints) on your local network.

Runs on Windows, macOS and Linux with the Python 3.8+ standard library only.
It sweeps your subnet on a schedule, records every device it sees in a local
SQLite database, flags devices it has never seen before, and serves a live
dashboard at http://127.0.0.1:8765

Usage:
    python3 wifimon.py                     # auto-detect your network
    python3 wifimon.py --cidr 192.168.1.0/24 --interval 30
    python3 wifimon.py --webhook https://ntfy.sh/my-topic
    python3 wifimon.py --help

Only scan networks you own or are authorised to monitor.
"""

import argparse
import concurrent.futures as cf
import ipaddress
import json
import os
import platform
import re
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "1.0.0"
SYSTEM = platform.system()  # "Windows", "Darwin" or "Linux"
APP_DIR = Path(__file__).resolve().parent
OUI_URL = "https://standards-oui.ieee.org/oui/oui.txt"
MAX_AUTO_HOSTS = 1024        # refuse to auto-scan anything bigger than a /22
OFFLINE_AFTER_MISSES = 2     # consecutive missed scans before a device is "offline"
HISTORY_DAYS = 7

IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
MAC_RE = re.compile(r"\b([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})\b")
LATENCY_RE = re.compile(r"([<=])\s*([\d.]+)\s*ms", re.I)

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 139: "NetBIOS",
    443: "HTTPS", 445: "SMB", 548: "AFP", 554: "RTSP (camera)", 631: "IPP (printer)",
    1883: "MQTT (IoT)", 3389: "RDP", 5000: "UPnP/NAS", 5900: "VNC", 8008: "Chromecast",
    8080: "HTTP-alt", 8443: "HTTPS-alt", 9100: "Printer", 32400: "Plex",
    49152: "UPnP", 62078: "Apple iOS sync",
}


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def log(msg):
    print(time.strftime("[%H:%M:%S] ") + msg, flush=True)


def run(cmd, timeout=5):
    """Run a command and return its stdout ('' if it fails or doesn't exist)."""
    kwargs = {}
    if SYSTEM == "Windows":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           errors="replace", **kwargs)
        return p.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def norm_mac(mac):
    return ":".join(p.zfill(2) for p in re.split("[:-]", mac)).lower()


def is_unicast_mac(mac):
    if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return False
    return not (int(mac[:2], 16) & 1)  # multicast bit


def is_randomized_mac(mac):
    """Locally administered bit set -> phone/laptop 'private Wi-Fi address'."""
    return bool(int(mac[:2], 16) & 2)


# --------------------------------------------------------------------------- #
# Network discovery
# --------------------------------------------------------------------------- #

def local_ip():
    """IP of the interface used for outbound traffic. A UDP connect sends nothing."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def detect_network(ip):
    """Return (IPv4Network, gateway-or-None) for the interface holding `ip`."""
    prefix, gateway = None, None

    if SYSTEM == "Linux":
        m = re.search(r"inet %s/(\d+)" % re.escape(ip), run(["ip", "-o", "-4", "addr", "show"]))
        if m:
            prefix = int(m.group(1))
        m = re.search(r"default via (\S+)", run(["ip", "-4", "route", "show", "default"]))
        if m:
            gateway = m.group(1)
        if not gateway:  # no iproute2: read the kernel routing table directly
            try:
                for line in Path("/proc/net/route").read_text().splitlines()[1:]:
                    f = line.split()
                    if len(f) > 2 and f[1] == "00000000":
                        gateway = socket.inet_ntoa(bytes.fromhex(f[2])[::-1])
                        break
            except OSError:
                pass

    elif SYSTEM == "Darwin":
        m = re.search(r"inet %s netmask (0x[0-9a-f]+)" % re.escape(ip), run(["ifconfig"]))
        if m:
            prefix = bin(int(m.group(1), 16)).count("1")
        m = re.search(r"gateway:\s*(\S+)", run(["route", "-n", "get", "default"]))
        if m:
            gateway = m.group(1)

    elif SYSTEM == "Windows":
        # Language-independent: find our IP line, then the next dotted quads.
        lines = run(["ipconfig"]).splitlines()
        for i, line in enumerate(lines):
            if ip in IP_RE.findall(line):
                for nxt in lines[i + 1:i + 8]:
                    for q in IP_RE.findall(nxt):
                        if q.startswith("255.") and prefix is None:
                            prefix = ipaddress.IPv4Network("0.0.0.0/" + q).prefixlen
                        elif prefix is not None and not gateway and q != ip:
                            gateway = q
                break

    if prefix is None:
        prefix = 24
    net = ipaddress.IPv4Network("%s/%d" % (ip, prefix), strict=False)
    if net.num_addresses > MAX_AUTO_HOSTS:
        log("Network %s is large; scanning only the /24 around this computer "
            "(use --cidr to override)." % net)
        net = ipaddress.IPv4Network(ip + "/24", strict=False)
    return net, gateway


def ping(ip, timeout_ms=1000):
    """Return round-trip time in ms, or None if no reply."""
    if SYSTEM == "Windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    elif SYSTEM == "Darwin":
        cmd = ["ping", "-c", "1", "-W", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    out = run(cmd, timeout=timeout_ms / 1000 + 2)
    # "TTL=" appears only in real echo replies (Windows also prints
    # "Destination host unreachable" with exit code 0, so we don't trust that).
    if "ttl=" not in out.lower():
        return None
    m = LATENCY_RE.search(out)
    if not m:
        return 0.0
    val = float(m.group(2))
    return val / 2 if m.group(1) == "<" else val


def poke(ip):
    """Send one UDP datagram to the discard port. This forces the OS to ARP for
    the host, so devices that ignore ping (most phones) still show up in the
    neighbour table. Needs no admin rights."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"", (ip, 9))
        s.close()
    except OSError:
        pass


def neighbour_table():
    """Return {ip: mac} for live entries in the OS ARP/neighbour cache."""
    table = {}
    if SYSTEM == "Linux":
        out = run(["ip", "-4", "neigh", "show"])
        if out:
            for line in out.splitlines():
                f = line.split()
                if "lladdr" in f and f[-1] not in ("FAILED", "INCOMPLETE"):
                    table[f[0]] = norm_mac(f[f.index("lladdr") + 1])
            return table
        try:
            for line in Path("/proc/net/arp").read_text().splitlines()[1:]:
                f = line.split()
                if len(f) >= 4 and f[2] != "0x0":
                    table[f[0]] = norm_mac(f[3])
            return table
        except OSError:
            pass
    # macOS, Windows, or Linux with net-tools only
    for line in run(["arp", "-a"]).splitlines():
        ipm, macm = IP_RE.search(line), MAC_RE.search(line)
        if ipm and macm and "incomplete" not in line.lower():
            table[ipm.group(1)] = norm_mac(macm.group(1))
    return table


def resolve_name(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return ""


def probe_ports(ip, ports=COMMON_PORTS, timeout=0.6):
    def check(port):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return port if s.connect_ex((ip, port)) == 0 else None
    with cf.ThreadPoolExecutor(32) as ex:
        open_ports = [p for p in ex.map(check, ports) if p]
    return [{"port": p, "service": COMMON_PORTS.get(p, "")} for p in sorted(open_ports)]


# --------------------------------------------------------------------------- #
# MAC vendor lookup (IEEE OUI registry, cached locally)
# --------------------------------------------------------------------------- #

class Vendors:
    def __init__(self, path):
        self.path = path
        self.map = {}
        self.load()

    def load(self):
        if not self.path.exists():
            return
        m = {}
        with open(self.path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if "(hex)" in line:
                    prefix, _, name = line.partition("(hex)")
                    m[prefix.strip().replace("-", ":").lower()] = name.strip()
        self.map = m
        log("Loaded %d MAC vendor prefixes." % len(m))

    def download(self):
        log("Downloading MAC vendor database from IEEE (~6 MB, one time)...")
        try:
            req = urllib.request.Request(OUI_URL, headers={"User-Agent": "Mozilla/5.0 wifimon"})
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read()
            tmp = self.path.with_suffix(".tmp")
            tmp.write_bytes(data)
            tmp.replace(self.path)
            self.load()
        except Exception as e:  # noqa: BLE001 - optional feature, never fatal
            log("Vendor download failed (%s). Vendors will show as unknown." % e)

    def lookup(self, mac):
        if not mac:
            return ""
        if is_randomized_mac(mac):
            return "Private / randomized MAC"
        return self.map.get(mac[:8], "")


# --------------------------------------------------------------------------- #
# Monitor: scanning + persistence
# --------------------------------------------------------------------------- #

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,          -- MAC address, or 'self'
    ip TEXT, mac TEXT, hostname TEXT, vendor TEXT,
    name TEXT DEFAULT '', notes TEXT DEFAULT '',
    trusted INTEGER DEFAULT 0,
    online INTEGER DEFAULT 0, misses INTEGER DEFAULT 0,
    latency REAL, first_seen REAL, last_seen REAL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, device TEXT, kind TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS samples (device TEXT, ts REAL, latency REAL);
CREATE INDEX IF NOT EXISTS samples_dev ON samples(device, ts);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
"""


class Monitor:
    def __init__(self, args):
        self.args = args
        self.lock = threading.Lock()
        self.db = sqlite3.connect(args.db, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.vendors = Vendors(APP_DIR / "oui.txt")
        self.self_ip = local_ip()
        if args.cidr:
            self.network = ipaddress.IPv4Network(args.cidr, strict=False)
            _, self.gateway = detect_network(self.self_ip)
        else:
            self.network, self.gateway = detect_network(self.self_ip)
        self.wake = threading.Event()
        self.scanning = False
        self.scan_count = 0
        self.last_scan = None
        self.last_duration = None
        self.next_scan = time.time()
        self.has_ping = bool(run(["ping", "-n" if SYSTEM == "Windows" else "-c", "1", "127.0.0.1"]))
        if not self.has_ping:
            log("'ping' not found: latency won't be measured, discovery uses ARP only.")

    # ---- database helpers ------------------------------------------------- #
    def q(self, sql, params=()):
        with self.lock:
            cur = self.db.execute(sql, params)
            self.db.commit()
            return cur.fetchall()

    def event(self, device, kind, detail=""):
        self.q("INSERT INTO events(ts, device, kind, detail) VALUES (?,?,?,?)",
               (time.time(), device, kind, detail))

    # ---- scanning ---------------------------------------------------------- #
    def loop(self):
        if not self.vendors.map and not self.args.no_vendor_download:
            threading.Thread(target=self._vendor_bootstrap, daemon=True).start()
        while True:
            try:
                self.scan()
            except Exception as e:  # keep monitoring even if one scan fails
                log("Scan error: %r" % e)
                self.scanning = False
            self.next_scan = time.time() + self.args.interval
            self.wake.wait(self.args.interval)
            self.wake.clear()

    def _vendor_bootstrap(self):
        self.vendors.download()
        if self.vendors.map:  # back-fill vendors for devices already found
            for r in self.q("SELECT id, mac FROM devices WHERE mac != ''"):
                self.q("UPDATE devices SET vendor=? WHERE id=?",
                       (self.vendors.lookup(r["mac"]), r["id"]))

    def scan(self):
        self.scanning = True
        t0 = time.time()
        hosts = [str(h) for h in self.network.hosts() if str(h) != self.self_ip]

        with cf.ThreadPoolExecutor(max_workers=min(128, max(1, len(hosts)))) as ex:
            list(ex.map(poke, hosts))
            latency = {}
            if self.has_ping:
                for ip, rtt in zip(hosts, ex.map(ping, hosts)):
                    if rtt is not None:
                        latency[ip] = rtt
            else:
                time.sleep(1.5)  # give ARP replies time to arrive

        neigh = {ip: mac for ip, mac in neighbour_table().items()
                 if is_unicast_mac(mac) and ipaddress.ip_address(ip) in self.network}

        # id -> (ip, mac, latency)
        found = {"self": (self.self_ip, "", 0.0)}
        for ip, mac in neigh.items():
            found[mac] = (ip, mac, latency.get(ip))
        for ip, rtt in latency.items():   # replied to ping but no ARP entry (rare)
            if ip not in neigh:
                found["ip:" + ip] = (ip, "", rtt)

        known = {r["id"]: r for r in self.q("SELECT * FROM devices")}
        need_names = [ip for dev, (ip, _, _) in found.items()
                      if dev not in known or not known[dev]["hostname"]
                      or known[dev]["ip"] != ip]
        names = {}
        if need_names:
            with cf.ThreadPoolExecutor(32) as ex:
                futs = {ex.submit(resolve_name, ip): ip for ip in need_names}
                try:
                    for f in cf.as_completed(futs, timeout=8):
                        names[futs[f]] = f.result()
                except cf.TimeoutError:
                    pass
        if "self" not in known:
            names[self.self_ip] = socket.gethostname()

        now = time.time()
        new_devices = []
        for dev, (ip, mac, rtt) in found.items():
            vendor = self.vendors.lookup(mac)
            if dev not in known:
                hostname = names.get(ip, "")
                label = "This computer" if dev == "self" else ""
                trusted = 1 if dev == "self" or ip == self.gateway else 0
                if ip == self.gateway:
                    label = "Router / gateway"
                self.q("INSERT INTO devices(id, ip, mac, hostname, vendor, name, trusted, online,"
                       " misses, latency, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,1,0,?,?,?)",
                       (dev, ip, mac, hostname, vendor, label, trusted, rtt, now, now))
                self.event(dev, "new", "%s %s %s" % (ip, mac, vendor or hostname))
                if not trusted:
                    new_devices.append({"ip": ip, "mac": mac, "vendor": vendor, "hostname": hostname})
            else:
                old = known[dev]
                hostname = names.get(ip) or old["hostname"]
                if not old["online"]:
                    self.event(dev, "online", ip)
                if old["ip"] != ip:
                    self.event(dev, "ip_change", "%s -> %s" % (old["ip"], ip))
                self.q("UPDATE devices SET ip=?, hostname=?, vendor=?, online=1, misses=0,"
                       " latency=?, last_seen=? WHERE id=?",
                       (ip, hostname, vendor or old["vendor"], rtt, now, dev))
            self.q("INSERT INTO samples VALUES (?,?,?)", (dev, now, rtt))

        for dev, old in known.items():
            if dev in found:
                continue
            misses = old["misses"] + 1
            went_offline = old["online"] and misses >= OFFLINE_AFTER_MISSES
            self.q("UPDATE devices SET misses=?, online=? WHERE id=?",
                   (misses, 0 if (went_offline or not old["online"]) else 1, dev))
            if went_offline:
                self.event(dev, "offline", old["ip"])

        cutoff = now - HISTORY_DAYS * 86400
        self.q("DELETE FROM samples WHERE ts < ?", (cutoff,))
        self.q("DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 5000)")

        self.scan_count += 1
        self.last_scan = now
        self.last_duration = time.time() - t0
        self.scanning = False
        online = sum(1 for _ in found)
        log("Scan %d: %d devices online (%.1fs)%s" % (
            self.scan_count, online, self.last_duration,
            ", NEW: " + ", ".join(d["ip"] for d in new_devices) if new_devices else ""))
        if new_devices and self.args.webhook:
            threading.Thread(target=self.notify, args=(new_devices,), daemon=True).start()

    def notify(self, devices):
        lines = ["%s  %s  %s" % (d["ip"], d["mac"] or "-", d["vendor"] or d["hostname"] or "unknown")
                 for d in devices]
        text = "New device(s) on your network:\n" + "\n".join(lines)
        url = self.args.webhook
        try:
            if "ntfy" in url:
                req = urllib.request.Request(url, data=text.encode(), headers={
                    "Title": "WiFi Monitor: new device", "Tags": "warning"})
            else:  # Slack / Discord / generic JSON
                body = json.dumps({"text": text, "content": text, "devices": devices}).encode()
                req = urllib.request.Request(url, data=body,
                                             headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10).close()
        except Exception as e:  # noqa: BLE001
            log("Webhook failed: %s" % e)

    # ---- API data ---------------------------------------------------------- #
    def state(self):
        devices = [dict(r) for r in self.q("SELECT * FROM devices ORDER BY online DESC, ip")]
        for d in devices:
            d["randomized"] = bool(d["mac"]) and is_randomized_mac(d["mac"])
            d["gateway"] = d["ip"] == self.gateway
        events = [dict(r) for r in self.q(
            "SELECT e.*, COALESCE(NULLIF(d.name,''), NULLIF(d.hostname,''), d.ip, e.device) AS label"
            " FROM events e LEFT JOIN devices d ON d.id = e.device ORDER BY e.id DESC LIMIT 150")]
        return {
            "version": VERSION, "now": time.time(),
            "network": str(self.network), "self_ip": self.self_ip, "gateway": self.gateway,
            "interval": self.args.interval, "scanning": self.scanning,
            "scan_count": self.scan_count, "last_scan": self.last_scan,
            "last_duration": self.last_duration, "next_scan": self.next_scan,
            "vendor_db": len(self.vendors.map), "has_ping": self.has_ping,
            "devices": devices, "events": events,
        }

    def history(self, dev, hours=24):
        rows = self.q("SELECT ts, latency FROM samples WHERE device=? AND ts > ? ORDER BY ts",
                      (dev, time.time() - hours * 3600))
        return [[r["ts"], r["latency"]] for r in rows]


# --------------------------------------------------------------------------- #
# Web server
# --------------------------------------------------------------------------- #

def make_handler(mon, token):
    class Handler(BaseHTTPRequestHandler):
        server_version = "wifimon/" + VERSION

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else (
                body.encode() if isinstance(body, str) else json.dumps(body).encode())
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(data)

        def _allowed(self, api):
            # Block DNS-rebinding: only accept IP-literal or localhost Host headers.
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
            if host != "localhost":
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    return False
            if token:
                qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                given = self.headers.get("X-Token") or (qs.get("token") or [""])[0]
                if given != token:
                    return False
            # A custom header can't be sent cross-site without a CORS preflight,
            # which we never approve -> blocks CSRF from other websites.
            if api and self.headers.get("X-WifiMon") != "1":
                return False
            return True

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            if path in ("/", "/index.html"):
                if not self._allowed(False):
                    return self._send(403, "Forbidden", "text/plain")
                return self._send(200, PAGE, "text/html")
            if not self._allowed(True):
                return self._send(403, {"error": "forbidden"})
            if path == "/api/state":
                return self._send(200, mon.state())
            m = re.fullmatch(r"/api/device/([^/]+)/history", path)
            if m:
                return self._send(200, mon.history(urllib.parse.unquote(m.group(1))))
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self._allowed(True):
                return self._send(403, {"error": "forbidden"})
            path = urllib.parse.urlparse(self.path).path
            length = min(int(self.headers.get("Content-Length") or 0), 65536)
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return self._send(400, {"error": "bad json"})

            if path == "/api/scan":
                mon.wake.set()
                return self._send(200, {"ok": True})
            m = re.fullmatch(r"/api/device/([^/]+)(?:/(\w+))?", path)
            if not m:
                return self._send(404, {"error": "not found"})
            dev, action = urllib.parse.unquote(m.group(1)), m.group(2)
            rows = mon.q("SELECT * FROM devices WHERE id=?", (dev,))
            if not rows:
                return self._send(404, {"error": "unknown device"})
            if action is None:
                for field in ("name", "notes"):
                    if field in body:
                        mon.q("UPDATE devices SET %s=? WHERE id=?" % field,
                              (str(body[field])[:200], dev))
                if "trusted" in body:
                    mon.q("UPDATE devices SET trusted=? WHERE id=?", (1 if body["trusted"] else 0, dev))
                return self._send(200, {"ok": True})
            if action == "forget":
                mon.q("DELETE FROM devices WHERE id=?", (dev,))
                mon.q("DELETE FROM samples WHERE device=?", (dev,))
                return self._send(200, {"ok": True})
            if action == "ports":
                return self._send(200, {"ports": probe_ports(rows[0]["ip"])})
            if action == "trust_all":
                mon.q("UPDATE devices SET trusted=1")
                return self._send(200, {"ok": True})
            self._send(404, {"error": "unknown action"})

    return Handler


# --------------------------------------------------------------------------- #
# Dashboard (single page, no external dependencies)
# --------------------------------------------------------------------------- #

PAGE = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WiFi Monitor</title>
<style>
:root{--bg:#f6f7f9;--panel:#fff;--text:#16181d;--muted:#667085;--line:#e4e7ec;
--accent:#2563eb;--ok:#16a34a;--warn:#d97706;--bad:#dc2626;--chip:#eef2f7;--hover:#f2f5f9}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--panel:#161b22;--text:#e6edf3;--muted:#8b949e;
--line:#2a313c;--accent:#58a6ff;--ok:#3fb950;--warn:#d29922;--bad:#f85149;--chip:#21262d;--hover:#1c222b}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding:16px 20px;
border-bottom:1px solid var(--line);background:var(--panel)}
h1{font-size:18px;margin:0}
.sub{color:var(--muted);font-size:12.5px}
main{max-width:1280px;margin:0 auto;padding:16px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:16px}
.tile{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.tile .v{font-size:24px;font-weight:650;font-variant-numeric:tabular-nums}
.tile .l{color:var(--muted);font-size:12px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:10px 12px;border-bottom:1px solid var(--line)}
button,select,input{font:inherit;color:inherit;background:var(--chip);border:1px solid var(--line);border-radius:7px;padding:6px 10px}
button{cursor:pointer}button:hover{border-color:var(--accent)}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
input[type=search]{flex:1;min-width:160px}
.seg button.on{background:var(--accent);color:#fff;border-color:var(--accent)}
.tablewrap{overflow-x:auto}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);white-space:nowrap}
th{font-size:12px;color:var(--muted);font-weight:600}
tbody tr.dev{cursor:pointer}tbody tr.dev:hover{background:var(--hover)}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--muted);margin-right:6px}
.dot.on{background:var(--ok);box-shadow:0 0 0 3px color-mix(in srgb,var(--ok) 25%,transparent)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.muted{color:var(--muted)}
.badge{display:inline-block;font-size:11px;padding:1px 7px;border-radius:99px;margin-left:6px;background:var(--chip);color:var(--muted)}
.badge.new{background:color-mix(in srgb,var(--warn) 20%,transparent);color:var(--warn)}
.badge.gw{background:color-mix(in srgb,var(--accent) 18%,transparent);color:var(--accent)}
.detail td{background:var(--hover);white-space:normal}
.dgrid{display:grid;grid-template-columns:minmax(260px,1fr) minmax(260px,1fr);gap:18px}
@media (max-width:760px){.dgrid{grid-template-columns:1fr}.hide-sm{display:none}}
.kv{display:grid;grid-template-columns:110px 1fr;gap:4px 10px}
.actions{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
svg.spark{width:100%;height:70px;display:block}
.cols{display:grid;grid-template-columns:1fr 340px;gap:16px}
@media (max-width:1000px){.cols{grid-template-columns:1fr}}
.events{max-height:620px;overflow:auto}
.ev{padding:8px 12px;border-bottom:1px solid var(--line);font-size:13px}
.ev .t{color:var(--muted);font-size:11.5px}
.k-new{color:var(--warn)}.k-online{color:var(--ok)}.k-offline{color:var(--muted)}.k-ip_change{color:var(--accent)}
.ph{padding:10px 12px;font-weight:600;border-bottom:1px solid var(--line)}
#toast{position:fixed;right:16px;bottom:16px;display:flex;flex-direction:column;gap:8px;z-index:9}
.toast{background:var(--panel);border:1px solid var(--warn);border-left:4px solid var(--warn);border-radius:8px;padding:10px 14px;max-width:340px;box-shadow:0 6px 24px #0003}
.empty{padding:30px;text-align:center;color:var(--muted)}
</style></head><body>
<header>
  <div><h1>WiFi Monitor</h1><div class="sub" id="netinfo">Connecting…</div></div>
  <div style="display:flex;gap:8px;flex-wrap:wrap">
    <button id="alertsBtn">Enable alerts</button>
    <button class="primary" id="scanBtn">Scan now</button>
  </div>
</header>
<main>
  <div class="tiles">
    <div class="tile"><div class="v" id="tOnline">–</div><div class="l">Online now</div></div>
    <div class="tile"><div class="v" id="tTotal">–</div><div class="l">Devices ever seen</div></div>
    <div class="tile"><div class="v" id="tUntrusted">–</div><div class="l">Unreviewed devices</div></div>
    <div class="tile"><div class="v" id="tScan">–</div><div class="l" id="tScanL">Last scan</div></div>
  </div>
  <div class="cols">
    <div class="panel">
      <div class="toolbar">
        <div class="seg" id="filters">
          <button data-f="all" class="on">All</button><button data-f="online">Online</button>
          <button data-f="offline">Offline</button><button data-f="untrusted">Unreviewed</button>
        </div>
        <input type="search" id="search" placeholder="Search name, IP, MAC, vendor…">
      </div>
      <div class="tablewrap"><table>
        <thead><tr><th>Device</th><th>IP</th><th class="hide-sm">MAC</th><th class="hide-sm">Vendor</th>
        <th>Latency</th><th>Last seen</th></tr></thead>
        <tbody id="rows"></tbody>
      </table></div>
    </div>
    <div class="panel"><div class="ph">Activity</div><div class="events" id="events"></div></div>
  </div>
</main>
<div id="toast"></div>
<script>
const TOKEN = new URLSearchParams(location.search).get('token') || '';
let S = null, filter = 'all', expanded = null, known = null, portCache = {};
const $ = id => document.getElementById(id);

async function api(path, body){
  const opt = {headers:{'X-WifiMon':'1','X-Token':TOKEN}};
  if (body !== undefined){ opt.method='POST'; opt.body=JSON.stringify(body); opt.headers['Content-Type']='application/json'; }
  const r = await fetch(path, opt);
  if (!r.ok) throw new Error(r.status + ' ' + await r.text());
  return r.json();
}
function el(tag, attrs, ...kids){
  const e = document.createElement(tag);
  for (const [k,v] of Object.entries(attrs||{})){
    if (k==='class') e.className=v; else if (k.startsWith('on')) e.addEventListener(k.slice(2),v); else e.setAttribute(k,v);
  }
  for (const k of kids) if (k!=null && k!==false) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
}
function ago(ts){
  if (!ts) return '–';
  const s = Math.max(0, (S ? S.now : Date.now()/1000) - ts);
  if (s < 60) return Math.round(s)+'s ago';
  if (s < 3600) return Math.round(s/60)+'m ago';
  if (s < 86400) return Math.round(s/3600)+'h ago';
  return Math.round(s/86400)+'d ago';
}
const when = ts => new Date(ts*1000).toLocaleString();
const label = d => d.name || d.hostname || d.vendor || 'Unknown device';
const enc = encodeURIComponent;

function toast(msg){
  const t = el('div',{class:'toast'}, msg); $('toast').append(t);
  setTimeout(()=>t.remove(), 9000);
}

async function refresh(){
  try { S = await api('/api/state'); } catch(e){ $('netinfo').textContent = 'Disconnected: ' + e.message; return; }
  // new-device alerts (only for devices that appear after the page loaded)
  const ids = new Set(S.devices.map(d=>d.id));
  if (known){
    for (const d of S.devices) if (!known.has(d.id) && !d.trusted){
      const msg = 'New device: ' + label(d) + ' (' + d.ip + ')';
      toast(msg);
      if ('Notification' in window && Notification.permission==='granted') new Notification('WiFi Monitor', {body: msg});
    }
  }
  known = ids;
  render();
}

function render(){
  $('netinfo').textContent = `Network ${S.network} · this computer ${S.self_ip}` +
    (S.gateway ? ` · gateway ${S.gateway}` : '') + ` · every ${S.interval}s` +
    (S.vendor_db ? '' : ' · vendor database not loaded') + (S.has_ping ? '' : ' · ping unavailable');
  const on = S.devices.filter(d=>d.online);
  $('tOnline').textContent = on.length;
  $('tTotal').textContent = S.devices.length;
  $('tUntrusted').textContent = S.devices.filter(d=>!d.trusted).length;
  $('tScan').textContent = S.scanning ? 'Scanning…' : ago(S.last_scan);
  $('tScanL').textContent = S.last_duration ? `Last scan (${S.last_duration.toFixed(1)}s)` : 'Last scan';
  $('scanBtn').disabled = S.scanning;

  const q = $('search').value.toLowerCase();
  const list = S.devices.filter(d =>
    (filter==='all' || (filter==='online'&&d.online) || (filter==='offline'&&!d.online) || (filter==='untrusted'&&!d.trusted)) &&
    (!q || [d.name,d.hostname,d.ip,d.mac,d.vendor,d.notes].join(' ').toLowerCase().includes(q)));
  const tb = $('rows'); tb.replaceChildren();
  if (!list.length) tb.append(el('tr',{}, el('td',{colspan:6,class:'empty'}, S.scan_count ? 'No devices match.' : 'First scan in progress…')));
  for (const d of list){
    const name = el('td',{}, el('span',{class:'dot'+(d.online?' on':'')}), label(d),
      d.gateway ? el('span',{class:'badge gw'},'gateway') : null,
      !d.trusted ? el('span',{class:'badge new'},'unreviewed') : null,
      d.hostname && d.name && d.hostname!==d.name ? el('div',{class:'muted',style:'font-size:12px;margin-left:15px'}, d.hostname) : null);
    const tr = el('tr',{class:'dev', onclick:()=>{ expanded = expanded===d.id ? null : d.id; render(); }},
      name, el('td',{class:'mono'}, d.ip), el('td',{class:'mono hide-sm'}, d.mac || '—'),
      el('td',{class:'hide-sm muted'}, d.vendor || '—'),
      el('td',{class:'mono'}, d.online && d.latency!=null ? d.latency.toFixed(1)+' ms' : '—'),
      el('td',{class:'muted'}, d.online ? 'now' : ago(d.last_seen)));
    tb.append(tr);
    if (expanded === d.id) tb.append(detailRow(d));
  }

  const ev = $('events'); ev.replaceChildren();
  if (!S.events.length) ev.append(el('div',{class:'empty'},'No activity yet.'));
  const words = {new:'New device', online:'Came online', offline:'Went offline', ip_change:'IP changed'};
  for (const e of S.events) ev.append(el('div',{class:'ev'},
    el('div',{}, el('b',{class:'k-'+e.kind}, words[e.kind]||e.kind), ' · ', e.label),
    el('div',{class:'t'}, ago(e.ts) + (e.detail ? ' · ' + e.detail : ''))));
}

function detailRow(d){
  const spark = el('div',{}, el('div',{class:'muted'},'Loading latency history…'));
  api('/api/device/'+enc(d.id)+'/history').then(h => spark.replaceChildren(sparkline(h))).catch(()=>{});
  const ports = el('div',{class:'muted'}, portCache[d.id] || 'Not checked yet.');
  const kv = (k,v) => [el('div',{class:'muted'},k), el('div',{class:'mono'},v||'—')];
  const box = el('div',{class:'dgrid'},
    el('div',{},
      el('div',{class:'kv'}, ...kv('Name',d.name), ...kv('Hostname',d.hostname), ...kv('IP',d.ip), ...kv('MAC',d.mac),
        ...kv('Vendor',d.vendor), ...kv('First seen',when(d.first_seen)), ...kv('Last seen',when(d.last_seen)), ...kv('Notes',d.notes)),
      d.randomized ? el('p',{class:'muted',style:'font-size:12.5px'},
        'This device uses a private (randomized) MAC address, common on modern phones and laptops. Name it once you know whose it is.') : null,
      el('div',{class:'actions'},
        el('button',{onclick:ev=>{ev.stopPropagation(); rename(d);}},'Rename'),
        el('button',{onclick:ev=>{ev.stopPropagation(); editNotes(d);}},'Notes'),
        el('button',{onclick:ev=>{ev.stopPropagation(); setTrust(d,!d.trusted);}}, d.trusted ? 'Mark unreviewed' : 'Mark as known'),
        el('button',{onclick:ev=>{ev.stopPropagation(); scanPorts(d, ports);}},'Check open ports'),
        d.id!=='self' ? el('button',{onclick:ev=>{ev.stopPropagation(); forget(d);}},'Forget') : null)),
    el('div',{}, el('div',{class:'muted',style:'margin-bottom:4px'},'Latency, last 24h'), spark,
      el('div',{class:'muted',style:'margin:12px 0 4px'},'Open ports (common services)'), ports));
  return el('tr',{class:'detail'}, el('td',{colspan:6}, box));
}

function sparkline(h){
  if (!h.length) return el('div',{class:'muted'},'No samples yet.');
  const W=600, H=70, t0=h[0][0], t1=Math.max(h[h.length-1][0], t0+1);
  const vals = h.filter(p=>p[1]!=null).map(p=>p[1]);
  const max = Math.max(5, ...vals);
  const ns='http://www.w3.org/2000/svg', svg=document.createElementNS(ns,'svg');
  svg.setAttribute('viewBox',`0 0 ${W} ${H}`); svg.setAttribute('class','spark'); svg.setAttribute('preserveAspectRatio','none');
  let d='', pen=false;
  for (const [t,v] of h){
    const x=((t-t0)/(t1-t0))*W;
    if (v==null){ pen=false; continue; }
    const y=H-4-(v/max)*(H-10);
    d += (pen?'L':'M')+x.toFixed(1)+' '+y.toFixed(1); pen=true;
  }
  const path=document.createElementNS(ns,'path');
  path.setAttribute('d',d||'M0 0'); path.setAttribute('fill','none'); path.setAttribute('stroke','var(--accent)');
  path.setAttribute('stroke-width','1.5'); path.setAttribute('vector-effect','non-scaling-stroke');
  svg.append(path);
  const avg = vals.length ? (vals.reduce((a,b)=>a+b,0)/vals.length).toFixed(1) : '–';
  const up = Math.round(100*vals.length/h.length);
  return el('div',{}, svg, el('div',{class:'muted',style:'font-size:12px'},
    `avg ${avg} ms · max ${vals.length?Math.max(...vals).toFixed(1):'–'} ms · answered ping in ${up}% of scans`));
}

async function rename(d){ const n = prompt('Name for this device:', d.name||''); if (n!==null){ await api('/api/device/'+enc(d.id), {name:n.trim()}); refresh(); } }
async function editNotes(d){ const n = prompt('Notes:', d.notes||''); if (n!==null){ await api('/api/device/'+enc(d.id), {notes:n}); refresh(); } }
async function setTrust(d,v){ await api('/api/device/'+enc(d.id), {trusted:v}); refresh(); }
async function forget(d){ if (confirm('Forget '+label(d)+'? It will reappear as new if seen again.')){ await api('/api/device/'+enc(d.id)+'/forget', {}); expanded=null; refresh(); } }
async function scanPorts(d, box){
  box.textContent = 'Checking…';
  try {
    const r = await api('/api/device/'+enc(d.id)+'/ports', {});
    portCache[d.id] = r.ports.length ? r.ports.map(p=>p.port+(p.service?' ('+p.service+')':'')).join(', ') : 'None of the common ports are open.';
  } catch(e){ portCache[d.id] = 'Failed: '+e.message; }
  box.textContent = portCache[d.id];
}

$('scanBtn').onclick = async () => { await api('/api/scan', {}); toast('Scan started'); setTimeout(refresh, 800); };
$('search').oninput = render;
$('filters').onclick = e => { const b=e.target.closest('button'); if(!b) return;
  filter=b.dataset.f; for (const x of $('filters').children) x.classList.toggle('on', x===b); render(); };
const ab = $('alertsBtn');
if (!('Notification' in window)) ab.style.display='none';
else { if (Notification.permission==='granted') ab.textContent='Alerts on';
  ab.onclick = async () => { const p = await Notification.requestPermission(); ab.textContent = p==='granted' ? 'Alerts on' : 'Alerts blocked'; }; }

refresh(); setInterval(refresh, 5000);
</script></body></html>
"""


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def main():
    ap = argparse.ArgumentParser(description="Monitor the devices on your local network.")
    ap.add_argument("--cidr", help="network to scan, e.g. 192.168.1.0/24 (default: auto-detect)")
    ap.add_argument("--interval", type=int, default=60, help="seconds between scans (default 60)")
    ap.add_argument("--host", default="127.0.0.1",
                    help="dashboard bind address (default 127.0.0.1; use 0.0.0.0 to view from other devices)")
    ap.add_argument("--port", type=int, default=8765, help="dashboard port (default 8765)")
    ap.add_argument("--token", help="require ?token=... to open the dashboard (recommended with --host 0.0.0.0)")
    ap.add_argument("--db", default=str(APP_DIR / "wifimon.db"), help="SQLite database path")
    ap.add_argument("--webhook", help="URL to notify on new devices (ntfy.sh topic, Slack or Discord webhook)")
    ap.add_argument("--no-vendor-download", action="store_true",
                    help="don't download the IEEE MAC vendor list on first run")
    ap.add_argument("--update-vendors", action="store_true", help="re-download the MAC vendor list and exit")
    ap.add_argument("--once", action="store_true", help="run a single scan, print the results and exit")
    args = ap.parse_args()
    args.interval = max(10, args.interval)

    if args.update_vendors:
        Vendors(APP_DIR / "oui.txt").download()
        return

    mon = Monitor(args)
    if mon.network.num_addresses > 4096:
        sys.exit("Refusing to scan %s (%d addresses). Use a /20 or smaller." %
                 (mon.network, mon.network.num_addresses))
    log("WiFi Monitor %s on %s %s" % (VERSION, SYSTEM, platform.release()))
    log("This computer: %s   network: %s   gateway: %s" % (mon.self_ip, mon.network, mon.gateway or "?"))

    if args.once:
        mon.scan()
        for d in mon.state()["devices"]:
            if d["online"]:
                print("  %-15s  %-17s  %-8s  %s" % (
                    d["ip"], d["mac"] or "-",
                    ("%.1fms" % d["latency"]) if d["latency"] is not None else "-",
                    d["name"] or d["hostname"] or d["vendor"] or ""))
        return

    if args.host not in ("127.0.0.1", "localhost", "::1") and not args.token:
        log("WARNING: dashboard is reachable by anyone on your network. Consider --token.")
    threading.Thread(target=mon.loop, daemon=True).start()
    server = ThreadingHTTPServer((args.host, args.port), make_handler(mon, args.token))
    shown = "127.0.0.1" if args.host in ("0.0.0.0", "") else args.host
    log("Dashboard: http://%s:%d/%s" % (shown, args.port, "?token=" + args.token if args.token else ""))
    log("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log("Stopped.")


if __name__ == "__main__":
    main()
