"""Alle Tests des Security Guard in einer Datei, nach Bausteinen gegliedert.

Ausfuehren im Repo-Ordner:  py -m unittest -v        (Linux: python3 -m unittest -v)
Nur ein Baustein, z. B.:   py -m unittest -v tests.test_guard.WhitelistTest
Fehlen Flask, Streamlit oder Tkinter, werden deren Tests uebersprungen statt abzubrechen.
"""
import io
import json
import logging
import os
import queue
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # Repo-Ordner, eine Ebene ueber tests/
sys.path.insert(0, ROOT)

import Security_guard_core as core
import Security_guard_cloud as cloud
import Security_guard_geoip as geo
import dashboard_data as data
from Security_guard_sqlite import Database
from Security_guard_whitelist import Whitelist

try:  # optionale Bibliotheken: ohne sie werden nur die betroffenen Tests uebersprungen
    import tkinter as tk
except ImportError:
    tk = None
try:
    from dashboard_flask import SCRIPT as FLASK_SCRIPT, create_app
except ImportError:
    create_app = None
try:
    from streamlit.testing.v1 import AppTest
except ImportError:
    AppTest = None

GUARD_SCRIPT = os.path.join(ROOT, "Security_guard.py")
FAIL = "Failed password for root from 203.0.113.5 port 1 ssh2"
LINE = "Failed password for root from 203.0.113.5 port 22 ssh2"


# ====================================================================================================
# Core: Erkennung, Zeitfenster, Firewall, Log-Quellen, Ereignisse
# ====================================================================================================


class ParseTest(unittest.TestCase):
    def test_detects_failures(self):
        cases = {
            "Nov 23 10:00:01 srv sshd[812]: Failed password for root from 203.0.113.5 port 52211 ssh2": "203.0.113.5",
            "Nov 23 10:00:02 srv sshd[812]: Failed password for invalid user admin from 198.51.100.7 port 4 ssh2": "198.51.100.7",
            "2026-11-23T10:00:03 srv sshd-session[9]: Failed password for bob from 2001:db8::1 port 22 ssh2": "2001:db8::1",
            "Nov 23 10:00:04 mac sshd[1]: Failed keyboard-interactive/pam for x from 192.0.2.9 port 1 ssh2": "192.0.2.9",
            "Failed password for from from 192.0.2.10 port 22 ssh2": "192.0.2.10",
            "EventID=4625 from 192.0.2.44": "192.0.2.44",
        }
        for line, ip in cases.items():
            self.assertEqual(core.parse(line), ip, line)

    def test_ignores_noise(self):
        for line in [
            "sshd[1]: Accepted password for root from 203.0.113.5 port 22 ssh2",
            "sshd[1]: Failed publickey for root from 203.0.113.5 port 22 ssh2",
            "sshd[1]: pam_unix(sshd:auth): authentication failure; rhost=203.0.113.5 user=root",  # Duplikat
            "sshd[1]: Invalid user admin from 203.0.113.5 port 22",  # Duplikat
            "sshd[1]: Failed password for root from 127.0.0.1 port 22 ssh2",
            "EventID=4625 from -",
            "EventID=4625 from ::1",
        ]:
            self.assertIsNone(core.parse(line), line)


class GuardTest(unittest.TestCase):
    def test_blocks_at_limit_once(self):
        blocked = []
        g = core.Guard(3, 60, lambda ip: blocked.append(ip) or True)
        self.assertEqual([g.feed(FAIL, t) for t in (0, 1, 2, 3)], [None, None, "203.0.113.5", None])
        self.assertEqual(blocked, ["203.0.113.5"])

    def test_window_expires(self):
        g = core.Guard(3, 60, lambda ip: True)
        self.assertEqual([g.feed(FAIL, t) for t in (0, 30, 61, 80)], [None, None, None, "203.0.113.5"])

    def test_failed_block_allows_retry(self):
        results = iter([False, True])
        g = core.Guard(2, 60, lambda ip: next(results))
        self.assertEqual([g.feed(FAIL, t) for t in (0, 1, 2, 3)], [None, "203.0.113.5", None, "203.0.113.5"])
        self.assertIn("203.0.113.5", g.blocked)


class FirewallTest(unittest.TestCase):
    def test_commands(self):
        self.assertEqual(core.firewall_command("1.2.3.4", "Windows")[-1], "remoteip=1.2.3.4")
        self.assertEqual(core.firewall_command("1.2.3.4", "Darwin")[:2], ["pfctl", "-t"])
        with mock.patch("shutil.which", lambda name: name == "ufw"):
            self.assertEqual(core.firewall_command("1.2.3.4", "Linux"), ["ufw", "prepend", "deny", "from", "1.2.3.4"])
        with mock.patch("shutil.which", lambda name: None):
            self.assertEqual(core.firewall_command("1.2.3.4", "Linux")[0], "iptables")
            self.assertEqual(core.firewall_command("2001:db8::1", "Linux")[0], "ip6tables")

    def test_failed_command_returns_false(self):
        with mock.patch.object(core, "firewall_command", lambda ip: ["definitely-not-a-binary-xyz"]):
            self.assertFalse(core.block_ip("1.2.3.4"))


class FollowTest(unittest.TestCase):
    def test_tail_and_rotation(self):
        path = os.path.join(tempfile.mkdtemp(), "auth.log")
        with open(path, "w") as f:
            f.write("alte Zeile\n")
        out = queue.Queue()
        threading.Thread(target=lambda: [out.put(l) for l in core.follow(path, poll=0.05)], daemon=True).start()
        threading.Event().wait(0.3)
        with open(path, "a") as f:
            f.write("neu 1\n")
        self.assertEqual(out.get(timeout=2), "neu 1\n")
        with open(path, "w") as f:  # Rotation durch Abschneiden (copytruncate)
            f.write("nach rotation\n")
        self.assertEqual(out.get(timeout=2), "nach rotation\n")

    def test_command_source(self):
        lines = core.follow([sys.executable, "-c", "print('a'); print('b')"])
        self.assertEqual([next(lines), next(lines)], ["a\n", "b\n"])
        with self.assertRaises(RuntimeError):
            next(lines)


class EventTest(unittest.TestCase):
    def test_log_records_carry_event_and_ip(self):
        g = core.Guard(2, 60, lambda ip: core.block_ip(ip, dry_run=True))
        with self.assertLogs("security_guard", "INFO") as logs:
            g.feed(FAIL, 0)
            g.feed(FAIL, 1)
        self.assertEqual([(r.event, r.ip) for r in logs.records],
                         [("failed", "203.0.113.5"), ("failed", "203.0.113.5"), ("alert", "203.0.113.5"),
                          ("blocked", "203.0.113.5")])

    def test_failed_block_event(self):
        with mock.patch.object(core, "firewall_command", lambda ip: ["definitely-not-a-binary-xyz"]), \
                self.assertLogs("security_guard", "ERROR") as logs:
            core.block_ip("1.2.3.4")
        self.assertEqual(logs.records[0].event, "block_failed")


class CoreEndToEndTest(unittest.TestCase):
    def test_stdin_dry_run(self):
        audit = os.path.join(tempfile.mkdtemp(), "audit.log")
        script = os.path.join(ROOT, "Security_guard_core.py")
        r = subprocess.run([sys.executable, script, "--log", "-", "--dry-run", "--audit", audit],
                           input=(FAIL + "\n") * 3, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[DRY-RUN]", r.stderr)
        with open(audit, encoding="utf-8") as f:
            self.assertIn("[ALARM]", f.read())

    def test_missing_file_exits_cleanly(self):
        r = subprocess.run([sys.executable, "Security_guard_core.py", "--log", "gibt-es-nicht.log",
                            "--audit", os.devnull], capture_output=True, text=True, timeout=30,
                           cwd=ROOT)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Traceback", r.stderr)

    def test_audit_log_defaults_to_script_folder(self):
        here = os.path.dirname(os.path.abspath(core.__file__))
        self.assertEqual(core.build_parser().parse_args([]).audit, os.path.join(here, "incident_audit.log"))

    def test_warns_without_admin_rights(self):
        args = core.build_parser().parse_args(["--log", "-", "--audit", os.path.join(tempfile.mkdtemp(), "a.log")])
        with mock.patch.object(core, "is_admin", return_value=False), mock.patch("sys.stdin", io.StringIO("")), \
                self.assertLogs("security_guard", "INFO") as logs:
            self.assertEqual(core.run(args), 0)
        self.assertTrue(any("Keine Admin-/Root-Rechte" in m for m in logs.output))
        self.assertTrue(any("Audit-Log:" in m for m in logs.output))
        for h in logging.getLogger().handlers[:]:  # FileHandler aus basicConfig wieder schliessen
            h.close()
            logging.getLogger().removeHandler(h)

# ====================================================================================================
# Modul Whitelist
# ====================================================================================================


def write(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


class WhitelistTest(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(), "whitelist.txt")

    def test_entries_networks_comments(self):
        write(self.path, "# Kommentar\n\n192.168.1.50   # Admin\n10.0.0.0/24\n2001:db8::/32\n")
        wl = Whitelist(self.path)
        for ip in ("192.168.1.50", "10.0.0.7", "2001:db8::abcd", "::ffff:10.0.0.9", "127.0.0.1", "::1"):
            self.assertIn(ip, wl, ip)
        for ip in ("192.168.1.51", "10.0.1.1", "203.0.113.5"):
            self.assertNotIn(ip, wl, ip)

    def test_invalid_line_is_skipped_with_warning(self):
        write(self.path, "192.168.1.500\n10.0.0.1\n")
        with self.assertLogs("security_guard", "WARNING") as logs:
            wl = Whitelist(self.path)
        self.assertIn("Zeile 1", logs.output[0])
        self.assertIn("10.0.0.1", wl)

    def test_missing_file_protects_loopback_only(self):
        with self.assertLogs("security_guard", "WARNING"):
            wl = Whitelist(self.path)
        self.assertIn("127.0.0.1", wl)
        self.assertNotIn("10.0.0.1", wl)

    def test_reload_without_restart(self):
        write(self.path, "10.0.0.1\n")
        wl = Whitelist(self.path)
        self.assertNotIn("10.0.0.2", wl)
        write(self.path, "10.0.0.1\n10.0.0.2\n")
        self.assertIn("10.0.0.2", wl)

    def test_guard_never_counts_whitelisted_ip(self):
        write(self.path, "203.0.113.0/24\n")
        blocked = []
        guard = core.Guard(2, 60, lambda ip: blocked.append(ip) or True, Whitelist(self.path))
        line = "Failed password for root from {} port 22 ssh2"
        for t in range(5):
            guard.feed(line.format("203.0.113.5"), t)
            guard.feed(line.format("198.51.100.1"), t)
        self.assertEqual(blocked, ["198.51.100.1"])
        self.assertNotIn("203.0.113.5", guard.hits)

    def test_end_to_end(self):
        write(self.path, "203.0.113.5\n")
        audit = os.path.join(os.path.dirname(self.path), "audit.log")
        lines = "".join(f"Failed password for root from {ip} port 22 ssh2\n" for ip in ["203.0.113.5", "198.51.100.1"] * 3)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "Security_guard_whitelist.py"), "--log", "-", "--dry-run",
                            "--whitelist", self.path, "--audit", audit], input=lines, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[WHITELIST] 203.0.113.5", r.stderr)
        self.assertIn("[DRY-RUN]", r.stderr)
        self.assertNotIn("203.0.113.5 port", r.stderr.split("[DRY-RUN]")[1])
        self.assertIn("198.51.100.1", r.stderr.split("[DRY-RUN]")[1])

    def test_rejects_non_positive_limit(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "Security_guard_whitelist.py"), "--limit", "0"],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)
        self.assertIn("positive ganze Zahl", r.stderr)

# ====================================================================================================
# Modul GeoIP (ohne echte Netzwerkzugriffe)
# ====================================================================================================


ANSWER = {"success": True, "country": "Germany", "country_code": "DE",
          "connection": {"asn": 3320, "org": "Deutsche Telekom AG"}}


def fake_urlopen(answer):
    return mock.patch.object(geo.urllib.request, "urlopen", return_value=io.BytesIO(json.dumps(answer).encode()))


class GeoIPLookupTest(unittest.TestCase):
    def setUp(self):
        geo.CACHE.clear()

    def test_public_ip(self):
        with fake_urlopen(ANSWER) as urlopen:
            self.assertEqual(geo.lookup("8.8.8.8"), "Germany (DE), Deutsche Telekom AG, AS3320")
            self.assertIn("https://", urlopen.call_args[0][0].full_url)

    def test_result_is_cached(self):
        with fake_urlopen(ANSWER) as urlopen:
            geo.lookup("8.8.8.8")
            geo.lookup("8.8.8.8")
        self.assertEqual(urlopen.call_count, 1)

    def test_private_and_reserved_never_leave_the_network(self):
        with fake_urlopen(ANSWER) as urlopen:
            for ip in ("10.0.0.1", "172.16.5.4", "192.168.1.1", "203.0.113.5", "fd00::1", "fe80::1"):
                self.assertEqual(geo.lookup(ip), "nicht-oeffentliches Netz", ip)
        urlopen.assert_not_called()

    def test_offline_is_not_cached(self):
        with mock.patch.object(geo.urllib.request, "urlopen", side_effect=OSError("offline")), \
                self.assertLogs("security_guard", "WARNING"):
            self.assertIn("nicht erreichbar", geo.lookup("8.8.8.8"))
        self.assertNotIn("8.8.8.8", geo.CACHE)

    def test_unsuccessful_answer(self):
        with fake_urlopen({"success": False}):
            self.assertEqual(geo.lookup("8.8.8.8"), "unbekannt")


class GeoIPFilterTest(unittest.TestCase):
    def setUp(self):
        geo.CACHE.clear()
        self.geo = geo.GeoIP()
        core.log.addFilter(self.geo)

    def tearDown(self):
        core.log.removeFilter(self.geo)

    def test_only_block_messages_are_enriched(self):
        guard = core.Guard(2, 60, lambda ip: core.block_ip(ip, dry_run=True))
        line = "Failed password for root from 8.8.8.8 port 22 ssh2"
        with fake_urlopen(ANSWER) as urlopen, self.assertLogs("security_guard", "INFO") as logs:
            guard.feed(line, 0)
            guard.feed(line, 1)
        self.assertEqual(urlopen.call_count, 1)  # nur fuer die Sperrmeldung, nicht fuer jeden Fehlversuch
        enriched = [r for r in logs.records if hasattr(r, "origin")]
        self.assertEqual([r.event for r in enriched], ["blocked"])
        self.assertIn("Herkunft: Germany (DE)", enriched[0].getMessage())


class GeoIPEndToEndTest(unittest.TestCase):
    def test_dry_run_with_reserved_ip_needs_no_network(self):
        audit = os.path.join(ROOT, "test_geoip_audit.log")
        self.addCleanup(lambda: os.path.exists(audit) and os.remove(audit))
        lines = "Failed password for root from 203.0.113.5 port 22 ssh2\n" * 3
        r = subprocess.run([sys.executable, os.path.join(ROOT, "Security_guard_geoip.py"), "--log", "-",
                            "--dry-run", "--audit", audit], input=lines, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Herkunft: nicht-oeffentliches Netz", r.stderr)

# ====================================================================================================
# Modul SQLite
# ====================================================================================================


class SQLiteTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, core.log, "propagate", core.log.propagate)
        core.log.propagate = False  # Konsolenausgabe im Test unterdruecken, nur die Datenbank hoert zu
        self.path = os.path.join(tempfile.mkdtemp(), "guard.db")
        self.handler = Database(self.path)
        core.log.addHandler(self.handler)

    def tearDown(self):
        core.log.removeHandler(self.handler)
        self.handler.close()

    def rows(self, sql="SELECT event, ip FROM incidents ORDER BY id"):
        with sqlite3.connect(self.path) as db:
            return db.execute(sql).fetchall()

    def test_every_event_becomes_a_row(self):
        guard = core.Guard(2, 60, lambda ip: core.block_ip(ip, dry_run=True))
        guard.feed(LINE, 0)
        guard.feed(LINE, 1)
        self.assertEqual(self.rows(), [("failed", "203.0.113.5"), ("failed", "203.0.113.5"),
                                       ("alert", "203.0.113.5"), ("blocked", "203.0.113.5")])
        timestamp, host, system = self.rows("SELECT timestamp, host, system FROM incidents")[0]
        self.assertRegex(timestamp, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$")
        self.assertTrue(host)
        self.assertEqual(system, core.SYSTEM)

    def test_status_messages_are_not_stored(self):
        core.log.warning("Keine Admin-/Root-Rechte")  # Warnung ohne Ereignis-Feld
        self.assertEqual(self.rows(), [])

    def test_origin_from_geoip_is_stored(self):
        core.log.critical("gesperrt", extra={"event": "blocked", "ip": "8.8.8.8", "origin": "United States (US)"})
        self.assertEqual(self.rows("SELECT origin FROM incidents"), [("United States (US)",)])

    def test_reopening_keeps_data(self):
        core.log.warning("x", **core.event("failed", "198.51.100.1"))
        Database(self.path).close()  # Schema anlegen ist wiederholbar
        self.assertEqual(len(self.rows()), 1)

    def test_dashboard_can_read_while_guard_writes(self):
        reader = sqlite3.connect(self.path)
        self.addCleanup(reader.close)
        core.log.warning("x", **core.event("failed", "198.51.100.1"))
        self.assertEqual(reader.execute("SELECT COUNT(*) FROM incidents").fetchone(), (1,))
        self.assertEqual(reader.execute("PRAGMA journal_mode").fetchone(), ("wal",))


class SQLiteEndToEndTest(unittest.TestCase):
    def test_dry_run_writes_database(self):
        folder = tempfile.mkdtemp()
        db = os.path.join(folder, "guard.db")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "Security_guard_sqlite.py"), "--log", "-", "--dry-run",
                            "--db", db, "--audit", os.path.join(folder, "audit.log")],
                           input=(LINE + "\n") * 3, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        with sqlite3.connect(db) as con:
            events = [e for (e,) in con.execute("SELECT event FROM incidents ORDER BY id")]
        self.assertEqual(events, ["failed", "failed", "failed", "alert", "blocked"])

    def test_unusable_database_path(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "Security_guard_sqlite.py"), "--db",
                            os.path.join(tempfile.mkdtemp(), "fehlt", "guard.db")], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 1)
        self.assertIn("nicht nutzbar", r.stderr)
        self.assertNotIn("Traceback", r.stderr)

# ====================================================================================================
# Modul Cloud-Connector (mit lokalem Test-Webhook)
# ====================================================================================================


class Webhook:
    """Kleiner HTTP-Server auf 127.0.0.1, der empfangene Ereignisse sammelt."""

    def __init__(self, delay=0):
        received = self.received = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                time.sleep(delay)
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                received.append((dict(self.headers), body))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/events"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class CloudConnectorTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, core.log, "propagate", core.log.propagate)
        core.log.propagate = False  # keine Konsolenausgabe im Test
        self.handlers = list(core.log.handlers)
        self.addCleanup(lambda: setattr(core.log, "handlers", self.handlers))

    def connect(self, webhook, **options):
        listener = cloud.attach(webhook.url, "geheim", **options)
        self.addCleanup(webhook.close)
        return listener

    def test_events_arrive_as_json_with_key(self):
        hook = Webhook()
        listener = self.connect(hook)
        guard = core.Guard(2, 60, lambda ip: core.block_ip(ip, dry_run=True))
        guard.feed(LINE, 0)
        guard.feed(LINE, 1)
        core.log.warning("Statusmeldung ohne Ereignis")
        listener.stop()
        self.assertEqual([body["event"] for _, body in hook.received], ["failed", "failed", "alert", "blocked"])
        headers, body = hook.received[-1]
        self.assertEqual(headers["Authorization"], "Bearer geheim")
        self.assertEqual(body["ip"], "203.0.113.5")
        self.assertEqual(body["system"], core.SYSTEM)
        self.assertRegex(body["timestamp"], r"[+-]\d\d:\d\d$")  # mit Zeitzone

    def test_slow_cloud_never_slows_down_the_guard(self):
        listener = self.connect(Webhook(delay=1))
        guard = core.Guard(3, 60)
        start = time.monotonic()
        for t in range(3):
            guard.feed(LINE, t)
        self.assertLess(time.monotonic() - start, 0.5)
        listener.stop()

    def test_unreachable_cloud_is_reported_not_raised(self):
        with socket.socket() as s:  # freien Port finden, auf dem garantiert niemand lauscht
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        handler = cloud.Cloud(f"http://127.0.0.1:{port}/", retries=2, timeout=1)
        record = core.log.makeRecord("security_guard", 30, "", 0, "x", (), None, extra=core.event("failed", "1.2.3.4")["extra"])
        core.log.propagate = True
        with mock.patch.object(cloud.time, "sleep"), self.assertLogs("security_guard", "WARNING") as logs:
            handler.emit(record)
        self.assertIn("nach 2 Versuchen verworfen", logs.output[0])

    def test_full_outbox_drops_instead_of_blocking(self):
        outbox = cloud.Outbox(cloud.queue.Queue(1))
        record = core.log.makeRecord("security_guard", 30, "", 0, "x", (), None, extra=core.event("failed", "1.2.3.4")["extra"])
        outbox.handle(record)
        outbox.handle(record)  # zweites Ereignis passt nicht mehr hinein
        self.assertEqual(outbox.queue.qsize(), 1)


class CloudUrlTest(unittest.TestCase):
    def test_only_https_or_localhost(self):
        self.assertEqual(cloud.check_url("https://siem.example.com/x"), "https://siem.example.com/x")
        self.assertEqual(cloud.check_url("http://localhost:8080/x"), "http://localhost:8080/x")
        for url in ("http://siem.example.com/x", "ftp://example.com", "siem.example.com"):
            with self.assertRaises(ValueError, msg=url):
                cloud.check_url(url)

    def test_missing_or_insecure_url_is_rejected_at_start(self):
        env = {k: v for k, v in os.environ.items() if k != cloud.URL_ENV}
        script = os.path.join(ROOT, "Security_guard_cloud.py")
        r = subprocess.run([sys.executable, script], capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(r.returncode, 2)
        self.assertIn("keine Cloud-URL", r.stderr)
        r = subprocess.run([sys.executable, script, "--cloud-url", "http://siem.example.com"],
                           capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(r.returncode, 2)
        self.assertIn("https://", r.stderr)


class CloudEndToEndTest(unittest.TestCase):
    def test_dry_run_sends_to_webhook(self):
        hook = Webhook()
        self.addCleanup(hook.close)
        folder = tempfile.mkdtemp()
        env = dict(os.environ, **{cloud.KEY_ENV: "e2e-key"})
        r = subprocess.run([sys.executable, os.path.join(ROOT, "Security_guard_cloud.py"), "--log", "-", "--dry-run",
                            "--cloud-url", hook.url, "--audit", os.path.join(folder, "audit.log")],
                           input=(LINE + "\n") * 3, capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([b["event"] for _, b in hook.received], ["failed", "failed", "failed", "alert", "blocked"])
        self.assertEqual(hook.received[0][0]["Authorization"], "Bearer e2e-key")

# ====================================================================================================
# Gemeinsamer Start Security_guard.py mit allen Modulen
# ====================================================================================================


def line(ip):
    return f"Failed password for root from {ip} port 22 ssh2\n"


class AllModulesTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.db = os.path.join(self.folder, "guard.db")
        self.whitelist = os.path.join(self.folder, "whitelist.txt")
        with open(self.whitelist, "w", encoding="utf-8") as f:
            f.write("10.0.0.0/24  # Admin-Netz\n")

    def start(self, *options, lines="", env=None):
        return subprocess.run([sys.executable, GUARD_SCRIPT, "--log", "-", "--dry-run", "--audit",
                               os.path.join(self.folder, "audit.log"), *options],
                              input=lines, capture_output=True, text=True, timeout=60, env=env)

    def test_all_modules_work_together(self):
        hook = Webhook()
        self.addCleanup(hook.close)
        env = dict(os.environ, SECURITY_GUARD_CLOUD_KEY="lab-key")
        r = self.start("--whitelist", self.whitelist, "--geoip", "--db", self.db, "--cloud-url", hook.url,
                       lines=line("10.0.0.5") * 3 + line("192.168.56.10") * 3, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[WHITELIST] 10.0.0.5", r.stderr)                      # Whitelist
        self.assertIn("Herkunft: nicht-oeffentliches Netz", r.stderr)         # GeoIP, ohne Netzwerkzugriff
        with sqlite3.connect(self.db) as con:                                 # SQLite
            rows = con.execute("SELECT event, ip, origin FROM incidents ORDER BY id").fetchall()
        self.assertEqual([(e, ip) for e, ip, _ in rows], [("failed", "192.168.56.10")] * 3 +
                         [("alert", "192.168.56.10"), ("blocked", "192.168.56.10")])
        self.assertEqual(rows[-1][2], "nicht-oeffentliches Netz")              # Herkunft landet in der Datenbank
        self.assertEqual([b["event"] for _, b in hook.received], ["failed"] * 3 + ["alert", "blocked"])  # Cloud
        self.assertEqual(hook.received[-1][1]["origin"], "nicht-oeffentliches Netz")
        self.assertEqual(hook.received[0][0]["Authorization"], "Bearer lab-key")

    def test_core_only(self):
        r = self.start(lines=line("192.168.56.10") * 3)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[DRY-RUN]", r.stderr)
        self.assertNotIn("Herkunft", r.stderr)
        self.assertFalse(os.path.exists(self.db))

    def test_cloud_without_url_is_rejected(self):
        env = {k: v for k, v in os.environ.items() if k != "SECURITY_GUARD_CLOUD_URL"}
        r = self.start("--cloud-url", env=env)
        self.assertEqual(r.returncode, 2)
        self.assertIn("keine Cloud-URL", r.stderr)

    def test_insecure_cloud_url_is_rejected(self):
        r = self.start("--cloud-url", "http://siem.example.com/events")
        self.assertEqual(r.returncode, 2)
        self.assertIn("https://", r.stderr)

# ====================================================================================================
# Dashboards: gemeinsame Datenschicht
# ====================================================================================================


class DashboardDataTest(unittest.TestCase):
    def setUp(self):
        self.db = os.path.join(tempfile.mkdtemp(), "guard.db")

    def test_missing_database_gives_empty_values_and_hint(self):
        snap = data.snapshot(self.db)
        self.assertEqual(snap["counts"], {"failed": 0, "alert": 0, "blocked": 0, "block_failed": 0})
        self.assertEqual(snap["top"], [])
        self.assertIn("Noch keine Datenbank", snap["error"])
        self.assertFalse(os.path.exists(self.db))  # lesen legt nie eine Datei an

    def test_reads_what_the_guard_writes(self):
        handler = Database(self.db)
        core.log.addHandler(handler)
        self.addCleanup(core.log.removeHandler, handler)
        self.addCleanup(handler.close)
        self.addCleanup(setattr, core.log, "propagate", core.log.propagate)
        core.log.propagate = False
        guard = core.Guard(3, 60, lambda ip: core.block_ip(ip, dry_run=True))
        for t, ip in enumerate(["203.0.113.5"] * 3 + ["198.51.100.1"]):
            guard.feed(f"Failed password for root from {ip} port 22 ssh2", t)
        snap = data.snapshot(self.db)
        self.assertIsNone(snap["error"])
        self.assertEqual(snap["counts"], {"failed": 4, "alert": 1, "blocked": 1, "block_failed": 0})
        self.assertEqual([(r["ip"], r["attempts"]) for r in snap["top"]], [("203.0.113.5", 3), ("198.51.100.1", 1)])
        self.assertEqual(snap["blocked"], [{"ip": "203.0.113.5"}])
        self.assertEqual(snap["recent"][0]["event"], "failed")  # neuestes zuerst
        self.assertEqual(sum(r["attempts"] for r in snap["per_hour"]), 4)

    def test_demo_data(self):
        count = data.seed_demo(self.db, seed=1)
        snap = data.snapshot(self.db)
        self.assertEqual(sum(snap["counts"].values()), count)
        self.assertLessEqual(len(snap["top"]), 5)
        hours = [r["hour"] for r in snap["per_hour"]]
        self.assertEqual(hours, sorted(hours))  # Diagramm von alt nach neu

    def test_broken_database_file(self):
        with open(self.db, "w") as f:
            f.write("keine Datenbank")
        self.assertIn("nicht lesbar", data.snapshot(self.db)["error"])

# ====================================================================================================
# Dashboard Tkinter (braucht eine grafische Oberflaeche)
# ====================================================================================================


@unittest.skipIf(tk is None, "Tkinter nicht installiert (Linux: sudo apt install python3-tk)")
class TkinterDashboardTest(unittest.TestCase):
    def setUp(self):
        try:
            from dashboard_tkinter import Dashboard
            self.app = Dashboard(os.path.join(tempfile.mkdtemp(), "guard.db"))
        except tk.TclError as e:  # z. B. Server ohne Bildschirm
            self.skipTest(f"keine grafische Oberflaeche: {e}")
        self.addCleanup(self.app.destroy)

    def test_renders_demo_data(self):
        data.seed_demo(self.app.db, seed=2)
        snap = data.snapshot(self.app.db)
        self.app.render(snap)
        self.app.update()
        self.assertEqual(self.app.tiles["failed"]["text"], str(snap["counts"]["failed"]))
        self.assertEqual(len(self.app.top.get_children()), len(snap["top"]))
        self.assertEqual(len(self.app.recent.get_children()), len(snap["recent"]))
        self.assertGreater(len(self.app.chart.find_all()), len(snap["per_hour"]))  # Balken plus Beschriftungen

    def test_shows_hint_without_database(self):
        self.app.render(data.snapshot(self.app.db))
        self.assertIn("Noch keine Datenbank", self.app.status["text"])

# ====================================================================================================
# Dashboard Flask (Test-Client, kein echter Server)
# ====================================================================================================


@unittest.skipIf(create_app is None, "Flask nicht installiert (py -m pip install -r requirements.txt)")
class FlaskDashboardTest(unittest.TestCase):
    def setUp(self):
        self.db = os.path.join(tempfile.mkdtemp(), "guard.db")
        self.client = create_app(self.db).test_client()

    def test_page_and_script(self):
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Security Guard - Lagebild", page.data)
        self.assertIn(b'<script src="/app.js">', page.data)
        script = self.client.get("/app.js")
        self.assertEqual(script.mimetype, "text/javascript")

    def test_api_returns_the_shared_snapshot(self):
        data.seed_demo(self.db, seed=3)
        api = self.client.get("/api/snapshot").get_json()
        self.assertEqual(api, data.snapshot(self.db))  # exakt dieselben Zahlen wie Tkinter und Streamlit

    def test_api_without_database(self):
        api = self.client.get("/api/snapshot").get_json()
        self.assertIn("Noch keine Datenbank", api["error"])
        self.assertEqual(api["counts"]["failed"], 0)

    def test_security_headers(self):
        headers = self.client.get("/").headers
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["X-Frame-Options"], "DENY")

    def test_script_never_inserts_html(self):
        self.assertNotIn("innerHTML", FLASK_SCRIPT)  # Logmeldungen koennen Text vom Angreifer enthalten
        self.assertIn("textContent", FLASK_SCRIPT)

# ====================================================================================================
# Dashboard Streamlit (AppTest, kein Browser)
# ====================================================================================================


@unittest.skipIf(AppTest is None, "Streamlit nicht installiert")
class StreamlitDashboardTest(unittest.TestCase):
    def run_app(self, db):
        with mock.patch.dict(os.environ, {"SECURITY_GUARD_DB": db}):
            app = AppTest.from_file(os.path.join(ROOT, "dashboard_streamlit.py"), default_timeout=30).run()
        self.assertFalse(app.exception, app.exception)
        return app

    def test_shows_the_shared_snapshot(self):
        db = os.path.join(tempfile.mkdtemp(), "guard.db")
        data.seed_demo(db, seed=4)
        snap = data.snapshot(db)
        app = self.run_app(db)
        self.assertEqual([m.label for m in app.metric], ["Fehlversuche", "Alarme", "Sperren", "Sperre fehlgeschlagen"])
        self.assertEqual([int(m.value) for m in app.metric], [snap["counts"][e] for e in data.EVENTS])
        self.assertEqual(len(app.dataframe[0].value), len(snap["top"]))
        self.assertEqual(len(app.dataframe[1].value), len(snap["recent"]))

    def test_hint_without_database(self):
        app = self.run_app(os.path.join(tempfile.mkdtemp(), "fehlt.db"))
        self.assertIn("Noch keine Datenbank", app.warning[0].value)


class StreamlitConfigTest(unittest.TestCase):
    def test_safe_defaults(self):
        with open(os.path.join(ROOT, ".streamlit", "config.toml"), "rb") as f:
            config = tomllib.load(f)
        self.assertEqual(config["server"]["address"], "127.0.0.1")  # nicht im Netz erreichbar
        self.assertFalse(config["browser"]["gatherUsageStats"])     # keine Telemetrie


if __name__ == "__main__":
    unittest.main()
