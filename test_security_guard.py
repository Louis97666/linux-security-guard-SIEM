"""Tests fuer den gemeinsamen Start mit allen Modulen. Ausfuehren: python -m unittest -v"""
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from test_security_guard_cloud import Webhook

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "Security_guard.py")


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
        return subprocess.run([sys.executable, SCRIPT, "--log", "-", "--dry-run", "--audit",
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


if __name__ == "__main__":
    unittest.main()
