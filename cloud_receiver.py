#!/usr/bin/env python3
"""Minimaler Cloud-Empfaenger fuer den Security-Guard-Connector (T14/T15, Testlabor).

Nimmt die vom Connector (Security_guard_cloud.py) per HTTPS-POST gesendeten JSON-Ereignisse
entgegen, prueft den Bearer-Key und schreibt jedes Ereignis in Konsole + Logdatei.
Stdlib-only, kein Flask noetig. Fuer HTTPS siehe Hinweis am Dateiende.
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY_ENV = "RECEIVER_KEY"
LOG_FILE = "cloud_receiver_eingegangen.log"


class Handler(BaseHTTPRequestHandler):
    key = None  # wird in main() gesetzt

    def log_message(self, fmt, *args):
        pass  # eigenes Logging unten, Standardausgabe der Basisklasse unterdruecken

    def _unauthorized(self):
        self.send_response(401)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        if self.key:
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {self.key}":
                print(f"[{self._now()}] ABGELEHNT (falscher/fehlender Key) von {self.client_address[0]}")
                self._unauthorized()
                return

        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b""
        try:
            event = json.loads(raw)
        except json.JSONDecodeError:
            event = {"_raw": raw.decode(errors="replace")}

        line = f"[{self._now()}] von {self.client_address[0]}: {json.dumps(event, ensure_ascii=False)}"
        print(line)
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")

        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    @staticmethod
    def _now():
        return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="0.0.0.0", help="Bind-Adresse (Standard: alle Interfaces)")
    parser.add_argument("--port", type=int, default=8443, help="Port (Standard: 8443)")
    parser.add_argument("--key", default=os.environ.get(KEY_ENV), help=f"Erwarteter Bearer-Key (oder Umgebungsvariable {KEY_ENV})")
    args = parser.parse_args(argv)

    if not args.key:
        print(f"WARNUNG: kein Key gesetzt (--key oder {KEY_ENV}) - jede Anfrage wird angenommen, nur fuer kurze Tests geeignet.", file=sys.stderr)

    Handler.key = args.key
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Empfaenger laeuft auf http://{args.host}:{args.port} - Ereignisse werden nach {LOG_FILE} geschrieben.")
    print("Fuer echtes HTTPS siehe Hinweis im Quelltext (Caddy als Reverse-Proxy).")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())

# --- Hinweis zu HTTPS ---
# Der Security-Guard-Connector (check_url in Security_guard_cloud.py) verlangt https://,
# ausser bei localhost. Dieser Empfaenger selbst spricht nur HTTP, damit kein Zertifikat
# im Code verwaltet werden muss. Fuer einen echten Test mit gueltigem HTTPS auf der Azure-VM:
#
#   1. Caddy installieren (ein Befehl, macht automatisch Let's-Encrypt-TLS):
#        sudo apt install -y caddy
#   2. /etc/caddy/Caddyfile z. B. so:
#        <deine-vm-ip>.sslip.io {
#            reverse_proxy 127.0.0.1:8443
#        }
#      (sslip.io loest <ip>.sslip.io automatisch auf die eingebettete IP auf -
#       keine eigene Domain noetig, Caddy holt sich dafuer automatisch ein Zertifikat.)
#   3. sudo systemctl reload caddy
#   4. Cloud-URL fuer den Connector: https://<deine-vm-ip>.sslip.io/
#
# So bleibt check_url() unveraendert streng (nur echtes HTTPS, kein Klartext-Key ueber
# das Netz) und der Empfaenger selbst bleibt simpel.
