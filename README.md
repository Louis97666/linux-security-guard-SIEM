# 🛡️ Linux Security Guard & Automated SIEM/SOAR

🇩🇪 Deutsch (diese Seite) · 🇬🇧 [English version](README.en.md)

> *Lightweight Python Mini-SIEM & SOAR prototype for real-time SSH/SMB brute-force detection, automated firewall containment, GeoIP enrichment, SQLite logging, live web dashboards and a cloud/webhook connector — stdlib-only core, tested end-to-end including a real cloud delivery path.*
>
> *Ein leichtgewichtiger Python Mini-SIEM-/SOAR-Prototyp zur Echtzeit-Erkennung von SSH-/SMB-Brute-Force-Angriffen, automatisierter Firewall-Eindämmung, GeoIP-Anreicherung, SQLite-Protokollierung, Live-Web-Dashboards und einem Cloud-/Webhook-Connector — stdlib-only im Kern, Ende-zu-Ende getestet inklusive echter Cloud-Zustellung.*

---

## ✅ Status

Vollständig durchgetestet: **16/16 Testfälle bestanden**, darunter Live-Dashboard per SSH-Tunnel, Cloud-Zustellung an einen eigenen Azure-Empfänger, Ausfallverhalten bei Cloud-Unterbrechung und Zustellung an einen echten Internetdienst (Azure Logic App). Details: siehe [`INCIDENT_PLAYBOOK.md`](INCIDENT_PLAYBOOK.md).

---

## 🚀 Features (Funktionen)

| Baustein | Funktion |
|---|---|
| **Core** (`Security_guard_core.py`) | Echtzeit-Log-Analyse (`journalctl`/`auth.log`/Windows-Security-Log/macOS), Brute-Force-Heuristik im gleitenden Zeitfenster, automatische Firewall-Sperre (`ufw`/`iptables`/`netsh`/`pf`), plattformübergreifend (Linux, Windows, macOS) nur mit der Python-Standardbibliothek |
| **Whitelist** (`Security_guard_whitelist.py`) | Admin-IPs/-Netze (CIDR) werden nie gezählt/gesperrt, Datei-Reload live ohne Neustart |
| **GeoIP** (`Security_guard_geoip.py`) | Reichert Sperrmeldungen um Herkunftsland, Provider und AS-Nummer an |
| **SQLite** (`Security_guard_sqlite.py`) | Jedes Ereignis strukturiert in einer lokalen Datenbank, Datenquelle der Dashboards |
| **Cloud-Connector** (`Security_guard_cloud.py`) | Ereignisse per HTTPS-POST an ein beliebiges Cloud-SIEM/Webhook (z. B. Azure Logic App/Sentinel), HTTPS-Pflicht, API-Key nur aus Umgebungsvariable, läuft im Hintergrund-Thread ohne die Erkennung zu verzögern |
| **Dashboards** (Tkinter/Flask/Streamlit) | Identisches Live-Lagebild in drei Varianten: offline-GUI, Web mit JSON-API, datenlastiges Web-UI |

---

## 📋 Compliance & Frameworks

- **ISO/IEC 27001:2022:** Control A.5.24 (Incident Management Planung), A.8.16 (Monitoring Activities)
- **BSI IT-Grundschutz:** Baustein OPS.1.1.5 (Protokollierung), SYS.1.3 (Server unter Linux)

Vollständiges Playbook mit allen 16 Testfällen und Beobachtungen folgt nach interner Gegenlesung.

> **Hinweis:** Das Playbook dient als Beispiel/Nachweis für den Labortest dieses Projekts, nicht als Dokumentation eines echten Incident-Response-Falls.

---

## ⚙️ Quickstart (Schnellstart)

```bash
git clone https://github.com/Louis97666/linux-security-guard-SIEM.git
cd linux-security-guard-SIEM
```

Nur Core + Module: keine Installation nötig (reine Standardbibliothek).
Für die Web-Dashboards (Flask/Streamlit) zusätzlich:

```bash
py -m pip install -r requirements.txt          # Windows
python3 -m pip install -r requirements.txt     # Linux/macOS
```

**Starten** (Windows: `py`, Linux/macOS: `python3`):

```bash
py Security_guard.py --dry-run                              # nur Core, nichts sperren
py Security_guard.py --whitelist --geoip --db --dry-run      # Core + Whitelist + GeoIP + SQLite
py Security_guard.py --db --cloud-url                        # + Cloud, URL/Key aus Umgebungsvariablen
```

Jedes Modul lässt sich auch einzeln starten (`Security_guard_<modul>.py`). Für eine scharfe Sperre (ohne `--dry-run`) werden Admin-/Root-Rechte benötigt.

**Dashboards:**

```bash
py dashboard_data.py --demo        # Demo-Daten erzeugen, falls noch keine echten Events vorliegen
py dashboard_tkinter.py            # Offline-GUI
py dashboard_flask.py              # http://127.0.0.1:5000
py -m streamlit run dashboard_streamlit.py   # http://127.0.0.1:8501
```

Alle drei lesen dieselbe SQLite-Datenbank und zeigen garantiert identische Zahlen.

---

## 🧪 Tests

```bash
py -m unittest -v
```

Fehlen Flask/Streamlit/Tkinter lokal, werden die jeweiligen Tests übersprungen statt abzubrechen.

---

## 📄 Documentation / Dokumentation

Siehe [`INCIDENT_PLAYBOOK.md`](INCIDENT_PLAYBOOK.md) für Scope, Compliance-Einordnung und den Incident-Lifecycle. Das vollständige Testprotokoll (16 Testfälle, Lab-Setup, Beobachtungen) wird nach Gegenlesung ergänzt.

---

## 📜 License

Noch nicht festgelegt.
