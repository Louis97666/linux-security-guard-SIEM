# 🛡️ Linux Security Guard & Automated SIEM/SOAR

🇬🇧 English (this page) · 🇩🇪 [Deutsche Version](README.md)

> *Lightweight Python Mini-SIEM & SOAR prototype for real-time SSH/SMB brute-force detection, automated firewall containment, GeoIP enrichment, SQLite logging, live web dashboards and a cloud/webhook connector — stdlib-only core, tested end-to-end including a real cloud delivery path.*

---

## ✅ Status

Fully tested: **16/16 test cases passed**, including a live dashboard over an SSH tunnel, cloud delivery to a self-hosted Azure receiver, resilience behavior during a cloud outage, and delivery to a real internet service (Azure Logic App). Details: see [`INCIDENT_PLAYBOOK.md`](INCIDENT_PLAYBOOK.md).

---

## 🚀 Features

| Component | Function |
|---|---|
| **Core** (`Security_guard_core.py`) | Real-time log analysis (`journalctl`/`auth.log`/Windows Security log/macOS), sliding-window brute-force heuristic, automated firewall block (`ufw`/`iptables`/`netsh`/`pf`), cross-platform (Linux, Windows, macOS) using only the Python standard library |
| **Whitelist** (`Security_guard_whitelist.py`) | Admin IPs/networks (CIDR) are never counted or blocked, file is reloaded live without a restart |
| **GeoIP** (`Security_guard_geoip.py`) | Enriches block alerts with country of origin, provider and AS number |
| **SQLite** (`Security_guard_sqlite.py`) | Every event stored in a structured local database, the data source for the dashboards |
| **Cloud connector** (`Security_guard_cloud.py`) | Forwards events as HTTPS POST to any cloud SIEM/webhook (e.g. Azure Logic App/Sentinel), HTTPS enforced, API key only from an environment variable, runs in a background thread so it never delays detection |
| **Dashboards** (Tkinter/Flask/Streamlit) | Identical live situational overview in three variants: offline GUI, web with JSON API, data-centric web UI |

---

## 📋 Compliance & Frameworks

- **ISO/IEC 27001:2022:** Control A.5.24 (Incident Management Planning and Preparation), A.8.16 (Monitoring Activities)
- **BSI IT-Grundschutz:** Baustein OPS.1.1.5 (Logging), SYS.1.3 (Server unter Linux)

The full playbook with all 16 test cases and observations follows after internal review.

> **Note:** The playbook serves as a sample/evidence from this project's lab testing, not as documentation of a real incident response case.

---

## ⚙️ Quickstart

```bash
git clone https://github.com/Louis97666/linux-security-guard-SIEM.git
cd linux-security-guard-SIEM
```

Core + modules only: no installation needed (pure standard library).
For the web dashboards (Flask/Streamlit) additionally:

```bash
py -m pip install -r requirements.txt          # Windows
python3 -m pip install -r requirements.txt     # Linux/macOS
```

**Run** (Windows: `py`, Linux/macOS: `python3`):

```bash
py Security_guard.py --dry-run                              # core only, no blocking
py Security_guard.py --whitelist --geoip --db --dry-run      # core + whitelist + GeoIP + SQLite
py Security_guard.py --db --cloud-url                        # + cloud, URL/key from environment variables
```

Every module can also be started on its own (`Security_guard_<module>.py`). A live block (without `--dry-run`) requires admin/root privileges.

**Dashboards:**

```bash
py dashboard_data.py --demo        # generate demo data if no real events exist yet
py dashboard_tkinter.py            # offline GUI
py dashboard_flask.py              # http://127.0.0.1:5000
py -m streamlit run dashboard_streamlit.py   # http://127.0.0.1:8501
```

All three read the same SQLite database and are guaranteed to show identical numbers.

---

## 🧪 Tests

```bash
py -m unittest -v
```

If Flask/Streamlit/Tkinter are missing locally, the respective tests are skipped instead of failing the run.

---

## 📄 Documentation

See [`INCIDENT_PLAYBOOK.md`](INCIDENT_PLAYBOOK.md) for scope, compliance mapping and the incident lifecycle. The full test protocol (16 test cases, lab setup, observations) will be added after review.

---

## 📜 License

Not yet decided.
