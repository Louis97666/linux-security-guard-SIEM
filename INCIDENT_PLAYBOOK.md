# 📘 Incident Response Playbook: SSH Brute-Force & Automated Containment

> **Language Notice:** This document is maintained in both English and German to align with international security engineering standards and local GRC frameworks (ISO 27001 / BSI IT-Grundschutz).

---

## Overview & Scope (English)

### 1. Purpose
This playbook defines the Standard Operating Procedure (SOP) for detecting, containing, and documenting unauthorized login attempts (Brute-Force attacks) against SSH and SMB/RDP services. Its main goal is to ensure a fast, structured, and repeatable incident response process.

### 2. Scope & Target Audience
- **Target Systems:** Linux servers running SSH, and Windows systems exposed via SMB/RDP (Event ID 4625).
- **Modules in scope:** Core detection engine, IP whitelisting, GeoIP enrichment, SQLite logging, cloud/webhook connector, and the Tkinter/Flask/Streamlit dashboards.
- **Target Audience:** Blue Team operators, SOC analysts, System Administrators, and automated response scripts (SOAR).

> **Note:** A full, detailed Incident Response Playbook (test environment, all 16 lab test cases with evidence, observations, control mapping, action plan) has been drafted and is going through internal review (IT course + a second reviewer). It will be added to this repository once that review is complete.

### 3. Compliance & Framework Alignment
- **ISO/IEC 27001:2022:** 
  - *Control A.5.24* (Information Security Incident Management Planning and Preparation)
  - *Control A.8.16* (Monitoring Activities)
- **BSI IT-Grundschutz:**
  - *Baustein OPS.1.1.5* (Protokollierung / Logging)
  - *Baustein SYS.1.3* (Server unter Linux)

---

## Übersicht & Geltungsbereich (Deutsch)

### 1. Zweck
Dieses Playbook definiert die Standardarbeitsanweisung (SOP) zur Erkennung, Eindämmung und Dokumentation unbefugter Anmeldeversuche (Brute-Force-Angriffe) auf SSH- und SMB/RDP-Dienste. Ziel ist ein schneller, strukturierter und wiederholbarer Incident-Response-Prozess.

### 2. Geltungsbereich & Zielgruppe
- **Zielsysteme:** Linux-Server mit SSH sowie Windows-Systeme mit SMB/RDP (Ereignis 4625).
- **Module im Geltungsbereich:** Core-Erkennung, IP-Whitelisting, GeoIP-Anreicherung, SQLite-Protokollierung, Cloud-/Webhook-Connector sowie die Tkinter-/Flask-/Streamlit-Dashboards.
- **Zielgruppe:** Blue Team Operatoren, SOC-Analysten, Systemadministratoren sowie automatisierte Response-Skripte (SOAR).

> **Hinweis:** Ein vollständiges, detailliertes Incident-Response-Playbook (Testumgebung, alle 16 Labortestfälle mit Nachweisen, Beobachtungen, Control-Mapping, Maßnahmenplan) ist bereits erstellt und wird aktuell gegengelesen (IT-Kurs sowie eine weitere Person). Es wird nach Abschluss dieser Prüfung in dieses Repository aufgenommen.

### 3. Compliance & Standards-Referenz
- **ISO/IEC 27001:2022:**
  - *Control A.5.24* (Incident Management Planung & Vorbereitung)
  - *Control A.8.16* (Überwachungsaktivitäten / Monitoring)
- **BSI IT-Grundschutz:**
  - *Baustein OPS.1.1.5* (Protokollierung)
  - *Baustein SYS.1.3* (Server unter Linux)

---

## 🔄 Incident Lifecycle (Phasen-Übersicht / Phase Overview)


| 1. DETECT 🔍 | 2. CONTAIN 🛑 | 3. REPORT 📑 | 4. RECOVER 🔄 |
| :--- | :--- | :--- | :--- |
| **Log Analysis** | **Firewall Block** | **Audit Log & Alert** | **Review & Cleanup** |
| Real-time parsing of `/var/log/auth.log` / `journalctl` (Linux) or the Windows Security log (SMB/RDP) | Automated IP block via `ufw` (Linux) or `netsh` (Windows) | Local audit log, SQLite database, dashboards, and optional cloud/webhook delivery | Incident review & false-positive check |
