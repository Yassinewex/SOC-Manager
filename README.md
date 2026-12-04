# 🛡️ SOC Manager — Overview

## 📌 Overview
**SOC Manager** is a web-based Security Operations Center (SOC) management and monitoring platform built with Python. It centralizes security alert monitoring, triage workflows, ticketing, and incident response alongside Linux and Windows log analysis, network traffic and PCAP inspection, threat intelligence integrations (**Wazuh** & **MISP**), **MITRE ATT&CK** and **NIST** mapping, sample lab/demo datasets, automated PDF reporting, Docker support, and automated tests.

---

## ✨ Key Features
- 🚨 **Alerting, Triage, Tickets & Incidents:** Centralized alert tracking, structured triage workflows, ticket management, and incident lifecycle handling.
- 📜 **Logs, Windows Events & PCAP Analysis:** Inspection of Linux/Windows logs and unusual log activity, plus PCAP capture, deep packet analysis, IDS detection rules, and network statistics.
- 🕵️ **Threat Intelligence & External Connectors:** Integration clients and synchronization for **Wazuh** and **MISP**, IOC management, and threat intelligence workflows.
- 🧭 **Frameworks, Scenarios, Samples & PDF Reports:** **MITRE ATT&CK** and **NIST** modules, attack/response scenarios, sample datasets/generators (`samples/`), seeding scripts (`seed.py`, `seed_demo.py`), lab/architecture docs (`docs/`), and PDF report generation.
- 🐳 **Docker & Automated Testing:** Containerized setup via `Dockerfile` and `docker-compose.yaml`, plus a `pytest` suite under `tests/`.

---

## 🗂️ Project Structure
```text
socmanager/
├── run.py                  # Application entry point
├── config.py               # Configuration settings
├── sync_wazuh.py           # Wazuh synchronization script
├── seed.py / seed_demo.py  # Database & demo seeding scripts
├── requirements.txt        # Production dependencies
├── requirements-dev.txt    # Development & test dependencies
├── Dockerfile              # Docker image definition
├── docker-compose.yaml     # Multi-container orchestration
├── .env.example            # Example environment variables
├── app/                    # Core web application & security modules
│   ├── main.py             # Main application setup & routing
│   ├── api.py              # API endpoints
│   ├── auth.py             # Authentication
│   ├── security.py         # Security helpers
│   ├── models.py           # Data models
│   ├── alertes.py          # Alerts handling
│   ├── triage.py           # Alert triage logic
│   ├── tickets.py          # Ticket management
│   ├── incidents.py        # Incident management
│   ├── equipements.py      # Assets / equipment management
│   ├── collecte.py         # Data / log collection
│   ├── logs.py             # Log management & analysis
│   ├── winlogs.py          # Windows logs handling
│   ├── pcap.py             # PCAP handling
│   ├── pcap_analyzer.py    # Deep PCAP analysis
│   ├── ids.py              # Intrusion detection logic
│   ├── stats.py            # Metrics & statistics
│   ├── threat_intel.py     # Threat intelligence logic
│   ├── misp_client.py      # MISP integration client
│   ├── wazuh_client.py     # Wazuh API client
│   ├── wazuh_sync.py       # Wazuh sync service
│   ├── mitre.py            # MITRE ATT&CK module
│   ├── nist.py             # NIST framework module
│   ├── scenarios.py        # Scenarios module
│   ├── rapports.py         # Reporting logic
│   ├── pdf_report.py       # PDF report generator
│   ├── nettoyage.py        # Cleanup utilities
│   ├── utils.py            # General utilities
│   └── templates/          # HTML Jinja/web templates
├── docs/                   # Documentation (ARCHITECTURE.md, LABO.md, SCENARIOS.md)
├── samples/                # Sample PCAP, logs, JSON datasets & generators
└── tests/                  # Automated test suite (pytest)
```

---

## 🚀 Installation & Usage
1. **Clone the repository and enter the project directory:**
```bash
git clone [https://github.com/Yassinewex/SOC-Manager.git](https://github.com/Yassinewex/SOC-Manager.git)
cd SOC-Manager
```

2. **Install Python dependencies:**
```bash
pip install -r requirements.txt
```

3. **Create your `.env` file from the example template:**
```bash
cp .env.example .env
```
*(Edit `.env` with your local settings and keep real credentials/API keys out of Git.)*

4. **Optional — Seed sample/demo data or sync Wazuh:**
```bash
python seed.py
python seed_demo.py
python sync_wazuh.py
```

5. **Run the application locally:**
```bash
python run.py
```

6. **Or run with Docker Compose (requires Docker & Docker Compose installed):**
```bash
docker compose up --build
```

---

## 🧪 Running Tests
Install test dependencies and run `pytest`:
```bash
pip install -r requirements-dev.txt
pytest
```
