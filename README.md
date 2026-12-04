cat << 'EOF' > README.md
# 🛡️ SOC Manager — Overview

## 📌 Overview
**SOC Manager** is a web-based Security Operations Center (SOC) management and monitoring application built with Python. It centralizes security alerts, triage workflows, ticketing, and incident response while supporting Linux/Windows log inspection, network traffic & PCAP analysis, threat intelligence integration (**Wazuh** & **MISP**), **MITRE ATT&CK** and **NIST** alignment, automated PDF reporting, and Docker deployment.

---

## ✨ Key Features
- 🚨 **Alerting, Triage, Tickets & Incidents:** Centralized alert monitoring, triage workflows, ticket tracking, and full incident lifecycle management.
- 📜 **Logs & Network / PCAP Analysis:** Collection and inspection of Linux/Windows logs and unusual activity, alongside PCAP capture, deep packet analysis, IDS rules, and network statistics.
- 🕵️ **Threat Intelligence & Integrations:** Connectors and synchronization support for **Wazuh** and **MISP**, plus IOC management and threat intelligence workflows.
- 🧭 **Frameworks, Scenarios & PDF Reporting:** Built-in views and mapping for **MITRE ATT&CK**, **NIST**, attack/response scenarios, sample lab datasets, and automated PDF report generation.
- 🐳 **Containerization & Automated Testing:** Ready out of the box with `Dockerfile`, `docker-compose.yaml`, and a comprehensive `pytest` test suite.

---

## 🗂️ Project Structure
socmanager/
├── run.py                  # Application entry point
├── config.py               # Configuration settings
├── sync_wazuh.py           # Wazuh synchronization script
├── seed.py / seed_demo.py  # Database & demo seeding scripts
├── requirements.txt        # Production dependencies
├── requirements-dev.txt    # Development / test dependencies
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
├── docs/                   # Documentation (ARCHITECTURE, LABO, SCENARIOS)
├── samples/                # Sample PCAP, logs, JSON datasets & generators
└── tests/                  # Automated test suite (pytest)

---

## 🚀 Installation & Usage
1. Clone the repository and enter the project directory:
   git clone <YOUR_REPO_URL>
   cd socmanager

2. Install dependencies:
   pip install -r requirements.txt

3. Configure environment variables:
   cp .env.example .env

4. Run the application:
   python run.py

   Or deploy using Docker Compose:
   docker compose up --build

---

## 🧪 Running Tests
pip install -r requirements-dev.txt
pytest
EOF
```[cite: 7]
