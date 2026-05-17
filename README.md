# 🛡️ TriadSec — Autonomous Security Incident Responder

An AI-powered, multi-agent cybersecurity incident triage system built with [Google Agent Development Kit (ADK)](https://google.github.io/adk-docs/). TriadSec autonomously analyzes raw security logs, enriches Indicators of Compromise (IOCs) with real-time threat intelligence, and generates executive-level incident reports — all in seconds.

---

## ✨ Features

- **🔍 Automated IOC Extraction** — Regex-powered parsing of IPv4/IPv6 addresses, FQDNs, MD5/SHA256 hashes, and timestamps from raw, unstructured log text
- **🌐 Real-Time Threat Intelligence** — Automated OSINT lookups using Google Search to classify IOCs as Malicious, Suspicious, or Benign
- **📝 Executive Report Generation** — Structured incident reports with risk levels, IOC summary tables, threat assessments, and actionable recommendations
- **🤖 Multi-Agent Architecture** — Four specialized agents coordinated by a sequential orchestrator, each with a focused responsibility
- **⚡ Zero Manual Analysis** — Paste a log, get a complete incident report. No manual triage required.

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────┐
│              IncidentCommander                       │
│              (SequentialAgent)                        │
│                                                      │
│  ┌──────────────┐  ┌──────────────┐  ┌────────────┐ │
│  │ LogAnalyzer  │→ │ ThreatIntel  │→ │  Report    │ │
│  │    Agent     │  │    Agent     │  │ Generator  │ │
│  │              │  │              │  │   Agent    │ │
│  │ extract_iocs │  │google_search │  │  (LLM)    │ │
│  │   (regex)    │  │  (built-in)  │  │           │ │
│  └──────────────┘  └──────────────┘  └────────────┘ │
│                                                      │
│  output_key:        output_key:       output_key:    │
│  extracted_iocs  →  threat_intel   →  incident_report│
└─────────────────────────────────────────────────────┘
```

### Agent Details

| Agent | Role | Tool | Description |
|-------|------|------|-------------|
| **IncidentCommander** | Orchestrator | — | `SequentialAgent` that coordinates the pipeline in strict order |
| **LogAnalyzerAgent** | SOC Tier-1 Log Parser | `extract_iocs` (custom) | Extracts IPs, domains, file hashes, and timestamps using regex |
| **ThreatIntelAgent** | Threat Intelligence Specialist | `google_search` (built-in) | Looks up each IOC against threat feeds, blocklists, and advisories |
| **ReportGeneratorAgent** | Incident Report Writer | *(LLM-only)* | Synthesizes findings into a structured executive incident report |

### Data Flow

State is passed automatically between agents using ADK's `output_key` mechanism:

1. **LogAnalyzerAgent** → writes `extracted_iocs` to session state
2. **ThreatIntelAgent** → reads `{extracted_iocs}`, writes `threat_intel`
3. **ReportGeneratorAgent** → reads `{extracted_iocs}` + `{threat_intel}`, produces final report

---

## 🚀 Quick Start

### Prerequisites

- Python 3.9+ ([Download](https://www.python.org/downloads/))
- A Google Gemini API Key ([Get one here](https://aistudio.google.com/apikey))

### Installation

```bash
# 1. Clone the repo
git clone https://github.com/Vrishinram/-TriadSec.git
cd TriadSec

# 2. Create and activate virtual environment
python -m venv .venv

# Windows
.venv\Scripts\Activate.ps1

# macOS/Linux
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure your API key
# Create a .env file in the project root:
echo "GOOGLE_API_KEY=your_api_key_here" > .env
echo "GOOGLE_GENAI_USE_VERTEXAI=FALSE" >> .env
```

### Running

**Web UI (recommended):**
```bash
adk web
```
Open [http://localhost:8000](http://localhost:8000), select `incident_responder`, and paste a security log.

**CLI:**
```bash
adk chat incident_responder
```

---

## 🧪 Testing with Sample Data

A realistic multi-source security log is included at `sample_logs/sample_alert.txt`. It contains:

- 🔥 Firewall block entries with scanning IPs
- 🌐 DNS queries to suspicious C2 domains
- 🦠 Endpoint malware detection with MD5/SHA256 hashes
- 📊 SIEM correlation event tying it all together

Paste its contents into the agent to see the full pipeline in action.

### Expected Output

The system will:
1. **Extract** ~7 IPs, 3+ domains, 2 file hashes, and multiple timestamps
2. **Research** each IOC via Google Search for threat intelligence
3. **Generate** a report with risk level, IOC table, threat assessment, and recommended actions

---

## 📁 Project Structure

```
TriadSec/
├── incident_responder/          # ADK agent package
│   ├── __init__.py              # Exports root_agent for ADK discovery
│   ├── agent.py                 # Agent definitions + SequentialAgent orchestrator
│   ├── prompts.py               # Centralized instruction prompts
│   └── tools/
│       ├── __init__.py
│       └── log_parser.py        # Custom regex IOC extraction tool
├── sample_logs/
│   └── sample_alert.txt         # Realistic test data
├── .env                         # API key (not committed — in .gitignore)
├── .gitignore
├── requirements.txt
├── setup.ps1                    # Windows one-click setup script
└── README.md
```

---

## 🔧 IOC Extraction Capabilities

The custom `extract_iocs` tool supports:

| IOC Type | Pattern | Example |
|----------|---------|---------|
| IPv4 | Dotted-quad notation | `203.0.113.45` |
| IPv6 | Full and compressed forms | `2001:db8::1` |
| FQDN | Multi-label domains with TLD | `malware-c2.evil.xyz` |
| MD5 Hash | 32 hex characters | `d41d8cd98f00b204...` |
| SHA256 Hash | 64 hex characters | `e3b0c44298fc1c14...` |
| Timestamps | ISO 8601, syslog, common formats | `2025-06-15T14:30:00Z` |

Includes false-positive filtering for common domains (google.com, github.com, etc.) and file extensions (.py, .exe, etc.).

---

## 🛠️ Tech Stack

- **[Google ADK](https://google.github.io/adk-docs/)** — Agent Development Kit for multi-agent orchestration
- **[Gemini 2.5 Flash](https://ai.google.dev/)** — LLM powering all agents
- **[Google Search](https://google.github.io/adk-docs/)** — Built-in ADK tool for real-time threat intelligence
- **Python 3.12** — Core runtime

---

## 📄 License

This project is open source and available under the [MIT License](LICENSE).

---

## 👤 Author

**Vrishin Ram**
- GitHub: [@Vrishinram](https://github.com/Vrishinram)
- Email: vrishinram4646@gmail.com

---

> Built with ❤️ using Google Agent Development Kit
