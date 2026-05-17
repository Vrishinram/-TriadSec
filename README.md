# TriadSec — Autonomous Security Incident Responder

A multi-agent cybersecurity incident triage system built with [Google ADK](https://google.github.io/adk-docs/).

## Architecture

A **SequentialAgent** orchestrator coordinates three specialized sub-agents:

| Step | Agent | Role | Tool |
|------|-------|------|------|
| 1 | **LogAnalyzerAgent** | SOC Tier-1 Log Parser | Custom `extract_iocs` regex tool |
| 2 | **ThreatIntelAgent** | Threat Intelligence Specialist | `google_search` (built-in) |
| 3 | **ReportGeneratorAgent** | Incident Report Writer | *(LLM only)* |

Data flows automatically between agents via ADK session state (`output_key` → `{key}` templates).

## Quick Start

### 1. Create a virtual environment

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS/Linux
source .venv/bin/activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure your API key

Edit `.env` and replace the placeholder with your [Google AI Studio](https://aistudio.google.com/apikey) API key:

```
GOOGLE_API_KEY=your_actual_key_here
```

### 4. Run the agent

**Web UI (recommended):**
```bash
adk web
```
Then open `http://localhost:8000`, select `incident_responder`, and paste a security log.

**CLI:**
```bash
adk chat incident_responder
```

## Testing with Sample Data

A sample multi-source security log is provided at `sample_logs/sample_alert.txt`. Paste its contents into the agent to see the full pipeline in action.

The sample includes firewall blocks, DNS queries to suspicious domains, endpoint malware alerts with file hashes, and a SIEM correlation event.

## Project Structure

```
TriadSec/
├── incident_responder/        # ADK agent package
│   ├── __init__.py            # Exports root_agent
│   ├── agent.py               # Agent definitions + SequentialAgent
│   ├── prompts.py             # Centralized agent instructions
│   └── tools/
│       ├── __init__.py
│       └── log_parser.py      # Regex IOC extraction tool
├── sample_logs/
│   └── sample_alert.txt       # Test data
├── .env                       # API key (not committed)
├── requirements.txt
└── README.md
```
