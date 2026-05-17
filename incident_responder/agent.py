"""
Agent definitions for the Autonomous Security Incident Responder.

Defines three specialized LlmAgents orchestrated by a SequentialAgent:
  1. LogAnalyzerAgent  — Extracts IOCs from raw logs using a custom tool
  2. ThreatIntelAgent  — Enriches IOCs with threat intelligence via google_search
  3. ReportGeneratorAgent — Produces an executive incident report

The SequentialAgent (IncidentCommander) executes them in strict order,
passing data between agents via session state (output_key / {key} templates).
"""

from google.adk.agents import LlmAgent, SequentialAgent
from google.adk.tools import google_search

from .tools.log_parser import extract_iocs
from .prompts import (
    LOG_ANALYZER_PROMPT,
    THREAT_INTEL_PROMPT,
    REPORT_GENERATOR_PROMPT,
)

# ---------------------------------------------------------------------------
# Model configuration
# ---------------------------------------------------------------------------
MODEL_ID = "gemini-2.5-flash"

# ---------------------------------------------------------------------------
# Agent 1: Log Analyzer — SOC Tier-1 Log Parser
# ---------------------------------------------------------------------------
# Uses the custom extract_iocs FunctionTool to pull IOCs from raw text.
# Saves its output to session state under "extracted_iocs".
log_analyzer_agent = LlmAgent(
    name="LogAnalyzerAgent",
    model=MODEL_ID,
    description=(
        "SOC Tier-1 Log Parser that extracts Indicators of Compromise "
        "(IOCs) including IPs, domains, hashes, and timestamps from raw "
        "security log text."
    ),
    instruction=LOG_ANALYZER_PROMPT,
    tools=[extract_iocs],
    output_key="extracted_iocs",
)

# ---------------------------------------------------------------------------
# Agent 2: Threat Intel — Threat Intelligence Specialist
# ---------------------------------------------------------------------------
# Reads {extracted_iocs} from session state, uses google_search to look up
# each IOC's reputation, and classifies them as Malicious/Suspicious/Benign.
# Saves its output to session state under "threat_intel".
threat_intel_agent = LlmAgent(
    name="ThreatIntelAgent",
    model=MODEL_ID,
    description=(
        "Threat Intelligence Specialist that researches IOCs using open-source "
        "intelligence and classifies them by threat level."
    ),
    instruction=THREAT_INTEL_PROMPT,
    tools=[google_search],
    output_key="threat_intel",
)

# ---------------------------------------------------------------------------
# Agent 3: Report Generator — Incident Report Writer
# ---------------------------------------------------------------------------
# Reads {extracted_iocs} and {threat_intel} from session state and produces
# a structured executive-level incident report.
report_generator_agent = LlmAgent(
    name="ReportGeneratorAgent",
    model=MODEL_ID,
    description=(
        "Incident Report Writer that synthesizes IOC data and threat "
        "intelligence into a comprehensive executive incident summary."
    ),
    instruction=REPORT_GENERATOR_PROMPT,
    output_key="incident_report",
)

# ---------------------------------------------------------------------------
# Orchestrator: Incident Commander (SequentialAgent)
# ---------------------------------------------------------------------------
# Executes the three sub-agents in strict order:
#   LogAnalyzerAgent → ThreatIntelAgent → ReportGeneratorAgent
# The SequentialAgent handles all state management automatically.
root_agent = SequentialAgent(
    name="IncidentCommander",
    description=(
        "Cyber Security Incident Commander that orchestrates the triage and "
        "investigation of reported security incidents. Coordinates a log parser, "
        "threat intelligence lookup, and report generator in a sequential pipeline."
    ),
    sub_agents=[
        log_analyzer_agent,
        threat_intel_agent,
        report_generator_agent,
    ],
)
