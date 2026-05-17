"""
Custom IOC (Indicators of Compromise) extraction tool for the LogAnalyzerAgent.

Uses regex patterns to extract IPv4/IPv6 addresses, FQDNs, file hashes (MD5/SHA256),
and timestamps from raw, unstructured security log text.
"""

import re
import json
from typing import Optional


# --- Regex Patterns ---

# IPv4: matches dotted-quad notation (e.g., 192.168.1.1)
IPV4_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)

# IPv6: matches full and common compressed forms
IPV6_PATTERN = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"            # Full form
    r"|\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b"                          # Trailing ::
    r"|\b::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}\b"        # Leading ::
    r"|\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b"         # :: in middle
)

# FQDN: at least two labels separated by dots, TLD of 2+ alpha chars
FQDN_PATTERN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)"
    r"+[a-zA-Z]{2,}\b"
)

# MD5 hash: exactly 32 hex characters (word-boundary delimited)
MD5_PATTERN = re.compile(r"\b[a-fA-F0-9]{32}\b")

# SHA256 hash: exactly 64 hex characters (word-boundary delimited)
SHA256_PATTERN = re.compile(r"\b[a-fA-F0-9]{64}\b")

# Timestamps: ISO 8601 and common syslog formats
TIMESTAMP_PATTERNS = [
    # ISO 8601 (e.g., 2025-06-15T14:30:00Z or 2025-06-15T14:30:00+05:30)
    re.compile(
        r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b"
    ),
    # Syslog format (e.g., Jun 15 14:30:00 or Jun  5 14:30:00)
    re.compile(
        r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"
    ),
    # Common date-time (e.g., 2025-06-15 14:30:00)
    re.compile(r"\b\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\b"),
]

# Domains to filter out — common false positives from stack traces, configs, etc.
DOMAIN_ALLOWLIST_EXCLUSIONS = {
    "google.com", "googleapis.com", "github.com", "python.org",
    "microsoft.com", "windows.com", "ubuntu.com", "debian.org",
    "stackoverflow.com", "example.com", "example.org", "example.net",
    "localhost.localdomain", "schema.org", "w3.org", "xml.org",
}

# File extensions that are not domains
FALSE_POSITIVE_EXTENSIONS = {
    ".py", ".js", ".ts", ".go", ".rs", ".java", ".c", ".cpp", ".h",
    ".json", ".xml", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
    ".log", ".txt", ".md", ".rst", ".html", ".css", ".csv", ".sql",
    ".exe", ".dll", ".so", ".bin", ".dat", ".tmp", ".bak",
}


def _is_false_positive_domain(domain: str) -> bool:
    """Check if a domain is a known false positive."""
    domain_lower = domain.lower()

    # Check against exclusion list
    if domain_lower in DOMAIN_ALLOWLIST_EXCLUSIONS:
        return True

    # Check if it looks like a filename with an extension
    for ext in FALSE_POSITIVE_EXTENSIONS:
        if domain_lower.endswith(ext):
            return True

    return False


def _extract_hashes(text: str) -> list[str]:
    """
    Extract file hashes, distinguishing SHA256 (64 chars) from MD5 (32 chars).
    SHA256 matches are found first and their positions are excluded from MD5 matching.
    Returns deduplicated list of all hashes.
    """
    hashes = []

    # Find SHA256 first (64 hex chars)
    sha256_matches = SHA256_PATTERN.findall(text)
    sha256_positions = set()
    for match in SHA256_PATTERN.finditer(text):
        sha256_positions.update(range(match.start(), match.end()))
    hashes.extend(sha256_matches)

    # Find MD5 (32 hex chars) — exclude substrings of SHA256 matches
    for match in MD5_PATTERN.finditer(text):
        if match.start() not in sha256_positions:
            hashes.append(match.group())

    return list(set(hashes))


def extract_iocs(raw_log_text: str) -> dict:
    """
    Extract Indicators of Compromise (IOCs) from raw security log text.

    Parses unstructured log text and extracts IPv4/IPv6 addresses,
    fully qualified domain names (FQDNs), file hashes (MD5 and SHA256),
    and timestamps. Returns a structured JSON-compatible dictionary.

    Args:
        raw_log_text: The raw, unstructured security log text to analyze.

    Returns:
        A dictionary with extracted IOCs in the format:
        {
            "ips": ["list of IP addresses"],
            "domains": ["list of domains"],
            "hashes": ["list of file hashes"],
            "timestamps": ["list of timestamps"]
        }
    """
    if not raw_log_text or not raw_log_text.strip():
        return {"ips": [], "domains": [], "hashes": [], "timestamps": []}

    # --- Extract IPs ---
    ipv4_matches = IPV4_PATTERN.findall(raw_log_text)
    ipv6_matches = IPV6_PATTERN.findall(raw_log_text)
    all_ips = list(set(ipv4_matches + ipv6_matches))

    # --- Extract Domains ---
    domain_matches = FQDN_PATTERN.findall(raw_log_text)
    # Filter out false positives and IPs that accidentally match
    filtered_domains = []
    for domain in domain_matches:
        # Skip if it looks like an IP
        if IPV4_PATTERN.fullmatch(domain):
            continue
        # Skip known false positives
        if _is_false_positive_domain(domain):
            continue
        filtered_domains.append(domain)
    filtered_domains = list(set(filtered_domains))

    # --- Extract Hashes ---
    all_hashes = _extract_hashes(raw_log_text)

    # --- Extract Timestamps ---
    all_timestamps = []
    for pattern in TIMESTAMP_PATTERNS:
        all_timestamps.extend(pattern.findall(raw_log_text))
    all_timestamps = list(set(all_timestamps))

    result = {
        "ips": sorted(all_ips),
        "domains": sorted(filtered_domains),
        "hashes": sorted(all_hashes),
        "timestamps": sorted(all_timestamps),
    }

    return result
