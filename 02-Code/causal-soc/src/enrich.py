#!/usr/bin/env python3
"""
enrich.py — Context enrichment layer for the causal graph engine.

This is the module that turns brittle threshold rules into *structural*
decisions.  It answers three questions about every event / host:

  1. WHAT is it?   → MITRE mapping, read from Wazuh's own rule.mitre field
                     (authoritative) and only falling back to keyword
                     heuristics when that field is absent.
  2. WHERE is it?  → IP role (internal vs external) via RFC1918.
  3. IS IT NOISE?  → benign-service detection (NTP/DNS/DHCP/syslog...) so
                     legitimate infrastructure traffic can never be mistaken
                     for a malicious pivot — this is what permanently kills
                     the "NTP server as attack stage 3" class of bug.

Plus a small asset-criticality table so chains that actually reach an
important host rank above chains that wander into background noise.

Everything environment-specific lives in the CONFIG block below.  Tune there
(or lift it into config.yaml later) rather than editing engine logic.
"""
import ipaddress

# ═════════════════════════════════════════════════════════════════════════════
#  CONFIG  — tune for your environment
# ═════════════════════════════════════════════════════════════════════════════

# Networks treated as "internal" (your lab).  Anything else is "external".
INTERNAL_NETS = [
    "10.10.20.0/24",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
]

# Destination ports that are benign infrastructure services.  Traffic TO these
# ports is never treated as a malicious pivot, regardless of rule level.
BENIGN_SERVICE_PORTS = {
    53:   "DNS",
    123:  "NTP",
    67:   "DHCP",
    68:   "DHCP",
    514:  "syslog",
    5353: "mDNS",
    137:  "NetBIOS",
    138:  "NetBIOS",
}

# Known-benign destination networks (public infra hosts legitimately talk to).
BENIGN_DEST_NETS = [
    "216.239.32.0/19",   # Google public NTP / infra (the NTP node we kept seeing)
    "169.254.0.0/16",    # link-local
    "224.0.0.0/4",       # multicast
    "255.255.255.255/32" # broadcast
]

# Asset criticality — higher = more important.  Rewards chains that reach
# something worth protecting.  Unlisted hosts default to 1.
ASSET_CRITICALITY = {
    "10.10.20.10":  10,   # internal crown-jewel server
    "10.10.20.50":  6,    # docker host
    "10.10.20.100": 1,    # workstation / attacker subnet
    "10.10.20.200": 1,
}

# Minimum rule level for an event to be eligible as a causal TRIGGER.
# Secondary signal now — benign-service detection does the heavy lifting.
MIN_CAUSAL_LEVEL = 5

# Canonical MITRE tactic order (kill-chain phase sequence).
MITRE_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]

# ═════════════════════════════════════════════════════════════════════════════
#  Keyword fallback  — consulted ONLY when rule.mitre is absent
# ═════════════════════════════════════════════════════════════════════════════
# (ordered most-specific first; dicts preserve insertion order)
KEYWORD_TTP = {
    "log4shell":               ("Execution",            "T1203", "Exploitation for Client Execution"),
    "jndi":                    ("Execution",            "T1203", "Exploitation for Client Execution"),
    "reverse_shell":           ("Command and Control",  "T1059", "Command and Scripting Interpreter"),
    "pam":                     ("Privilege Escalation", "T1548", "Abuse Elevation Control Mechanism"),
    "sudo":                    ("Privilege Escalation", "T1548", "Abuse Elevation Control Mechanism"),
    "lateral-movement":        ("Lateral Movement",     "T1021", "Remote Services"),
    "lateral_movement":        ("Lateral Movement",     "T1021", "Remote Services"),
    "exfiltration":            ("Exfiltration",         "T1041", "Exfiltration Over C2 Channel"),
    "authentication_failures": ("Credential Access",    "T1110", "Brute Force"),
    "authentication":          ("Credential Access",    "T1110", "Brute Force"),
    "scan":                    ("Reconnaissance",       "T1046", "Network Service Scanning"),
    "recon":                   ("Reconnaissance",       "T1046", "Network Service Scanning"),
    "syslog":                  ("Discovery",            "T1082", "System Information Discovery"),
    "web":                     ("Initial Access",       "T1190", "Exploit Public-Facing Application"),
    "ids":                     ("Initial Access",       "T1190", "Exploit Public-Facing Application"),
    "suricata":                ("Initial Access",       "T1190", "Exploit Public-Facing Application"),
}

# technique ID → tactic, used when Wazuh gives a technique but no tactic.
TECHNIQUE_TACTIC = {
    "T1046": "Reconnaissance",   "T1595": "Reconnaissance",
    "T1110": "Credential Access",
    "T1021": "Lateral Movement",
    "T1190": "Initial Access",
    "T1203": "Execution",
    "T1059": "Command and Control",
    "T1041": "Exfiltration",
    "T1548": "Privilege Escalation",
    "T1082": "Discovery",
}

# Wazuh/ATT&CK tactic strings → canonical names (casing/hyphenation varies).
TACTIC_CANON = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Resource Development",
    "initial-access": "Initial Access",   "initial access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation", "privilege escalation": "Privilege Escalation",
    "defense-evasion": "Defense Evasion",  "defense evasion": "Defense Evasion",
    "credential-access": "Credential Access", "credential access": "Credential Access",
    "discovery": "Discovery",
    "lateral-movement": "Lateral Movement", "lateral movement": "Lateral Movement",
    "collection": "Collection",
    "command-and-control": "Command and Control", "command and control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}

# ─────────────────────────────────────────────────────────────────────────────
#  Pre-compiled networks
# ─────────────────────────────────────────────────────────────────────────────
_INTERNAL = [ipaddress.ip_network(n) for n in INTERNAL_NETS]
_BENIGN   = [ipaddress.ip_network(n) for n in BENIGN_DEST_NETS]


def _ip(ip):
    try:
        return ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return None


# ── IP / service context ─────────────────────────────────────────────────────
def ip_role(ip) -> str:
    """'internal' | 'external' | 'unknown'."""
    a = _ip(ip)
    if a is None:
        return "unknown"
    return "internal" if any(a in net for net in _INTERNAL) else "external"


def is_benign_dest(ip, port=None) -> bool:
    """
    True if this destination is known-benign infrastructure — a well-known
    service port (NTP/DNS/...) or a known-benign network.  Used to refuse
    building a causal hop into legitimate background traffic.
    """
    if port is not None:
        try:
            if int(port) in BENIGN_SERVICE_PORTS:
                return True
        except (ValueError, TypeError):
            pass
    a = _ip(ip)
    if a is not None and any(a in net for net in _BENIGN):
        return True
    return False


def criticality(ip) -> int:
    return ASSET_CRITICALITY.get(ip, 1)


# ── MITRE resolution (the core upgrade) ──────────────────────────────────────
def _canon_tactic(t: str) -> str:
    key = (t or "").strip().lower()
    return TACTIC_CANON.get(key, (t or "").strip().title() or "Unknown")


def get_mitre(event: dict) -> dict:
    """
    Resolve {tactic, technique, name} for an event.

    Priority:
      1. Wazuh's own rule.mitre mapping — event['mitre_techniques'] and
         event['mitre_tactics'] (lists), populated by ingest.py.  This is
         the vendor's authoritative ATT&CK tagging; prefer it over guessing.
      2. technique → tactic inference when only a technique ID is present.
      3. Keyword heuristics (legacy fallback) when no MITRE data exists.
    """
    techs   = event.get("mitre_techniques") or []
    tactics = event.get("mitre_tactics") or []

    if techs:
        technique = techs[0]
        tactic = _canon_tactic(tactics[0]) if tactics \
            else TECHNIQUE_TACTIC.get(technique, "Unknown")
        name = (event.get("rule_desc") or technique)[:60]
        return {"tactic": tactic, "technique": technique, "name": name}

    # ── Fallback: keyword matching over groups/desc/signature/url ──
    groups = [g.lower() for g in event.get("rule_groups", [])]
    desc   = (event.get("rule_desc") or "").lower()
    sig    = (event.get("alert_sig") or "").lower()
    url    = (event.get("http_url") or "").lower()
    combined = " ".join(groups) + " " + desc + " " + sig + " " + url
    for key, (tactic, technique, name) in KEYWORD_TTP.items():
        if key in combined:
            return {"tactic": tactic, "technique": technique, "name": name}

    return {"tactic": "Unknown", "technique": "T????", "name": "Unclassified Event"}


def tactic_phase(tactic: str) -> int:
    """Index of a tactic in the kill-chain order, or -1 if unknown."""
    try:
        return MITRE_ORDER.index(tactic)
    except ValueError:
        return -1
