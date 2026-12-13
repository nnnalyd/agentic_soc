#!/usr/bin/env python3
"""
inject_traffic.py — Synthetic Wazuh alert generator for testing the causal
                    graph engine against controlled, known-ground-truth data.

Writes newline-delimited JSON in the same shape ingest.py parses
(rule.id/level/description/groups/mitre, agent, data.srcip/dstip/dstport).

Each scenario prints its EXPECTED outcome so you can check the engine's
result against ground truth.

Usage:
    python3 inject_traffic.py --list
    python3 inject_traffic.py clean                 # write ./injected_clean.json
    python3 inject_traffic.py noisy --out /tmp/x.json
    python3 inject_traffic.py all                   # one file per scenario
    python3 inject_traffic.py clean --append        # append to real alerts.json
                                                     # (needs sudo / write perms)

Then point the engine or harness at the file:
    python3 eval_metrics.py ./injected_clean.json
    python3 main.py            # if you appended to the live alerts.json
"""
import json
import argparse
import sys
from datetime import datetime, timedelta

BASE = datetime(2026, 10, 19, 3, 0, 0)
LIVE_ALERTS = "/var/ossec/logs/alerts/alerts.json"

# ── Lab topology ─────────────────────────────────────────────────────────────
ATTACKER   = "10.10.20.100"     # Kali
ATTACKER2  = "10.10.20.101"     # second attacker (multi scenario)
DOCKER     = "10.10.20.50"      # docker host
CROWN      = "10.10.20.10"      # internal crown-jewel server
SEG2       = "10.10.10.5"       # second-segment host (lateral target)
SEG2B      = "10.10.10.8"       # another second-segment host
DMZWEB     = "10.10.30.10"      # DMZ web server (deep scenario)
WORKSTATION= "10.10.20.60"      # ordinary workstation (benign)
# Benign infrastructure
NTP        = "216.239.35.0"     # Google NTP pool
DNS        = "8.8.8.8"          # public DNS
DHCP       = "10.10.20.1"       # gateway / DHCP
EXFIL_DST  = "203.0.113.9"      # attacker-controlled external host (deep scenario)

_counter = 0
def _id():
    global _counter
    _counter += 1
    return f"inj-{_counter:05d}"


def alert(off, src, dst, dport, level, desc, groups,
          mitre_id=None, mitre_tac=None, sig=None, proto="tcp",
          agent_name="agent", agent_id="001"):
    """Build one Wazuh-format alert dict."""
    data = {"srcip": src, "dstip": dst, "dstport": str(dport), "proto": proto}
    if sig:
        data["alert"] = {"signature": sig}
    rule = {"id": str(90000 + level), "level": level,
            "description": desc, "groups": groups}
    if mitre_id:
        rule["mitre"] = {"id": [mitre_id],
                         "tactic": [mitre_tac] if mitre_tac else []}
    return {
        "id": _id(),
        "timestamp": (BASE + timedelta(seconds=off)).strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
        "rule": rule,
        "agent": {"id": agent_id, "name": agent_name, "ip": dst},
        "location": "synthetic",
        "data": data,
    }


# ── Reusable event bursts ────────────────────────────────────────────────────
def scan(off, src, dst, agent_name="target"):
    return [alert(off, src, dst, 0, 7, "ET SCAN Nmap service scan detected",
                  ["ids", "recon"], "T1046", "Reconnaissance",
                  sig="ET SCAN Nmap", agent_name=agent_name)]


def brute(off, src, dst, count=15, step=3, agent_name="target"):
    """A burst of SSH brute-force auth failures (aggregates to one node)."""
    return [alert(off + i * step, src, dst, 22, 10,
                  "sshd: Multiple authentication failures (brute force)",
                  ["authentication_failures", "syslog"],
                  "T1110", "Credential Access", agent_name=agent_name)
            for i in range(count)]


def lateral(off, src, dst, agent_name="target"):
    return [alert(off, src, dst, 22, 9,
                  "ET SCAN Potential SSH Scan OUTBOUND",
                  ["ids", "suricata"], "T1021", "Lateral Movement",
                  sig="ET SCAN Potential SSH Scan OUTBOUND", agent_name=agent_name)]


def ntp(off, src, agent_name="host"):
    return [alert(off, src, NTP, 123, 2, "NTP time synchronization",
                  ["ntp"], proto="udp", agent_name=agent_name)]


def dns(off, src, agent_name="host"):
    return [alert(off, src, DNS, 53, 3, "DNS standard query",
                  ["dns"], proto="udp", agent_name=agent_name)]


def dhcp(off, src, agent_name="host"):
    return [alert(off, src, DHCP, 67, 3, "DHCP lease renewal",
                  ["dhcp"], proto="udp", agent_name=agent_name)]


def benign_background(start=0, span=600, every=45):
    """A steady stream of legitimate infrastructure chatter."""
    out = []
    t = start
    hosts = [CROWN, DOCKER, WORKSTATION, SEG2]
    i = 0
    while t < start + span:
        h = hosts[i % len(hosts)]
        out += ntp(t, h)
        out += dns(t + 5, h)
        if i % 3 == 0:
            out += dhcp(t + 10, WORKSTATION)
        t += every
        i += 1
    return out


# ── Scenarios ────────────────────────────────────────────────────────────────
def sc_clean():
    """Textbook 3-hop attack, no noise."""
    ev  = scan(0, ATTACKER, CROWN, "crown")
    ev += brute(10, ATTACKER, CROWN, agent_name="crown")
    ev += lateral(120, CROWN, SEG2, "seg2")
    exp = "1 chain:  %s → %s → %s  (Recon→CredAccess→Lateral)" % (ATTACKER, CROWN, SEG2)
    return ev, "Clean 3-hop attack, zero background noise", exp


def sc_noisy():
    """Same attack buried in heavy benign infrastructure traffic."""
    ev  = benign_background(0, 600, 30)
    ev += scan(40, ATTACKER, CROWN, "crown")
    ev += brute(55, ATTACKER, CROWN, agent_name="crown")
    ev += lateral(200, CROWN, SEG2, "seg2")
    ev += benign_background(300, 300, 30)
    exp = ("1 chain:  %s → %s → %s  — attack must survive the noise; "
           "0 false chains from NTP/DNS/DHCP" % (ATTACKER, CROWN, SEG2))
    return ev, "Attack buried in heavy benign noise (robustness test)", exp


def sc_multi():
    """Two independent concurrent attacks → two separate chains."""
    ev  = scan(0, ATTACKER, CROWN, "crown")
    ev += brute(10, ATTACKER, CROWN, agent_name="crown")
    ev += lateral(130, CROWN, SEG2, "seg2")
    # second, independent attack
    ev += scan(20, ATTACKER2, DOCKER, "docker")
    ev += brute(30, ATTACKER2, DOCKER, agent_name="docker")
    ev += lateral(150, DOCKER, SEG2B, "seg2b")
    exp = ("2 chains:  %s → %s → %s  AND  %s → %s → %s"
           % (ATTACKER, CROWN, SEG2, ATTACKER2, DOCKER, SEG2B))
    return ev, "Two independent simultaneous attacks (multi-chain test)", exp


def sc_benign():
    """Negative control — background only, no attack at all."""
    ev = benign_background(0, 900, 25)
    exp = "0 chains  (pure background — ANY chain here is a false positive)"
    return ev, "Benign-only negative control", exp


def sc_decoy():
    """Attacker hammers one host, but that host only talks to benign infra.
       No onward pivot → no chain should form (single-host activity isn't a chain)."""
    ev  = scan(0, ATTACKER, CROWN, "crown")
    ev += brute(10, ATTACKER, CROWN, agent_name="crown")
    ev += ntp(150, CROWN) + ntp(214, CROWN)        # crown only does NTP afterward
    ev += dns(160, CROWN) + dns(220, CROWN)        # ... and DNS
    exp = ("0 chains  (brute force detected, but no causal pivot — the only "
           "outbound traffic from %s is benign NTP/DNS, which must NOT chain)" % CROWN)
    return ev, "Decoy: heavy attack with no real pivot (false-positive resistance)", exp


def sc_deep():
    """Full 6-tactic kill chain across four subnets."""
    ev  = scan(0, ATTACKER, DMZWEB, "dmzweb")
    ev += [alert(30, ATTACKER, DMZWEB, 443, 12,
                 "Log4Shell JNDI exploit attempt",
                 ["web", "attack"], "T1190", "Initial Access",
                 sig="ET EXPLOIT Apache log4j RCE", agent_name="dmzweb")]
    ev += [alert(90, DMZWEB, CROWN, 8080, 11,
                 "Suspicious process execution (reverse shell payload)",
                 ["suricata"], "T1203", "Execution", agent_name="crown")]
    ev += [alert(150, CROWN, EXFIL_DST, 443, 10,
                 "Outbound reverse shell / C2 beacon",
                 ["suricata"], "T1059", "Command and Control",
                 sig="ET MALWARE Observed C2", agent_name="crown")]
    ev += lateral(210, CROWN, SEG2, "seg2")
    ev += [alert(300, SEG2, EXFIL_DST, 443, 11,
                 "Large outbound data transfer (possible exfiltration)",
                 ["suricata"], "T1041", "Exfiltration",
                 sig="ET POLICY Large outbound transfer", agent_name="seg2")]
    exp = ("1 long chain spanning Recon→Initial Access→Execution→C2→"
           "Lateral→Exfiltration; MITRE kill chain should list all six")
    return ev, "Deep 6-stage kill chain across subnets (tactic-ordering test)", exp


def sc_boundary():
    """Timing edge case — one pivot just inside the window, one just outside."""
    ev  = brute(0, ATTACKER, CROWN, count=1, agent_name="crown")  # single trigger at t0
    ev += lateral(299, CROWN, SEG2, "seg2")    # +299s  → INSIDE window, links (low conf)
    ev += lateral(301, CROWN, SEG2B, "seg2b")  # +301s  → OUTSIDE window, must NOT link
    exp = ("1 chain:  %s → %s → %s  (the +299s hop links at low confidence); "
           "%s must be ABSENT (+301s is outside the 300s window)"
           % (ATTACKER, CROWN, SEG2, SEG2B))
    return ev, "Causal-window boundary (299s links, 301s does not)", exp


SCENARIOS = {
    "clean":    sc_clean,
    "noisy":    sc_noisy,
    "multi":    sc_multi,
    "benign":   sc_benign,
    "decoy":    sc_decoy,
    "deep":     sc_deep,
    "boundary": sc_boundary,
}


def write_events(events, path, append=False):
    # keep chronological order, like a real alerts.json
    events = sorted(events, key=lambda e: e["timestamp"])
    mode = "a" if append else "w"
    with open(path, mode) as f:
        for e in events:
            f.write(json.dumps(e) + "\n")


def emit(name, out=None, append=False):
    events, desc, expected = SCENARIOS[name]()
    global _counter
    path = out or f"./injected_{name}.json"
    if append and out is None:
        path = LIVE_ALERTS
    write_events(events, path, append=append)
    print(f"\n[{name}]  {desc}")
    print(f"  events written : {len(events)}")
    print(f"  destination    : {path}  ({'appended' if append else 'overwritten'})")
    print(f"  EXPECTED       : {expected}")
    return path


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Synthetic Wazuh traffic injector")
    p.add_argument("scenario", nargs="?", help="scenario name, or 'all'")
    p.add_argument("--out", help="output file (default ./injected_<scenario>.json)")
    p.add_argument("--append", action="store_true",
                   help="append instead of overwrite; with no --out, targets the live alerts.json")
    p.add_argument("--list", action="store_true", help="list scenarios and exit")
    args = p.parse_args()

    if args.list or not args.scenario:
        print("Available scenarios:\n")
        for k, fn in SCENARIOS.items():
            _, desc, _ = fn()
            _counter = 0
            print(f"  {k:10} {desc}")
        print("\nUsage: python3 inject_traffic.py <scenario> [--out PATH] [--append]")
        sys.exit(0)

    if args.scenario == "all":
        for name in SCENARIOS:
            _counter = 0
            emit(name, out=(f"./injected_{name}.json"), append=False)
        print("\n[+] All scenarios written. Run e.g.:")
        print("    python3 eval_metrics.py ./injected_clean.json")
        sys.exit(0)

    if args.scenario not in SCENARIOS:
        print(f"[!] Unknown scenario '{args.scenario}'. Use --list to see options.")
        sys.exit(1)

    if args.append and args.out is None:
        print(f"[!] WARNING: appending synthetic alerts to the LIVE log {LIVE_ALERTS}")
        print("    (this mixes test data into real alerts; use --out for a safe file)")

    emit(args.scenario, out=args.out, append=args.append)
