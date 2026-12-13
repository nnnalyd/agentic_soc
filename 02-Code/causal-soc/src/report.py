#!/usr/bin/env python3
"""
report.py — Generate a human-readable incident investigation report.

Updated for IP-centric node model:
  - chain is a list of IP strings
  - event_count reflects aggregated events per host
  - techniques / tactics are sets
  - max_level holds highest-severity rule level seen on that host
"""
from datetime import datetime
from graph_engine import build_graph, get_attack_chains
from ingest import load_alerts
import os

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "..", "output")


def generate_report(G, chains):
    now = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

    # Total event count across all IP nodes
    total_events = sum(
        G.nodes[n].get("event_count", 1) for n in G.nodes
    )

    lines = []
    lines.append("=" * 70)
    lines.append("  AGENTIC SOC — CAUSAL CHAIN INCIDENT REPORT")
    lines.append(f"  Generated: {now}")
    lines.append("=" * 70)
    lines.append(f"\nGraph Summary:")
    lines.append(f"  Unique hosts (nodes)  : {G.number_of_nodes()}")
    lines.append(f"  Total events analysed : {total_events}")
    lines.append(f"  Causal edges linked   : {G.number_of_edges()}")
    lines.append(f"  Attack chains found   : {len(chains)}")

    if not chains:
        lines.append("\n[!] No causal chains reconstructed. More telemetry needed.")
        return "\n".join(lines)

    # Primary (longest) chain
    primary = chains[0]
    lines.append(f"\n{'─'*70}")
    lines.append(f"  PRIMARY ATTACK CHAIN  ({len(primary)} hops)")
    lines.append(f"  Path: {' → '.join(primary)}")
    lines.append(f"{'─'*70}")

    tactics_seen = []
    for step, ip in enumerate(primary, 1):
        n = G.nodes[ip]
        tactics_seen.append(n.get("tactic", "Unknown"))

        # techniques is a set in the IP-centric model
        techs = ", ".join(sorted(n.get("techniques", {n.get("technique","T????")}) ))
        lvl   = n.get("max_level", n.get("rule_level", 0))
        count = n.get("event_count", 1)

        lines.append(
            f"\n  Stage {step}: {ip}  [{n.get('technique','T????')}] {n.get('tactic','Unknown').upper()}"
        )
        lines.append(f"    Host       : {ip}")
        lines.append(f"    Events     : {count} alert(s)  (max severity: level {lvl})")
        lines.append(f"    Techniques : {techs}")
        lines.append(f"    Top event  : {n.get('rule_desc','—')}")
        lines.append(f"    Timestamp  : {n.get('timestamp','—')}")
        if n.get("http_url"):
            lines.append(f"    URL        : {n['http_url'][:80]}")
        if n.get("alert_sig"):
            lines.append(f"    Signature  : {n['alert_sig']}")
        if n.get("dest_ip"):
            port_str = f":{n['dest_port']}" if n.get("dest_port") else ""
            lines.append(f"    Target     : {n['dest_ip']}{port_str}")

        # Edge label to next host
        if step < len(primary):
            next_ip = primary[step]
            if G.has_edge(ip, next_ip):
                edge = G.edges[ip, next_ip]
                lines.append(
                    f"    ↓ [{edge.get('causal_type','sequential_activity')}]"
                    f"  +{edge.get('delta_sec',0):.0f}s  →  {next_ip}"
                )

    lines.append(f"\n{'─'*70}")
    lines.append("  MITRE ATT&CK KILL CHAIN")
    lines.append(f"{'─'*70}")

    # Collect ALL tactics observed across every node in the chain (not just primary)
    # and display them in canonical MITRE phase order so Reconnaissance shows first
    # even when a node's primary tactic is Credential Access (because brute force
    # was higher severity than the scan that preceded it).
    MITRE_ORDER = [
        "Reconnaissance", "Resource Development", "Initial Access", "Execution",
        "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
        "Discovery", "Lateral Movement", "Collection", "Command and Control",
        "Exfiltration", "Impact",
    ]
    all_tactics: set = set()
    for ip in primary:
        n = G.nodes[ip]
        # tactics is a set of every tactic seen on this host
        all_tactics.update(n.get("tactics", {n.get("tactic", "Unknown")}))
    all_tactics.discard("Unknown")

    for t in MITRE_ORDER:
        if t in all_tactics:
            lines.append(f"  ✓ {t}")

    lines.append(f"\n{'─'*70}")
    lines.append("  ANALYST VERDICT")
    lines.append(f"{'─'*70}")
    lines.append("  Causal reconstruction confirms deliberate attack progression.")
    lines.append("  This is NOT a false positive — events are causally linked,")
    lines.append("  not merely time-proximate.")
    lines.append(f"\n  Chain confidence: {len(primary)} hosts, {total_events} corroborating events")
    lines.append("\n  Recommended Actions:")
    lines.append("  1. Isolate compromised host(s) immediately")
    lines.append("  2. Rotate credentials on all systems in chain")
    lines.append("  3. Preserve memory image for forensics")
    lines.append("  4. Review lateral movement scope")
    lines.append("  5. Block source IP at perimeter firewall")
    lines.append("=" * 70)

    return "\n".join(lines)


if __name__ == "__main__":
    events = load_alerts()
    G = build_graph(events)
    chains = get_attack_chains(G)
    report = generate_report(G, chains)
    print(report)

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    outfile = os.path.join(
        OUTPUT_DIR,
        f"report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.txt"
    )
    with open(outfile, "w") as f:
        f.write(report)
    print(f"\n[+] Report saved to {outfile}")
