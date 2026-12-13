#!/usr/bin/env python3
"""
graph_engine.py — Build a causal attack graph from normalised events.

Node model (CHANGED): one node per unique IP address.
  All events involving the same host are aggregated onto that node.
  Node attributes store the highest-severity event seen, all techniques
  observed, and event counts — not individual event data.

Edge model: directed edge A → B when an event with dest_ip=A is followed
  within CAUSAL_WINDOW_SEC by an event with src_ip=A and dest_ip=B.
  (A's target becomes B's actor — the IP-hop causal rule.)
"""
import networkx as nx
from datetime import timedelta
from ingest import load_alerts

CAUSAL_WINDOW_SEC = 300

# TTP_MAP — ordered most-specific FIRST so generic keys like "suricata" / "ids"
# don't shadow more meaningful matches (Python dicts iterate in insertion order).
TTP_MAP = {
    # Specific exploit / payload keywords
    "log4shell":          {"tactic": "Execution",            "technique": "T1203", "name": "Exploitation for Client Execution"},
    "jndi":               {"tactic": "Execution",            "technique": "T1203", "name": "Exploitation for Client Execution"},
    "reverse_shell":      {"tactic": "Command and Control",  "technique": "T1059", "name": "Command and Scripting Interpreter"},
    # Privilege escalation
    "pam":                {"tactic": "Privilege Escalation", "technique": "T1548", "name": "Abuse Elevation Control Mechanism"},
    "sudo":               {"tactic": "Privilege Escalation", "technique": "T1548", "name": "Abuse Elevation Control Mechanism"},
    # Lateral movement — must come before "scan" and "suricata"
    "lateral-movement":   {"tactic": "Lateral Movement",     "technique": "T1021", "name": "Remote Services"},
    "lateral_movement":   {"tactic": "Lateral Movement",     "technique": "T1021", "name": "Remote Services"},
    # Exfiltration
    "exfiltration":       {"tactic": "Exfiltration",         "technique": "T1041", "name": "Exfiltration Over C2 Channel"},
    # Credential access — authentication_failures before generic "authentication"
    "authentication_failures": {"tactic": "Credential Access", "technique": "T1110", "name": "Brute Force"},
    "authentication":     {"tactic": "Credential Access",    "technique": "T1110", "name": "Brute Force"},
    # Reconnaissance — before "suricata" / "ids" so Nmap events get the right tactic
    "scan":               {"tactic": "Reconnaissance",       "technique": "T1046", "name": "Network Service Scanning"},
    "recon":              {"tactic": "Reconnaissance",       "technique": "T1046", "name": "Network Service Scanning"},
    # Discovery
    "syslog":             {"tactic": "Discovery",            "technique": "T1082", "name": "System Information Discovery"},
    # Generic catches — last resort
    "web":                {"tactic": "Initial Access",       "technique": "T1190", "name": "Exploit Public-Facing Application"},
    "ids":                {"tactic": "Initial Access",       "technique": "T1190", "name": "Exploit Public-Facing Application"},
    "suricata":           {"tactic": "Initial Access",       "technique": "T1190", "name": "Exploit Public-Facing Application"},
}

def get_ttp(event: dict) -> dict:
    groups = [g.lower() for g in event.get("rule_groups", [])]
    desc   = (event.get("rule_desc") or "").lower()
    sig    = (event.get("alert_sig") or "").lower()
    url    = (event.get("http_url") or "").lower()
    combined = " ".join(groups) + " " + desc + " " + sig + " " + url
    for key, ttp in TTP_MAP.items():
        if key in combined:
            return ttp
    return {"tactic": "Unknown", "technique": "T????", "name": "Unclassified Event"}


def _ensure_node(G: nx.DiGraph, ip: str):
    """Create an IP node with default aggregated attributes if absent."""
    if not G.has_node(ip):
        G.add_node(ip,
            label       = ip,
            max_level   = 0,
            event_count = 0,
            techniques  = set(),
            tactics     = set(),
            rule_descs  = [],
            timestamps  = [],
            # Keep compat fields so report.py / llm_analyst.py don't crash
            src_ip      = ip,
            dest_ip     = None,
            dest_port   = None,
            agent       = ip,
            http_url    = None,
            alert_sig   = None,
            # Primary tactic/technique filled from highest-severity event seen
            tactic      = "Unknown",
            technique   = "T????",
            ttp_name    = "Unclassified Event",
            timestamp   = "",
            rule_id     = "",
            rule_desc   = "",
            rule_level  = 0,
        )


def _update_node(G: nx.DiGraph, ip: str, ev: dict, ttp: dict):
    """Merge a single event's data into an existing IP node."""
    n = G.nodes[ip]
    n["event_count"] += 1
    n["timestamps"].append(ev["timestamp"])
    n["techniques"].add(ttp["technique"])
    n["tactics"].add(ttp["tactic"])
    n["rule_descs"].append(ev["rule_desc"])
    # Promote node metadata to highest-severity event seen
    if ev["rule_level"] > n["max_level"]:
        n["max_level"]  = ev["rule_level"]
        n["rule_level"] = ev["rule_level"]
        n["tactic"]     = ttp["tactic"]
        n["technique"]  = ttp["technique"]
        n["ttp_name"]   = ttp["name"]
        n["timestamp"]  = ev["timestamp"]
        n["rule_id"]    = ev["rule_id"]
        n["rule_desc"]  = ev["rule_desc"]
        if ev.get("http_url"):
            n["http_url"] = ev["http_url"]
        if ev.get("alert_sig"):
            n["alert_sig"] = ev["alert_sig"]
        if ev.get("dest_port"):
            n["dest_port"] = ev["dest_port"]
        if ev.get("dest_ip"):
            n["dest_ip"] = ev["dest_ip"]


def build_graph(events: list) -> nx.DiGraph:
    """
    IP-centric causal graph.
    One node per unique IP; one directed edge per unique IP-pair causal link.
    """
    G = nx.DiGraph()

    # ── Pass 1: register every IP as a node ──────────────────────────────────
    for ev in events:
        ttp = get_ttp(ev)
        for ip in filter(None, [ev["src_ip"], ev["dest_ip"]]):
            _ensure_node(G, ip)
            _update_node(G, ip, ev, ttp)

    # ── Pass 2: add causal edges via IP-hop rule ──────────────────────────────
    window = timedelta(seconds=CAUSAL_WINDOW_SEC)

    for i, ev_a in enumerate(events):
        if not ev_a["dt"] or not ev_a["dest_ip"] or not ev_a["src_ip"]:
            continue
        # Skip low-severity events (NTP, DNS, firewall logs) as causal triggers.
        # Legitimate background events at level < 5 should not "cause" an attack hop.
        if ev_a["rule_level"] < 5:
            continue
        pivot = ev_a["dest_ip"]   # host that was targeted by ev_a

        for ev_b in events[i + 1:]:
            if not ev_b["dt"] or not ev_b["src_ip"] or not ev_b["dest_ip"]:
                continue
            if ev_b["dt"] - ev_a["dt"] > window:
                break   # events are time-sorted; no point scanning further

            # Core causal rule: ev_a's target is now acting as ev_b's source
            if ev_b["src_ip"] == pivot and ev_b["dest_ip"] != pivot:
                attacker   = ev_a["src_ip"]   # original attacker
                next_target = ev_b["dest_ip"]  # next victim

                # Edge 1: original attacker → compromised host
                if attacker != pivot and not G.has_edge(attacker, pivot):
                    G.add_edge(attacker, pivot,
                        causal_type = classify_transition(ev_a, ev_b),
                        delta_sec   = (ev_b["dt"] - ev_a["dt"]).total_seconds(),
                        label       = ev_a["rule_desc"][:50],
                    )

                # Edge 2: compromised host → next target
                if not G.has_edge(pivot, next_target):
                    G.add_edge(pivot, next_target,
                        causal_type = classify_transition(ev_a, ev_b),
                        delta_sec   = (ev_b["dt"] - ev_a["dt"]).total_seconds(),
                        label       = ev_b["rule_desc"][:50],
                    )

    # ── Pass 3: reclassify edges using endpoint node tactics ─────────────────
    # classify_transition() uses individual event tactics which may not reflect
    # the host's primary role.  Overwrite with node-level tactic pairs now that
    # all events have been aggregated.
    NODE_TRANSITIONS = {
        ("Reconnaissance",    "Initial Access"):        "scan_to_exploit",
        ("Reconnaissance",    "Credential Access"):     "scan_to_bruteforce",
        ("Reconnaissance",    "Lateral Movement"):      "scan_to_pivot",
        ("Initial Access",    "Execution"):             "exploit_triggers_execution",
        ("Initial Access",    "Command and Control"):   "direct_shell",
        ("Execution",         "Command and Control"):   "execution_opens_c2",
        ("Command and Control","Lateral Movement"):     "c2_enables_pivot",
        ("Credential Access", "Lateral Movement"):      "creds_enable_pivot",
        ("Credential Access", "Credential Access"):     "brute_force_then_pivot",
        ("Lateral Movement",  "Credential Access"):     "pivot_reaches_target",
        ("Credential Access", "Exfiltration"):          "creds_used_for_exfil",
    }
    for u, v, data in G.edges(data=True):
        u_tactic = G.nodes[u].get("tactic", "Unknown")
        v_tactic = G.nodes[v].get("tactic", "Unknown")
        reclassified = NODE_TRANSITIONS.get((u_tactic, v_tactic))
        if reclassified:
            data["causal_type"] = reclassified

    return G


def classify_transition(ev_a: dict, ev_b: dict) -> str:
    a_tactic = get_ttp(ev_a)["tactic"]
    b_tactic = get_ttp(ev_b)["tactic"]
    transitions = {
        ("Reconnaissance",    "Initial Access"):        "scan_to_exploit",
        ("Reconnaissance",    "Credential Access"):     "scan_to_bruteforce",
        ("Initial Access",    "Execution"):              "exploit_triggers_execution",
        ("Execution",         "Command and Control"):   "execution_opens_c2",
        ("Command and Control","Lateral Movement"):     "c2_enables_pivot",
        ("Credential Access", "Lateral Movement"):      "creds_enable_pivot",
        ("Lateral Movement",  "Credential Access"):     "pivot_reaches_target",
        ("Initial Access",    "Command and Control"):   "direct_shell",
        ("Credential Access", "Exfiltration"):          "creds_used_for_exfil",
    }
    return transitions.get((a_tactic, b_tactic), "sequential_activity")


def get_attack_chains(G: nx.DiGraph) -> list:
    """
    Return simple paths sorted by SEVERITY SCORE (sum of max_level across nodes),
    then by length as tiebreaker.  This surfaces the real attack chain even when
    benign chains have the same hop count.
    """
    roots  = [n for n in G.nodes if G.in_degree(n) == 0]
    leaves = [n for n in G.nodes if G.out_degree(n) == 0]
    scored = []
    for r in roots:
        for l in leaves:
            if r == l:
                continue
            try:
                for path in nx.all_simple_paths(G, r, l, cutoff=10):
                    severity = sum(G.nodes[n].get("max_level", 0) for n in path)
                    scored.append((severity, len(path), path))
            except nx.NetworkXNoPath:
                pass
    # Highest severity first; length as tiebreaker
    scored.sort(key=lambda x: (x[0], x[1]), reverse=True)
    return [path for _, _, path in scored]


if __name__ == "__main__":
    events = load_alerts()
    G = build_graph(events)
    print(f"[+] Graph: {G.number_of_nodes()} nodes, {G.number_of_edges()} causal edges")
    chains = get_attack_chains(G)
    print(f"[+] Attack chains found: {len(chains)}")
    for i, chain in enumerate(chains[:3], 1):
        print(f"\n  Chain {i} ({len(chain)} hops):")
        for ip in chain:
            n = G.nodes[ip]
            print(f"    {ip:>15}  [{n['technique']}] {n['tactic']}  "
                  f"(lvl={n['max_level']}, events={n['event_count']})")
