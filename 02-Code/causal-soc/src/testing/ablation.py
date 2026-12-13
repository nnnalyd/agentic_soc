#!/usr/bin/env python3
"""
ablation.py — Measure what each design decision contributes, on the same data.

Compares three graphs built from identical alerts:

  FULL        the real engine: IP-hop causal rule + enrichment layer
              (benign-destination filter + severity gate + scoring).

  NO-ENRICH   the IP-hop causal rule WITHOUT the enrichment layer — no benign
              filter, no severity gate.  This is the engine as it was before
              enrich.py, so the FULL-vs-NO-ENRICH gap is exactly what the
              enrichment layer bought (removal of NTP/DNS/noise false chains).

  TEMPORAL    naive time-window correlation with no IP-hop rule at all — any
              two IPs active within the window get linked.  Shows how many
              spurious edges the causal rule itself suppresses.

Usage:
    python3 ablation.py [alerts_path]
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
import networkx as nx
from datetime import timedelta

import enrich
from ingest import load_alerts
from graph_engine import (
    build_graph, get_attack_chains, get_ttp,
    _ensure_node, _update_node, CAUSAL_WINDOW_SEC,
)

ALERTS_PATH = sys.argv[1] if len(sys.argv) > 1 \
    else "/var/ossec/logs/alerts/alerts.json"

WINDOW = timedelta(seconds=CAUSAL_WINDOW_SEC)

# Ground truth: attacker → first compromised host → lateral-movement target.
KNOWN_ATTACK_IPS = ["10.10.20.100", "10.10.20.10", "10.10.10.5"]


def is_subsequence(needle, haystack):
    it = iter(haystack)
    return all(ip in it for ip in needle)


def _register_nodes(G, events):
    for ev in events:
        ttp = get_ttp(ev)
        for ip in filter(None, [ev["src_ip"], ev["dest_ip"]]):
            _ensure_node(G, ip)
            _update_node(G, ip, ev, ttp)


def build_no_enrichment(events):
    """IP-hop causal rule with the enrichment layer removed."""
    G = nx.DiGraph()
    _register_nodes(G, events)
    for i, ev_a in enumerate(events):
        if not ev_a["dt"] or not ev_a["dest_ip"] or not ev_a["src_ip"]:
            continue
        # NO severity gate
        pivot = ev_a["dest_ip"]
        for ev_b in events[i + 1:]:
            if not ev_b["dt"] or not ev_b["src_ip"] or not ev_b["dest_ip"]:
                continue
            if ev_b["dt"] - ev_a["dt"] > WINDOW:
                break
            # NO benign-destination filter
            if ev_b["src_ip"] == pivot and ev_b["dest_ip"] != pivot:
                attacker, nxt = ev_a["src_ip"], ev_b["dest_ip"]
                if attacker != pivot and not G.has_edge(attacker, pivot):
                    G.add_edge(attacker, pivot, causal_type="hop")
                if not G.has_edge(pivot, nxt):
                    G.add_edge(pivot, nxt, causal_type="hop")
    return G


def build_temporal(events):
    """Naive proximity: any two source IPs active within the window get linked."""
    G = nx.DiGraph()
    _register_nodes(G, events)
    for i, ev_a in enumerate(events):
        if not ev_a["dt"] or not ev_a["src_ip"] or not ev_a["dest_ip"]:
            continue
        for ev_b in events[i + 1:]:
            if not ev_b["dt"] or not ev_b["src_ip"] or not ev_b["dest_ip"]:
                continue
            if ev_b["dt"] - ev_a["dt"] > WINDOW:
                break
            u, v = ev_a["src_ip"], ev_b["src_ip"]
            if u != v and not G.has_edge(u, v):
                G.add_edge(u, v, causal_type="temporal_proximity")
    return G


def summarise(G, label):
    chains = get_attack_chains(G)
    tp = sum(1 for ch in chains if     is_subsequence(KNOWN_ATTACK_IPS, ch))
    fp = sum(1 for ch in chains if not is_subsequence(KNOWN_ATTACK_IPS, ch))
    primary = bool(chains) and is_subsequence(KNOWN_ATTACK_IPS, chains[0])
    return dict(
        label=label, nodes=G.number_of_nodes(), edges=G.number_of_edges(),
        chains=len(chains), tp=tp, fp=fp, primary=primary,
        top=(chains[0] if chains else []),
    )


if __name__ == "__main__":
    print(f"[ablation] Loading: {ALERTS_PATH}")
    events = load_alerts(ALERTS_PATH)
    print(f"[ablation] {len(events)} events loaded\n")

    full = summarise(build_graph(events),       "FULL")
    noen = summarise(build_no_enrichment(events), "NO-ENRICH")
    temp = summarise(build_temporal(events),    "TEMPORAL")

    rows = [full, noen, temp]
    w = 12
    print(f"  {'':24}" + "".join(f"{r['label']:>{w}}" for r in rows))
    print("  " + "─" * (24 + w * len(rows)))
    for field, name in [
        ("nodes",  "Nodes (unique hosts)"),
        ("edges",  "Edges"),
        ("chains", "Total chains"),
        ("tp",     "True-positive chains"),
        ("fp",     "False-positive chains"),
    ]:
        print(f"  {name:24}" + "".join(f"{r[field]:>{w}}" for r in rows))
    print(f"  {'Attack ranked #1':24}"
          + "".join(f"{('YES' if r['primary'] else 'NO'):>{w}}" for r in rows))
    print("  " + "─" * (24 + w * len(rows)))

    # Headline numbers
    print("\n  Enrichment layer (FULL vs NO-ENRICH):")
    fp_removed = noen["fp"] - full["fp"]
    print(f"    False-positive chains removed : {noen['fp']} → {full['fp']}  "
          f"({fp_removed} eliminated)")
    print(f"    Attack chain still detected   : {'YES ✅' if full['primary'] else 'NO ❌'}")

    print("\n  Causal IP-hop rule (FULL vs TEMPORAL):")
    edge_red = (1 - full["edges"] / max(temp["edges"], 1)) * 100
    print(f"    Edge reduction                : {temp['edges']} → {full['edges']}  "
          f"({edge_red:.0f}% fewer edges)")

    print()
    if full["primary"] and full["fp"] == 0 and fp_removed > 0:
        print(f"  [RESULT] Full engine detects the attack chain with zero false "
              f"positives;\n           enrichment removed {fp_removed} false "
              f"chain(s) the causal rule alone would report.")
    elif full["primary"]:
        print("  [RESULT] Full engine detects the attack chain as primary.")
    else:
        print("  [RESULT] Attack chain not ranked primary — check ground truth / scores.")

    print(f"\n  FULL primary      : {' → '.join(full['top']) or '(none)'}")
    print(f"  NO-ENRICH primary : {' → '.join(noen['top']) or '(none)'}")
