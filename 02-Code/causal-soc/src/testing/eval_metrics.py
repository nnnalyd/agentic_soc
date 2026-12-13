#!/usr/bin/env python3
"""
eval_metrics.py — Precision/Recall evaluation for causal graph engine.

Usage:
    python3 eval_metrics.py [alerts_path]

Ground truth: the known attack chain IPs in order.
Scoring: a returned chain is a True Positive if it contains all ground
truth IPs as a subsequence (order preserved, gaps allowed).
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from ingest import load_alerts
from graph_engine import build_graph, get_attack_chains

ALERTS_PATH = sys.argv[1] if len(sys.argv) > 1 \
    else "/var/ossec/logs/alerts/alerts.json"

# ── Ground truth: IPs that MUST appear in the primary chain, in order ──
# Attacker → first compromised host → lateral-movement target.
KNOWN_ATTACK_IPS = ["10.10.20.100", "10.10.20.10", "10.10.10.5"]


def is_subsequence(needle, haystack):
    it = iter(haystack)
    return all(ip in it for ip in needle)


def evaluate(chains):
    if not chains:
        print("  ❌  NO CHAINS DETECTED")
        return dict(tp=0, fp=0, fn=1, precision=0.0, recall=0.0, f1=0.0)

    tp = fp = 0
    primary = chains[0]  # evaluate the top-ranked chain only

    if is_subsequence(KNOWN_ATTACK_IPS, primary):
        tp = 1
        print(f"  ✅  PRIMARY CHAIN: CORRECT")
        print(f"      {' → '.join(primary)}")
    else:
        fp = 1
        print(f"  ❌  PRIMARY CHAIN: WRONG")
        print(f"      Got      : {' → '.join(primary)}")
        print(f"      Expected : {' → '.join(KNOWN_ATTACK_IPS)} (as subsequence)")

    # Check if attack chain appears ANYWHERE in results
    attack_found_at = next(
        (i for i, ch in enumerate(chains) if is_subsequence(KNOWN_ATTACK_IPS, ch)),
        None
    )
    fn = 0 if attack_found_at is not None else 1
    if attack_found_at is not None and attack_found_at > 0:
        print(f"  ⚠   Attack chain found at rank {attack_found_at + 1} (not primary)")
    elif fn == 1:
        print("  ❌  Attack chain NOT found in any result")

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall    = (1 - fn)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return dict(tp=tp, fp=fp, fn=fn, precision=precision, recall=recall, f1=f1)


if __name__ == "__main__":
    print(f"[eval] Loading  : {ALERTS_PATH}")
    events = load_alerts(ALERTS_PATH)
    print(f"[eval] Events   : {len(events)}")

    G = build_graph(events)
    total_ev = sum(G.nodes[n].get("event_count", 1) for n in G.nodes)
    print(f"[eval] Graph    : {G.number_of_nodes()} nodes, {G.number_of_edges()} edges")
    print(f"[eval] Agg evts : {total_ev}")

    chains = get_attack_chains(G)
    print(f"[eval] Chains   : {len(chains)} found")
    print()

    m = evaluate(chains)

    print()
    print("=" * 45)
    print(f"  Precision  : {m['precision']:.2f}")
    print(f"  Recall     : {m['recall']:.2f}")
    print(f"  F1 Score   : {m['f1']:.2f}")
    print(f"  TP={m['tp']}  FP={m['fp']}  FN={m['fn']}")
    print("=" * 45)

    if m["f1"] == 1.0:
        print("\n  [PASS] Engine correctly identifies the primary attack chain.")
    elif m["recall"] == 1.0:
        print("\n  [PARTIAL] Attack chain detected but not ranked first.")
    else:
        print("\n  [FAIL] Attack chain not detected. Check alerts.json and CAUSAL_WINDOW_SEC.")
