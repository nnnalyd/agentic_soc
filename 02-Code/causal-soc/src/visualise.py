#!/usr/bin/env python3
"""
visualise.py — Causal attack graph visualisation for Milestone B report.
Saves to ~/causal-soc/output/graph.png

Updated for IP-centric node model:
  - Nodes are unique IP addresses (not per-event)
  - Colour driven by max_level (highest-severity event seen on that host)
  - Label shows IP + primary technique + event count
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import networkx as nx

from ingest import load_alerts
from graph_engine import build_graph

ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"
OUT_PATH    = "/home/wazuh/causal-soc/output/graph.png"


def get_attr(G, node, key, default=None):
    return G.nodes[node].get(key, default)


def node_color(level):
    if level >= 13:
        return "#e63946"   # critical — red
    elif level >= 10:
        return "#f4a261"   # high — orange
    elif level >= 7:
        return "#e9c46a"   # medium-high — yellow
    else:
        return "#457b9d"   # medium/low — blue


def short_ip(ip):
    """Return last two octets of an IP for compact labelling."""
    if not ip:
        return "?"
    parts = ip.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else ip


def visualise():
    print(f"[+] Loading alerts from {ALERTS_PATH}")
    events = load_alerts(ALERTS_PATH, limit=2000)
    print(f"    {len(events)} events loaded")

    G = build_graph(events)
    print(f"    {G.number_of_nodes()} IP nodes, {G.number_of_edges()} causal edges")

    # Remove isolated nodes (no causal links — noise events)
    isolated = list(nx.isolates(G))
    G.remove_nodes_from(isolated)
    print(f"    {len(isolated)} isolated nodes removed")
    print(f"    Drawing {G.number_of_nodes()} connected nodes")

    if G.number_of_nodes() == 0:
        print("[!] No connected nodes — nothing to draw.")
        return

    # ── Layout ────────────────────────────────────────────────────────────────
    try:
        pos = nx.nx_agraph.graphviz_layout(G, prog="dot")
        print("    Layout: graphviz dot (hierarchical)")
    except Exception:
        pos = nx.spring_layout(G, seed=42, k=3.0)
        print("    Layout: spring (graphviz not available)")

    # ── Per-node attributes ───────────────────────────────────────────────────
    colors  = []
    sizes   = []
    labels  = {}

    for n in G.nodes():
        # IP-centric model: n IS the IP address
        # max_level holds the highest-severity event seen on this host
        lvl    = get_attr(G, n, "max_level", get_attr(G, n, "rule_level", 0))
        tech   = get_attr(G, n, "technique", "T????")
        count  = get_attr(G, n, "event_count", 1)

        colors.append(node_color(lvl))
        sizes.append(max(800, 800 + lvl * 80))
        # Label: short IP + technique + event count
        labels[n] = f"{short_ip(n)}\n{tech}\n({count} evt)"

    # ── Edge labels ───────────────────────────────────────────────────────────
    edge_labels = {}
    for u, v, data in G.edges(data=True):
        causal = data.get("causal_type", "")
        delta  = data.get("delta_sec", 0)
        edge_labels[(u, v)] = f"{causal}\n+{delta:.0f}s"

    # ── Figure ────────────────────────────────────────────────────────────────
    fig, ax = plt.subplots(figsize=(22, 13))
    fig.patch.set_facecolor("#0d1117")
    ax.set_facecolor("#0d1117")
    ax.set_title(
        "Agentic SOC — Causal Attack Graph (IP-Centric)",
        color="white", fontsize=17, fontweight="bold", pad=18
    )

    nx.draw_networkx_nodes(
        G, pos,
        node_color=colors,
        node_size=sizes,
        alpha=0.93,
        ax=ax
    )

    nx.draw_networkx_edges(
        G, pos,
        edge_color="#8899aa",
        arrows=True,
        arrowsize=20,
        width=2.0,
        connectionstyle="arc3,rad=0.08",
        ax=ax
    )

    nx.draw_networkx_labels(
        G, pos,
        labels=labels,
        font_size=8,
        font_color="white",
        font_weight="bold",
        ax=ax
    )

    # Edge labels (causal_type) — only draw if graph is small enough to read
    if G.number_of_edges() <= 15:
        nx.draw_networkx_edge_labels(
            G, pos,
            edge_labels=edge_labels,
            font_size=6,
            font_color="#aabbcc",
            bbox=dict(boxstyle="round,pad=0.2", fc="#161b22", alpha=0.7),
            ax=ax
        )

    # ── Legend ────────────────────────────────────────────────────────────────
    legend_patches = [
        mpatches.Patch(color="#e63946", label="Critical  (max level ≥ 13)"),
        mpatches.Patch(color="#f4a261", label="High      (max level 10–12)"),
        mpatches.Patch(color="#e9c46a", label="Medium    (max level 7–9)"),
        mpatches.Patch(color="#457b9d", label="Low       (max level < 7)"),
    ]
    ax.legend(
        handles=legend_patches,
        loc="upper left",
        facecolor="#161b22",
        edgecolor="#30363d",
        labelcolor="white",
        fontsize=9,
        framealpha=0.85
    )

    ax.axis("off")
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)

    plt.tight_layout()
    plt.savefig(OUT_PATH, dpi=150, bbox_inches="tight",
                facecolor=fig.get_facecolor())
    print(f"\n[+] Graph saved → {OUT_PATH}")


if __name__ == "__main__":
    visualise()
