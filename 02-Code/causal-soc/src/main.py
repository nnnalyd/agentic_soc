#!/usr/bin/env python3
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

from datetime import datetime
from ingest       import load_alerts
from graph_engine import build_graph, get_attack_chains
from report       import generate_report
from llm_analyst  import chain_to_prompt, query_ollama
from visualise    import visualise

ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"
OUTPUT_DIR  = os.path.join(os.path.dirname(__file__), "..", "output")


def main():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    stamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")

    # ── 1. Ingest ─────────────────────────────────────────────────────────────
    print("[1/5] Loading alerts...")
    events = load_alerts(ALERTS_PATH, limit=2000)
    print(f"      {len(events)} events loaded")
    if not events:
        print("[!] No events found. Check alerts.json path.")
        sys.exit(1)

    # ── 2. Build causal graph ─────────────────────────────────────────────────
    print("[2/5] Building causal graph...")
    G = build_graph(events)
    total_events = sum(G.nodes[n].get("event_count", 1) for n in G.nodes)
    print(f"      {G.number_of_nodes()} IP nodes, {G.number_of_edges()} causal edges")
    print(f"      {total_events} total events aggregated")

    # ── 3. Extract attack chains ──────────────────────────────────────────────
    print("[3/5] Extracting attack chains...")
    chains = get_attack_chains(G)
    print(f"      {len(chains)} chains found")
    if chains:
        print(f"      Primary chain: {' → '.join(chains[0])}")

    # ── 4. Generate plain-text report and SAVE IT ─────────────────────────────
    print("[4/5] Generating incident report...")
    report_text = generate_report(G, chains)
    print(report_text)

    report_path = os.path.join(OUTPUT_DIR, f"report_{stamp}.txt")
    with open(report_path, "w") as f:
        f.write(report_text)
    print(f"\n[+] Report saved → {report_path}")

    # ── 5. LLM narrative and SAVE IT ─────────────────────────────────────────
    if chains:
        print("\n[5/5] Querying LLM for analyst narrative...")
        prompt    = chain_to_prompt(G, chains[0])
        narrative = query_ollama(prompt)

        if narrative:
            llm_path = os.path.join(OUTPUT_DIR, f"llm_report_{stamp}.txt")
            with open(llm_path, "w") as f:
                f.write(f"PROMPT SENT:\n{prompt}\n\n{'='*60}\n\nLLM ANALYSIS:\n{narrative}")
            print(f"[+] LLM report saved → {llm_path}")
        else:
            print("[!] LLM returned empty response — is Ollama running?")
    else:
        print("[5/5] No chains to analyse — skipping LLM.")

    # ── Visualise ─────────────────────────────────────────────────────────────
    print("\n[+] Generating causal graph PNG...")
    visualise()
    print("[+] All done.")


if __name__ == "__main__":
    main()
