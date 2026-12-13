#!/usr/bin/env python3
"""
llm_analyst.py — Feed the causal chain to a local LLM and get
                  an analyst-grade narrative investigation summary.

Updated for IP-centric node model:
  - chain is a list of IP strings (node IDs = IP addresses)
  - techniques / tactics are sets; timestamps is a list
  - Added stop sequences to prevent LLM runaway output
"""
import json
import urllib.request
import urllib.error
from graph_engine import build_graph, get_attack_chains
from ingest import load_alerts

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL      = "phi3:mini"


def chain_to_prompt(G, chain: list) -> str:
    """Serialise the IP-centric attack chain into a structured LLM prompt."""
    stages = []
    for i, ip in enumerate(chain, 1):
        n = G.nodes[ip]

        # IP-centric model: techniques and tactics are sets
        techs  = ", ".join(sorted(n.get("techniques", {n.get("technique", "T????")})  ))
        tactic = n.get("tactic", "Unknown")
        count  = n.get("event_count", 1)
        ts     = n.get("timestamp", "—")

        # Edge transition to next node
        edge_label = ""
        if i < len(chain):
            next_ip = chain[i]          # chain is 0-indexed; i starts at 1
            if G.has_edge(ip, next_ip):
                edge = G.edges[ip, next_ip]
                edge_label = (
                    f"\n  → Transition : {edge.get('causal_type','sequential_activity')}"
                    f" (+{edge.get('delta_sec', 0):.0f}s)"
                )

        stages.append(
            f"Stage {i}: {ip}  [{techs}]  {tactic.upper()}\n"
            f"  Events seen : {count}\n"
            f"  Timestamp   : {ts}\n"
            f"  Rule desc   : {n.get('rule_desc', '—')}\n"
            f"  Signature   : {n.get('alert_sig') or '—'}\n"
            f"  URL         : {n.get('http_url') or '—'}"
            + edge_label
        )

    chain_text = "\n\n".join(stages)

    prompt = f"""You are a senior SOC analyst writing a formal incident investigation report.

Below is a causally-reconstructed attack chain extracted from SIEM and IDS telemetry.
Each node represents a unique host (IP address). Events are linked by causal relationship:
the host that was attacked becomes the source of the next attack — NOT just time proximity.

ATTACK CHAIN:
{chain_text}

Write a concise analyst report covering:
1. Executive Summary (2-3 sentences, non-technical)
2. Attack Narrative (walk through each stage, explain what the attacker did and why it matters)
3. Indicators of Compromise (list IPs, URLs, signatures observed)
4. Confidence Assessment (explain why this is a confirmed attack, not a false positive)
5. Recommended Immediate Actions (3-5 bullet points)

Be specific, reference the actual IPs and techniques observed. Write as a professional analyst.
Stop after completing section 5."""

    return prompt


def query_ollama(prompt: str) -> str:
    """Send prompt to local Ollama instance and stream response."""
    payload = json.dumps({
        "model": MODEL,
        "prompt": prompt,
        "stream": True,
        "options": {
            "num_predict": 600,
            "temperature": 0.3,
            "stop": ["\n\n\n\n", "ATTACK CHAIN:", "Below is a causally"]
        }
    }).encode("utf-8")

    req = urllib.request.Request(
        OLLAMA_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    full_response = []
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            print("\n[LLM Analysis]\n" + "─" * 60)
            for line in resp:
                chunk = json.loads(line.decode("utf-8"))
                token = chunk.get("response", "")
                print(token, end="", flush=True)
                full_response.append(token)
                if chunk.get("done"):
                    break
        print("\n" + "─" * 60)
    except urllib.error.URLError as e:
        print(f"[!] Ollama not reachable: {e}")
        print("[!] Is Ollama running? Try: ollama serve &")
        return ""

    return "".join(full_response)


if __name__ == "__main__":
    import os, sys
    from datetime import datetime

    events = load_alerts()
    G = build_graph(events)
    chains = get_attack_chains(G)

    if not chains:
        print("[!] No causal chains found. Fire the exploit and re-run.")
        sys.exit(1)

    primary = chains[0]
    print(f"[+] Analysing primary chain ({len(primary)} hops) with {MODEL}...")
    print(f"    Chain: {' → '.join(primary)}")

    prompt   = chain_to_prompt(G, primary)
    analysis = query_ollama(prompt)

    if analysis:
        output_dir = os.path.join(os.path.dirname(__file__), "..", "output")
        os.makedirs(output_dir, exist_ok=True)
        outfile = os.path.join(output_dir, f"llm_report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.txt")
        with open(outfile, "w") as f:
            f.write(f"PROMPT SENT:\n{prompt}\n\n{'='*60}\n\nLLM ANALYSIS:\n{analysis}")
        print(f"\n[+] Full report saved to {outfile}")
