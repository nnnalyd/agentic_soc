# Agentic SOC — Causal Attack-Chain Reconstruction

An agentic Security Operations Centre (SOC) pipeline that turns a flood of raw
SIEM/IDS alerts into a single, analyst-ready incident narrative — automatically.

Modern SOCs are drowning in alert volume. Analysts spend most of their time
triaging individual events instead of understanding the broader attack story,
and traditional SIEM views surface alerts in isolation without reconstructing
*how* one event led to the next. This project builds that missing layer: it
ingests alerts from **Wazuh** and **Suricata**, filters out self-monitoring
noise, reconstructs a **directed causal graph** of the attack, maps each stage
to **MITRE ATT&CK**, and hands the top attack chain to a **local LLM** that
writes a formal investigation report — with no human input after ingestion.

The whole stack runs on open-source tooling, demonstrating that capabilities
usually reserved for expensive commercial platforms can be assembled for free.

---

## How it works

```
Wazuh alerts.json ──► ingest ──► enrich ──► graph engine ──► report ──► LLM analyst
 (+ Suricata eve)      normalise   MITRE /    causal graph    text +     narrative
                       & denoise   asset ctx  + chains        MITRE      investigation
                                                               │
                                                               └─► visualise (PNG)
```

The key idea is the **IP-hop causal rule**: an edge `A → B` is drawn only when
a host that was *attacked* (`dest_ip = A`) subsequently becomes the *source* of
an attack on another host (`src_ip = A`, `dest_ip = B`) within a time window.
Causality is inferred from the attack *moving through hosts* — not mere time
proximity — which is what lets the pipeline tell a real kill chain apart from
coincidental background traffic.

## Pipeline stages

All source lives in [`02-Code/causal-soc/src/`](02-Code/causal-soc/src/).

| Module | Role |
| --- | --- |
| [`ingest.py`](02-Code/causal-soc/src/ingest.py) | Reads Wazuh `alerts.json`, normalises each alert into a flat event, drops manager/self-monitoring noise (rootcheck, syscheck, vuln-detector). |
| [`enrich.py`](02-Code/causal-soc/src/enrich.py) | Context layer: authoritative MITRE mapping from Wazuh's own `rule.mitre` (keyword heuristics only as fallback), internal/external IP roles (RFC1918), benign-service detection (NTP/DNS/DHCP…), and an asset-criticality table. This is what kills the "NTP server as attack stage 3" class of false chain. |
| [`graph_engine.py`](02-Code/causal-soc/src/graph_engine.py) | Builds the IP-centric causal graph with NetworkX, classifies edge transitions (e.g. `scan_to_exploit`, `creds_enable_pivot`), and extracts/ranks attack chains by severity score. |
| [`llm_analyst.py`](02-Code/causal-soc/src/llm_analyst.py) | Serialises the top chain into a structured prompt and queries a local **Ollama** model (`phi3:mini`) for an analyst-grade narrative, IOCs, confidence assessment, and recommended actions. |
| [`report.py`](02-Code/causal-soc/src/report.py) | Generates the human-readable plain-text incident report with the primary chain, MITRE kill-chain checklist, and analyst verdict. |
| [`visualise.py`](02-Code/causal-soc/src/visualise.py) | Renders the causal graph to a PNG (severity-coloured nodes, labelled causal edges) with matplotlib. |
| [`main.py`](02-Code/causal-soc/src/main.py) | Orchestrates the full run: ingest → graph → chains → report → LLM → visualise. |

### Validation harness

Under [`02-Code/causal-soc/src/testing/`](02-Code/causal-soc/src/testing/):

- **`inject_traffic.py`** — synthetic Wazuh alert generator producing controlled, known-ground-truth attack scenarios.
- **`eval_metrics.py`** — precision / recall / F1 against the known attack chain.
- **`ablation.py`** — compares the full engine against *no-enrichment* and *naive temporal* baselines to quantify what each design decision contributes.
- **`sensitivity.py`** — sweeps the causal-trigger severity threshold to justify the chosen `rule_level >= 5`.

## The lab environment

The pipeline was developed and demonstrated against a live homelab, documented in:

- [`02-Code/Attack Docs/`](02-Code/Attack%20Docs/) — the red-team side: VMware network segmentation, a Log4Shell (CVE-2021-44228) RCE against Apache Solr, persistence, reconnaissance, a Chisel SOCKS tunnel, and SSH-key lateral movement into an internal client.
- [`02-Code/Defense Docs/`](02-Code/Defense%20Docs/) — the blue-team side: standing up Wazuh (manager + indexer + dashboard), Suricata with a custom Log4Shell JNDI rule, and wiring agent telemetry into the causal engine.

> The lab uses deliberately vulnerable services and placeholder credentials for
> demonstration only. Nothing here is a real secret.

Sample outputs (reports and the rendered causal graph) are in
[`03-Result/`](03-Result/), and the full written report is in
[`01-Subject Report/`](01-Subject%20Report/).

![Causal attack graph (IP-centric)](03-Result/graph.png)

*The reconstructed causal attack graph: severity-coloured host nodes linked
by typed causal edges (e.g. `scan_to_exploit`, `creds_enable_pivot`).*

## Running it

Requires Python 3.10+ (uses `X | None` type syntax).

```bash
pip install -r requirements.txt
# optional, for hierarchical graph layout: pygraphviz (else falls back to spring layout)
```

The pipeline reads Wazuh alerts from `/var/ossec/logs/alerts/alerts.json` and
expects a local Ollama instance (`http://localhost:11434`) serving `phi3:mini`
for the narrative step. From `02-Code/causal-soc/src/`:

```bash
python3 main.py              # full pipeline (needs sudo to read alerts.json)
```

To test without a live SIEM, generate synthetic traffic with known ground truth:

```bash
cd testing
python3 inject_traffic.py clean --out ./injected_clean.json
python3 eval_metrics.py ./injected_clean.json
python3 ablation.py ./injected_clean.json
python3 sensitivity.py ./injected_clean.json
```

## Stack

Python · NetworkX · matplotlib · Wazuh 4.7 · Suricata · Ollama (phi3:mini) ·
MITRE ATT&CK · VMware Workstation

## Repository layout

```
01-Subject Report/   Full written report (.docx)
02-Code/
  Attack Docs/       Red-team lab build & exploitation walkthrough
  Defense Docs/      Blue-team telemetry / SIEM setup
  causal-soc/src/    The pipeline + testing harness
03-Result/           Sample reports, screenshots, rendered causal graph
```
