#!/usr/bin/env python3
"""
ingest.py — Read Wazuh alerts.json and extract structured events.
"""
import json
import sys
from datetime import datetime
from pathlib import Path

ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"

def parse_timestamp(ts_str):
    """Parse Wazuh timestamp to datetime."""
    try:
        return datetime.fromisoformat(ts_str.replace("Z","+00:00").replace("+0000","+00:00"))
    except Exception:
        return None

def extract_event(raw: dict) -> dict | None:
    """Normalise a single Wazuh alert into a flat event dict."""
    if raw.get("agent", {}).get("id")=="000":
        return None

    rule_groups = raw.get("rule", {}).get("groups",[])
    NOISE = {"rootcheck","syscheck","ossec","vulnerability-detector","scap"}
    if any(g in NOISE for g in rule_groups):
        return None
    try:
        event = {
            "id":          raw.get("id", ""),
            "timestamp":   raw.get("timestamp", ""),
            "dt":          parse_timestamp(raw.get("timestamp", "")),
            "rule_id":     raw.get("rule", {}).get("id", ""),
            "rule_desc":   raw.get("rule", {}).get("description", ""),
            "rule_level":  raw.get("rule", {}).get("level", 0),
            "rule_groups": raw.get("rule", {}).get("groups", []),
            "agent_name":  raw.get("agent", {}).get("name", "manager"),
            "agent_ip":    raw.get("agent", {}).get("ip", ""),
            "src_ip":      None,
            "dest_ip":     None,
            "dest_port":   None,
            "proto":       None,
            "http_url":    None,
            "alert_sig":   None,
            "location":    raw.get("location", ""),
        }

        # Suricata fields live under data.alert / data.http / data.src_ip
        data = raw.get("data", {})
        event["src_ip"]   = data.get("src_ip") or data.get("srcip")
        event["dest_ip"]  = data.get("dest_ip") or data.get("dstip")
        event["dest_port"]= data.get("dest_port") or data.get("dstport")
        event["proto"]    = data.get("proto")

        # HTTP layer
        http = data.get("http", {})
        if isinstance(http, dict):
            event["http_url"] = http.get("url")

        # Alert signature
        alert = data.get("alert", {})
        if isinstance(alert, dict):
            event["alert_sig"] = alert.get("signature")
        if not event["src_ip"] and not event["dest_ip"]:
            return None
        return event
    except Exception as e:
        return None

def load_alerts(path=ALERTS_PATH, limit=2000):
    """Load last `limit` alerts from Wazuh alerts.json."""
    events = []
    try:
        with open(path, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    raw = json.loads(line)
                    ev = extract_event(raw)
                    if ev:
                        events.append(ev)
                except json.JSONDecodeError:
                    continue
    except PermissionError:
        print(f"[!] Permission denied reading {path}. Run with sudo.", file=sys.stderr)
        sys.exit(1)
    except FileNotFoundError:
        print(f"[!] File not found: {path}", file=sys.stderr)
        sys.exit(1)

    # Sort by time, return last N
    events.sort(key=lambda e: e["dt"] or datetime.min)
    return events[-limit:]

if __name__ == "__main__":
    events = load_alerts()
    print(f"[+] Loaded {len(events)} events")
    for e in events[-5:]:
        print(f"  {e['timestamp']} | rule={e['rule_id']} | {e['src_ip']} → {e['dest_ip']} | {e['rule_desc'][:60]}")
