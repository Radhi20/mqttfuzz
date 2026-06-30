#!/usr/bin/env python3
"""
MQTTfuzz — Cross-Broker Comparison Tool
Compares fuzz results between two MQTT brokers (e.g., Mosquitto vs EMQX).
Usage:
    python compare.py report_mosquitto.json report_emqx.json
"""

import json
import sys
import argparse
from pathlib import Path
from dataclasses import dataclass

@dataclass
class ComparisonCase:
    id: int
    category: str
    description: str
    broker_a_anomaly: bool
    broker_b_anomaly: bool
    broker_a_reason: str
    broker_b_reason: str

    @property
    def differs(self) -> bool:
        return self.broker_a_anomaly != self.broker_b_anomaly

    @property
    def both_anomaly(self) -> bool:
        return self.broker_a_anomaly and self.broker_b_anomaly

    @property
    def only_a(self) -> bool:
        return self.broker_a_anomaly and not self.broker_b_anomaly

    @property
    def only_b(self) -> bool:
        return self.broker_b_anomaly and not self.broker_a_anomaly


def load_report(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def compare_reports(path_a: str, path_b: str, name_a: str = "Broker A", name_b: str = "Broker B"):
    report_a = load_report(path_a)
    report_b = load_report(path_b)
    
    a_results = {r["id"]: r for r in report_a["results"]}
    b_results = {r["id"]: r for r in report_b["results"]}
    
    cases = []
    for case_id in sorted(a_results.keys()):
        a = a_results[case_id]
        b = b_results.get(case_id, {})
        cases.append(ComparisonCase(
            id=case_id,
            category=a["category"],
            description=a["description"],
            broker_a_anomaly=a.get("anomaly", False),
            broker_b_anomaly=b.get("anomaly", False),
            broker_a_reason=a.get("anomaly_reason", ""),
            broker_b_reason=b.get("anomaly_reason", ""),
        ))
    
    # Stats
    total = len(cases)
    a_total = sum(1 for c in cases if c.broker_a_anomaly)
    b_total = sum(1 for c in cases if c.broker_b_anomaly)
    both = sum(1 for c in cases if c.both_anomaly)
    only_a = sum(1 for c in cases if c.only_a)
    only_b = sum(1 for c in cases if c.only_b)
    agree = total - (only_a + only_b)
    
    # Print summary
    print(f"\n{'='*60}")
    print(f"  MQTTfuzz — Cross-Broker Comparison")
    print(f"{'='*60}")
    print(f"\n  {name_a:>20}: {a_total:2d}/{total} anomalies")
    print(f"  {name_b:>20}: {b_total:2d}/{total} anomalies")
    print(f"\n  {'Both agree':>20}: {agree:2d}/{total} cases")
    print(f"  {'Both anomaly':>20}: {both:2d}/{total} cases")
    print(f"  {name_a + ' only':>20}: {only_a:2d} cases")
    print(f"  {name_b + ' only':>20}: {only_b:2d} cases")
    print(f"\n{'='*60}")
    
    # Detailed differences
    if only_a > 0:
        print(f"\n  >>> {name_a}-only anomalies ({only_a} cases):")
        for c in cases:
            if c.only_a:
                print(f"      #{c.id:03d} | {c.category:20s} | {c.description[:50]:50s}")
                print(f"           Reason: {c.broker_a_reason}")
    
    if only_b > 0:
        print(f"\n  >>> {name_b}-only anomalies ({only_b} cases):")
        for c in cases:
            if c.only_b:
                print(f"      #{c.id:03d} | {c.category:20s} | {c.description[:50]:50s}")
                print(f"           Reason: {c.broker_b_reason}")
    
    if both > 0:
        print(f"\n  >>> Shared anomalies ({both} cases):")
        for c in cases:
            if c.both_anomaly:
                print(f"      #{c.id:03d} | {c.category:20s} | {c.description[:50]:50s}")
    
    print(f"\n{'='*60}\n")
    
    # Generate Markdown comparison report
    md = generate_markdown(cases, name_a, name_b, a_total, b_total, both, only_a, only_b, agree)
    return md


def generate_markdown(cases, name_a, name_b, a_total, b_total, both, only_a, only_b, agree):
    lines = [
        "# Cross-Broker Comparison Report",
        "",
        f"**{name_a}** vs **{name_b}**",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| Total cases | {len(cases)} |",
        f"| {name_a} anomalies | {a_total} |",
        f"| {name_b} anomalies | {b_total} |",
        f"| Both anomaly | {both} |",
        f"| {name_a} only | {only_a} |",
        f"| {name_b} only | {only_b} |",
        f"| Agree (both OK) | {agree - both} |",
        "",
        "## Shared Anomalies",
        "",
    ]
    
    shared = [c for c in cases if c.both_anomaly]
    if shared:
        for c in shared:
            lines.append(f"- **Case #{c.id}** — {c.description} (`{c.category}`)")
            lines.append(f"  - {name_a}: `{c.broker_a_reason}`")
            lines.append(f"  - {name_b}: `{c.broker_b_reason}`")
    else:
        lines.append("None — no cases triggered anomalies in both brokers.")
    
    lines.extend(["", f"## {name_a}-Only Anomalies", ""])
    a_only = [c for c in cases if c.only_a]
    if a_only:
        for c in a_only:
            lines.append(f"- **Case #{c.id}** — {c.description} (`{c.category}`)")
            lines.append(f"  - Reason: `{c.broker_a_reason}`")
    else:
        lines.append("None.")
    
    lines.extend(["", f"## {name_b}-Only Anomalies", ""])
    b_only = [c for c in cases if c.only_b]
    if b_only:
        for c in b_only:
            lines.append(f"- **Case #{c.id}** — {c.description} (`{c.category}`)")
            lines.append(f"  - Reason: `{c.broker_b_reason}`")
    else:
        lines.append("None.")
    
    lines.extend(["", "## Key Observations", ""])
    
    # Auto-generate observations
    if a_total > b_total:
        lines.append(f"- **{name_a} is more strict** — it rejects more malformed input with connection resets.")
    elif b_total > a_total:
        lines.append(f"- **{name_b} is more strict** — it rejects more malformed input with connection resets.")
    else:
        lines.append("- Both brokers show similar overall anomaly counts.")
    
    a_topic = [c for c in a_only if c.category == "publish_topic"]
    b_topic = [c for c in b_only if c.category == "publish_topic"]
    if a_topic and not b_topic:
        lines.append(f"- **{name_a} enforces stricter topic validation** — all malformed topics trigger connection resets, while {name_b} handles them gracefully.")
    elif b_topic and not a_topic:
        lines.append(f"- **{name_b} enforces stricter topic validation** — all malformed topics trigger connection resets, while {name_a} handles them gracefully.")
    
    a_header = [c for c in a_only if c.category == "malformed_header"]
    b_header = [c for c in b_only if c.category == "malformed_header"]
    if a_header and not b_header:
        lines.append(f"- **{name_a} is more aggressive on invalid packet types** — immediately drops connections, while {name_b} silently ignores them.")
    
    if any(c.broker_b_reason and "Unknown CONNACK" in c.broker_b_reason for c in cases):
        lines.append(f"- **{name_b} shows anomalous CONNACK behavior** — returns non-standard return codes for certain protocol versions.")
    
    lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="MQTTfuzz — Cross-Broker Comparison")
    parser.add_argument("report_a", help="First JSON report (e.g., Mosquitto)")
    parser.add_argument("report_b", help="Second JSON report (e.g., EMQX)")
    parser.add_argument("--name-a", default="Broker A", help="Label for first broker")
    parser.add_argument("--name-b", default="Broker B", help="Label for second broker")
    parser.add_argument("--output", default="comparison.md", help="Output markdown file")
    args = parser.parse_args()
    
    md = compare_reports(args.report_a, args.report_b, args.name_a, args.name_b)
    
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(md)
    
    print(f"[+] Markdown comparison saved: {args.output}")


if __name__ == "__main__":
    main()
