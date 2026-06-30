#!/usr/bin/env python3
"""
MQTTfuzz - HTML Report Generator
Reads a JSON report and produces a styled HTML report.
"""

import json
import sys
import argparse
from pathlib import Path
from datetime import datetime

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>MQTTfuzz Report — {target}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Inter:wght@300;400;500;600&display=swap');

  :root {{
    --bg:        #0d0f14;
    --surface:   #13161d;
    --border:    #1e2330;
    --accent:    #e8673a;
    --accent2:   #f0a070;
    --ok:        #3dd68c;
    --warn:      #e8673a;
    --muted:     #5a6070;
    --text:      #c8cdd8;
    --text-hi:   #eef0f5;
    --mono:      'JetBrains Mono', monospace;
    --sans:      'Inter', sans-serif;
  }}

  * {{ box-sizing: border-box; margin: 0; padding: 0; }}

  body {{
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.6;
    min-height: 100vh;
  }}

  /* ── Header ── */
  header {{
    border-bottom: 1px solid var(--border);
    padding: 40px 60px 32px;
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
  }}

  .logo {{
    font-family: var(--mono);
    font-size: 11px;
    letter-spacing: 0.15em;
    color: var(--accent);
    text-transform: uppercase;
    margin-bottom: 8px;
  }}

  h1 {{
    font-size: 28px;
    font-weight: 600;
    color: var(--text-hi);
    letter-spacing: -0.02em;
  }}

  .meta {{
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    text-align: right;
    line-height: 1.8;
  }}

  /* ── Stats Bar ── */
  .stats {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    border-bottom: 1px solid var(--border);
  }}

  .stat {{
    padding: 28px 40px;
    border-right: 1px solid var(--border);
  }}
  .stat:last-child {{ border-right: none; }}

  .stat-value {{
    font-family: var(--mono);
    font-size: 36px;
    font-weight: 700;
    color: var(--text-hi);
    line-height: 1;
    margin-bottom: 6px;
  }}
  .stat-value.danger {{ color: var(--accent); }}
  .stat-value.ok {{ color: var(--ok); }}

  .stat-label {{
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.1em;
    color: var(--muted);
  }}

  /* ── Main Layout ── */
  main {{
    padding: 40px 60px;
    display: grid;
    grid-template-columns: 220px 1fr;
    gap: 40px;
  }}

  /* ── Sidebar ── */
  .sidebar {{
    position: sticky;
    top: 24px;
    align-self: start;
  }}

  .filter-label {{
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.12em;
    color: var(--muted);
    margin-bottom: 12px;
  }}

  .filter-btn {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    padding: 8px 12px;
    margin-bottom: 4px;
    border: 1px solid transparent;
    border-radius: 4px;
    background: none;
    color: var(--text);
    font-family: var(--sans);
    font-size: 13px;
    cursor: pointer;
    transition: all 0.15s;
    text-align: left;
  }}
  .filter-btn:hover, .filter-btn.active {{
    background: var(--surface);
    border-color: var(--border);
    color: var(--text-hi);
  }}
  .filter-btn .count {{
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    background: var(--bg);
    padding: 1px 6px;
    border-radius: 3px;
  }}

  /* ── Cases ── */
  .cases {{ }}

  .section-header {{
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.12em;
    color: var(--muted);
    margin-bottom: 12px;
    padding-bottom: 8px;
    border-bottom: 1px solid var(--border);
  }}

  .case {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 6px;
    margin-bottom: 8px;
    overflow: hidden;
    transition: border-color 0.15s;
  }}
  .case:hover {{ border-color: #2a3040; }}
  .case.anomaly {{ border-left: 3px solid var(--accent); }}
  .case.ok-case {{ border-left: 3px solid var(--ok); }}

  .case-header {{
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 16px;
    cursor: pointer;
    user-select: none;
  }}

  .case-id {{
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    min-width: 36px;
  }}

  .badge {{
    font-size: 10px;
    font-family: var(--mono);
    padding: 2px 8px;
    border-radius: 3px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    white-space: nowrap;
  }}
  .badge-anomaly {{ background: rgba(232,103,58,0.15); color: var(--accent); }}
  .badge-ok {{ background: rgba(61,214,140,0.12); color: var(--ok); }}

  .cat-badge {{
    font-size: 10px;
    font-family: var(--mono);
    padding: 2px 8px;
    border-radius: 3px;
    background: rgba(255,255,255,0.05);
    color: var(--muted);
    white-space: nowrap;
  }}

  .case-desc {{
    flex: 1;
    font-size: 13px;
    color: var(--text);
  }}

  .case-body {{
    display: none;
    padding: 0 16px 16px;
    border-top: 1px solid var(--border);
    margin-top: 0;
  }}
  .case-body.open {{ display: block; }}

  .detail-row {{
    display: grid;
    grid-template-columns: 100px 1fr;
    gap: 8px;
    margin-top: 10px;
    align-items: start;
  }}
  .detail-key {{
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.1em;
    color: var(--muted);
    padding-top: 2px;
  }}
  .detail-val {{
    font-family: var(--mono);
    font-size: 12px;
    color: var(--text);
    word-break: break-all;
  }}
  .detail-val.reason {{ color: var(--accent); }}
  .detail-val.ok-text {{ color: var(--ok); }}

  /* ── Findings ── */
  .findings {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 24px;
    margin-bottom: 32px;
  }}
  .findings h2 {{
    font-size: 13px;
    font-weight: 600;
    color: var(--text-hi);
    margin-bottom: 16px;
  }}
  .finding {{
    display: flex;
    gap: 12px;
    margin-bottom: 12px;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border);
  }}
  .finding:last-child {{ border-bottom: none; margin-bottom: 0; padding-bottom: 0; }}
  .finding-dot {{
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--accent);
    margin-top: 6px;
    flex-shrink: 0;
  }}
  .finding-text {{ font-size: 13px; line-height: 1.6; }}
  .finding-text strong {{ color: var(--text-hi); }}

  /* ── Footer ── */
  footer {{
    border-top: 1px solid var(--border);
    padding: 24px 60px;
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    display: flex;
    justify-content: space-between;
  }}
</style>
</head>
<body>

<header>
  <div>
    <div class="logo">MQTTfuzz // Security Research</div>
    <h1>Fuzzing Report</h1>
  </div>
  <div class="meta">
    <div>Target: {target}</div>
    <div>Generated: {timestamp}</div>
    <div>Protocol: MQTT v3.1.1</div>
  </div>
</header>

<div class="stats">
  <div class="stat">
    <div class="stat-value">{total}</div>
    <div class="stat-label">Total Cases</div>
  </div>
  <div class="stat">
    <div class="stat-value danger">{anomalies}</div>
    <div class="stat-label">Anomalies</div>
  </div>
  <div class="stat">
    <div class="stat-value ok">{passed}</div>
    <div class="stat-label">Handled Gracefully</div>
  </div>
  <div class="stat">
    <div class="stat-value">{categories}</div>
    <div class="stat-label">Attack Categories</div>
  </div>
</div>

<main>
  <aside class="sidebar">
    <div class="filter-label">Filter by category</div>
    <button class="filter-btn active" onclick="filter('all', this)">
      All <span class="count">{total}</span>
    </button>
    <button class="filter-btn" onclick="filter('anomaly', this)">
      ⚠ Anomalies <span class="count">{anomalies}</span>
    </button>
    {category_buttons}
  </aside>

  <div class="cases">
    <div class="findings">
      <h2>Key Findings</h2>
      {findings_html}
    </div>

    <div class="section-header">All fuzz cases — click to expand</div>
    {cases_html}
  </div>
</main>

<footer>
  <span>MQTTfuzz — IoT Protocol Fuzzer</span>
  <span>Hamouda Mohamed Radhi · M1 SSI · USTHB</span>
</footer>

<script>
  function filter(val, btn) {{
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    document.querySelectorAll('.case').forEach(c => {{
      if (val === 'all') {{ c.style.display = ''; return; }}
      if (val === 'anomaly') {{ c.style.display = c.classList.contains('anomaly') ? '' : 'none'; return; }}
      c.style.display = c.dataset.cat === val ? '' : 'none';
    }});
  }}

  function toggle(id) {{
    const body = document.getElementById('body-' + id);
    body.classList.toggle('open');
  }}
</script>
</body>
</html>
"""

CATEGORY_LABELS = {
    "malformed_header": "Malformed Header",
    "connect_fuzzing": "CONNECT Fuzzing",
    "publish_topic": "Topic Injection",
    "publish_payload": "Oversized Payload",
    "publish_qos": "Invalid QoS",
    "random_mutation": "Random Mutation",
}


def analyze_findings(results: list) -> list[tuple[str, bool]]:
    """Dynamically generate findings from JSON results."""
    findings = []
    
    # Group results by category and response type
    anomalies = [r for r in results if r["anomaly"]]
    normal = [r for r in results if not r["anomaly"]]
    
    # 1. Malformed Header analysis
    malformed = [r for r in anomalies if r["category"] == "malformed_header"]
    reset_cases = [r for r in malformed if "reset by peer" in r.get("anomaly_reason", "")]
    timeout_cases = [r for r in malformed if "timeout" in r.get("anomaly_reason", "").lower() or "hang" in r.get("anomaly_reason", "").lower()]
    
    if reset_cases:
        pkt_types = ", ".join([f"0x{r['description'].split(':')[1].strip()}" for r in reset_cases if ":" in r["description"]])
        findings.append((
            f"<strong>Invalid packet types cause connection reset</strong> — "
            f"Mosquitto immediately drops TCP connections when receiving packet types outside the MQTT spec ({pkt_types}). "
            f"This is correct, defensive behavior.",
            False
        ))
    
    if timeout_cases:
        descs = [r["description"] for r in timeout_cases]
        findings.append((
            f"<strong>Truncated packets cause hang/timeout</strong> — "
            f"Sending incomplete packets ({', '.join(descs)}) causes the broker to wait indefinitely for remaining data, "
            f"exhausting the socket timeout. This is a potential DoS vector.",
            True
        ))
    
    # 2. CONNECT Fuzzing analysis
    connect_anomalies = [r for r in anomalies if r["category"] == "connect_fuzzing"]
    connect_normal = [r for r in normal if r["category"] == "connect_fuzzing"]
    
    oversized_ok = [r for r in connect_normal if "oversized" in r["description"].lower()]
    if oversized_ok:
        sizes = [r["description"].split("(")[1].split(" bytes")[0] for r in oversized_ok if "(" in r["description"]]
        findings.append((
            f"<strong>Oversized Client IDs accepted silently</strong> — "
            f"Mosquitto accepts Client IDs of {', '.join(sizes)} bytes without error, "
            f"despite the MQTT 3.1.1 specification recommending a maximum of 23 characters. "
            f"This represents a specification deviation that could enable resource exhaustion.",
            True
        ))
    
    proto_rejected = [r for r in connect_normal if "protocol version" in r["description"].lower()]
    if proto_rejected:
        findings.append((
            f"<strong>Invalid protocol versions properly rejected</strong> — "
            f"Non-standard protocol versions ({len(proto_rejected)} tested) correctly return CONNACK with return code 0x01. "
            f"Mosquitto validates the protocol version before accepting the connection.",
            False
        ))
    
    # 3. Topic Injection analysis
    topic_anomalies = [r for r in anomalies if r["category"] == "publish_topic"]
    if topic_anomalies:
        findings.append((
            f"<strong>Malformed PUBLISH topics correctly rejected</strong> — "
            f"All {len(topic_anomalies)} topic injection attempts (wildcards, null bytes, path traversal, SQLi) "
            f"were rejected with connection reset. Mosquitto enforces strict topic validation.",
            False
        ))
    
    # 4. Payload analysis
    payload_anomalies = [r for r in anomalies if r["category"] == "publish_payload"]
    if payload_anomalies:
        sizes = [r["description"].split("(")[1].split(" bytes")[0] for r in payload_anomalies if "(" in r["description"]]
        findings.append((
            f"<strong>Oversized payloads correctly rejected</strong> — "
            f"Payloads of {', '.join(sizes)} bytes were all rejected with connection reset. "
            f"The broker enforces size limits and terminates gracefully rather than crashing.",
            False
        ))
    
    # 5. QoS analysis
    qos_anomalies = [r for r in anomalies if r["category"] == "publish_qos"]
    if qos_anomalies:
        values = [r["description"].split(":")[1].strip() for r in qos_anomalies if ":" in r["description"]]
        findings.append((
            f"<strong>Invalid QoS values correctly rejected</strong> — "
            f"QoS values {', '.join(values)} (outside the spec's 0-2 range) were all rejected with connection reset. "
            f"Mosquitto properly validates the QoS flag field.",
            False
        ))
    
    # 6. Random Mutation analysis
    mutation_anomalies = [r for r in anomalies if r["category"] == "random_mutation"]
    mutation_timeout = [r for r in mutation_anomalies if "timeout" in r.get("anomaly_reason", "").lower() or "hang" in r.get("anomaly_reason", "").lower()]
    mutation_reset = [r for r in mutation_anomalies if "reset" in r.get("anomaly_reason", "").lower()]
    
    if mutation_timeout:
        findings.append((
            f"<strong>Random mutation causes hang</strong> — "
            f"Single-byte mutations in the CONNECT packet can cause the broker to wait indefinitely "
            f"({len(mutation_timeout)} case(s)). This indicates the remaining-length parser is vulnerable "
            f"to malformed variable-length encoding.",
            True
        ))
    
    if mutation_reset:
        findings.append((
            f"<strong>Random mutation causes connection reset</strong> — "
            f"{len(mutation_reset)} mutation(s) corrupted the packet type or critical header bytes, "
            f"causing immediate rejection. This is expected behavior.",
            False
        ))
    
    return findings

def generate_report(json_path: str, output_path: str):
    with open(json_path, encoding="utf-8") as f:
        data = json.load(f)

    results = data["results"]
    meta = data["meta"]
    total = meta["total_cases"]
    anomalies_count = meta["anomalies"]
    passed = total - anomalies_count
    categories = list(set(r["category"] for r in results))

    # Category buttons
    cat_btns = ""
    for cat in categories:
        count = sum(1 for r in results if r["category"] == cat)
        label = CATEGORY_LABELS.get(cat, cat)
        cat_btns += f'<button class="filter-btn" onclick="filter(\'{cat}\', this)">{label} <span class="count">{count}</span></button>\n'

    # Findings HTML (dynamic analysis)
    findings = analyze_findings(results)
    findings_html = ""
    for text, is_finding in findings:
        dot_color = "var(--accent)" if is_finding else "var(--ok)"
        findings_html += f"""
        <div class="finding">
          <div class="finding-dot" style="background:{dot_color}"></div>
          <div class="finding-text">{text}</div>
        </div>"""

    # Cases HTML
    cases_html = ""
    for r in results:
        is_anomaly = r["anomaly"]
        css_class = "anomaly" if is_anomaly else "ok-case"
        badge_class = "badge-anomaly" if is_anomaly else "badge-ok"
        badge_text = "⚠ ANOMALY" if is_anomaly else "✓ OK"
        cat_label = CATEGORY_LABELS.get(r["category"], r["category"])

        reason_html = ""
        if is_anomaly and r.get("anomaly_reason"):
            reason_html = f"""
            <div class="detail-row">
              <div class="detail-key">Reason</div>
              <div class="detail-val reason">{r['anomaly_reason']}</div>
            </div>"""

        response_class = "ok-text" if not is_anomaly else ""
        response_val = r.get("response") or "—"
        if response_val and len(response_val) > 80:
            response_val = response_val[:80] + "..."

        cases_html += f"""
        <div class="case {css_class}" data-cat="{r['category']}">
          <div class="case-header" onclick="toggle({r['id']})">
            <span class="case-id">#{r['id']:03d}</span>
            <span class="badge {badge_class}">{badge_text}</span>
            <span class="cat-badge">{cat_label}</span>
            <span class="case-desc">{r['description']}</span>
          </div>
          <div class="case-body" id="body-{r['id']}">
            <div class="detail-row">
              <div class="detail-key">Payload</div>
              <div class="detail-val">{r['payload'][:80]}{'...' if len(r['payload']) > 80 else ''}</div>
            </div>
            <div class="detail-row">
              <div class="detail-key">Response</div>
              <div class="detail-val {response_class}">{response_val}</div>
            </div>
            {reason_html}
            <div class="detail-row">
              <div class="detail-key">Timestamp</div>
              <div class="detail-val">{r.get('timestamp', '—')}</div>
            </div>
          </div>
        </div>"""

    html = HTML_TEMPLATE.format(
        target=meta["target"],
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M"),
        total=total,
        anomalies=anomalies_count,
        passed=passed,
        categories=len(categories),
        category_buttons=cat_btns,
        findings_html=findings_html,
        cases_html=cases_html,
    )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"[+] HTML report saved: {output_path}")


def main():
    parser = argparse.ArgumentParser(description="MQTTfuzz HTML Report Generator")
    parser.add_argument("json", help="Path to JSON report")
    parser.add_argument("--output", default=None, help="Output HTML path")
    args = parser.parse_args()

    json_path = Path(args.json)
    if not json_path.exists():
        print(f"[!] File not found: {json_path}")
        sys.exit(1)

    output = args.output or str(json_path).replace(".json", ".html")
    generate_report(str(json_path), output)


if __name__ == "__main__":
    main()
