import hashlib
import json
from datetime import datetime, timezone
from functools import lru_cache
import pandas as pd
from . import config


def _t(s) -> str:
    return pd.Timestamp(s).strftime("%Y-%m-%d %H:%M:%S UTC")


def _md_list(items) -> list:
    return [f"- {x}" for x in (items or [])] or ["- (none)"]


def should_analyze(inv: dict) -> bool:
    order = config.SEVERITY_ORDER
    return order.index(inv["severity"]) >= order.index(config.LLM_MIN_SEVERITY)


def pcap_info(dataset: str) -> dict:
    p = config.SAMPLES / f"{dataset}.pcap"
    if not p.exists():
        return {"file": str(p), "sha256": None, "bytes": None}
    return {"file": f"data/samples/{dataset}.pcap",
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            "bytes": p.stat().st_size}


@lru_cache(maxsize=None)
def _lines(path_str: str) -> list:
    with open(path_str, encoding="utf-8") as f:
        return f.read().splitlines()


def raw_line(ev_id: str, dataset: str) -> str:
    """'zeek:conn.log#L72' -> the exact line from that log file."""
    try:
        tool, rest = ev_id.split(":", 1)
        fname, line = rest.split("#L")
        return _lines(str(config.OUTPUT / tool / dataset / fname))[int(line) - 1]
    except Exception as e:
        return f"(could not read {ev_id}: {e})"


def rule_steps(inv: dict) -> list:
    """Next steps from fixed rules (reliable, not AI-generated)."""
    steps, fs, types = [], inv["findings"], set(inv["event_types"])
    src, dst = inv["src_ip"], inv["dst_ip"]

    if "ssh_bruteforce" in types:
        steps.append(f"Review SSH/auth logs on {dst} for logins from {src} and what happened after them.")
        if any(f["metrics"].get("successful_sessions", 0) for f in fs if f["event_type"] == "ssh_bruteforce"):
            steps.append(f"Treat the account used on {dst} as compromised: reset its password, "
                         "check for new SSH keys, cron jobs and new users.")
            steps.append(f"Block or isolate {src} until the activity is explained.")
        steps.append("Enforce key-based SSH login and rate limiting (for example fail2ban).")

    if "port_scan" in types:
        ports = sorted({p for f in fs if f["event_type"] == "port_scan"
                        for p in f["metrics"].get("open_ports_seen", [])})
        steps.append(f"Confirm the open ports found by the scan {ports} are expected, and limit who can reach them.")

    web = [f for f in fs if f["detector"] == "suricata" and f["metrics"].get("dst_port") in (80, 443, 8080)
           and any(not s.startswith("ET INFO") for s in f["metrics"]["signatures"])]
    if web:
        steps.append(f"Check the web server logs on {dst} for the same requests and confirm nothing "
                     "sensitive was returned (see HTTP status codes in section 6).")

    # Slow scan: many ports, mostly failed, but the port-scan rule did not fire
    c = inv["zeek_context"].get("conn_summary", {})
    total = c.get("total_connections", 0)
    failed = total - c.get("conn_states", {}).get("SF", 0)
    if "port_scan" not in types and c.get("distinct_dst_ports", 0) >= 5 and total and failed / total >= 0.8:
        steps.append(f"Possible slow port scan: {c['distinct_dst_ports']} ports probed from {src}, "
                     f"{failed} of {total} connections failed. The port-scan rule did not fire (below its "
                     "threshold); review the connections in section 9 and consider a longer detection window.")

    if types == {"anomaly"}:
        steps.append("Only the ML model flagged this. Compare the raw connections with the baseline "
                     "before escalating; it may be a false positive.")

    if not steps:
        if inv["severity"] == "informational":
            steps.append("No action needed beyond normal monitoring (informational only).")
        else:
            steps.append("No rule-based playbook matches this pattern. Review the evidence in "
                         "sections 4-6 and decide whether to escalate.")
    return steps


def render_investigation(inv: dict, llm: dict, dataset: str, src: dict) -> list:
    z = inv["zeek_context"]
    L = [f"## {inv['investigation_id']}: {inv['severity'].upper()} (score {inv['severity_score']})", ""]

    # 1. Data source
    L += ["### 1. Data source and timestamps",
          f"- Input: `{src['file']}` (SHA-256 `{src['sha256']}`)",
          f"- Source -> target: `{inv['src_ip']}` -> `{inv['dst_ip']}`",
          f"- Activity window: {_t(inv['start'])} to {_t(inv['end'])}",
          f"- Zeek context window: {_t(z['window'][0])} to {_t(z['window'][1])}", ""]

    # 2. Detection type
    L += ["### 2. Detection / event type",
          f"- Event types: {', '.join(inv['event_types'])}",
          f"- Detectors: {', '.join(inv['detectors'])}", ""]

    # 3. Severity
    L += ["### 3. Severity and reason",
          f"**{inv['severity'].upper()}** (score {inv['severity_score']}, rule-based):"]
    L += _md_list(inv["severity_reasons"]) + [""]

    # 4. Supporting evidence
    L += ["### 4. Supporting evidence",
          "| Finding | Detector | Type | Time (UTC) | Summary | Evidence (sample) |",
          "|---|---|---|---|---|---|"]
    for f in inv["findings"]:
        ev = ", ".join(f"`{e['id']}`" for e in f["evidence"][:3])
        more = f["total_evidence"] - min(3, len(f["evidence"]))
        L.append(f"| {f['finding_id']} | {f['detector']} | {f['event_type']} | {_t(f['start'])[11:19]} "
                 f"| {f['summary']} | {ev} (+{more} more) |")

    # 5. Anomaly result
    L += ["", "### 5. Anomaly-detection result"]
    ml = [f for f in inv["findings"] if f["event_type"] == "anomaly"]
    if not ml:
        L.append("- No ML anomaly in this investigation (the traffic looked like the baseline).")
    for f in ml:
        m = f["metrics"]
        L.append(f"- **{f['finding_id']}** {_t(f['start'])[11:19]} to {_t(f['end'])[11:19]}: "
                 f"{m['anomalous_windows']} anomalous {m['window_sec']}s window(s), "
                 f"lowest score {m['lowest_score']} (below 0 = anomalous)")
        L += [f"  - {d}" for d in m["top_deviations"]]
    L.append("- *Meaning: the Isolation Forest was trained only on baseline traffic. A negative score means "
             "the window does not look like normal traffic. It shows how unusual, not how dangerous.*")

    # 6. Zeek context
    L += ["", "### 6. Correlated Zeek information"]
    if "conn_summary" in z:
        c = z["conn_summary"]
        L.append(f"- Connections: {c['total_connections']} | states: {c['conn_states']} | "
                 f"distinct ports: {c['distinct_dst_ports']} | bytes sent/received: "
                 f"{c['bytes_sent']}/{c['bytes_received']}")
    if z.get("ssh_sessions"):
        L += ["", "**SSH sessions (ssh.log)**",
              "| Time | auth_success | attempts | client | evidence |", "|---|---|---|---|---|"]
        L += [f"| {_t(s['ts'])[11:19]} | {s['auth_success']} | {s['auth_attempts']} | {s['client']} "
              f"| `{s['evidence']}` |" for s in z["ssh_sessions"]]
    if z.get("http_requests"):
        L += ["", "**HTTP requests (http.log, grouped)**",
              "| First seen | Method | URI | Status | User agent | Count | evidence |",
              "|---|---|---|---|---|---|---|"]
        L += [f"| {_t(h['first_seen'])[11:19]} | {h['method']} | `{h['uri']}` | {h['status']} "
              f"| {h['user_agent']} | {h['count']} | `{h['evidence']}` |" for h in z["http_requests"]]
    links = [e for f in inv["findings"] for e in f["evidence"] if e.get("linked_zeek_uid")]
    if links:
        L += ["", "**Suricata -> Zeek links (community_id -> uid)**"]
        L += [f"- `{e['id']}` -> uid `{e['linked_zeek_uid']}` -> "
              f"`{e.get('linked_zeek_http') or e.get('linked_zeek_ssh') or e.get('linked_zeek_conn')}`"
              for e in links]

    # 7. LLM analysis
    L += ["", "### 7. Local AI analysis"]
    if not llm:
        L.append(f"- Not sent to the LLM (severity below `{config.LLM_MIN_SEVERITY}`).")
    else:
        a, v = llm["analysis"], llm["validation"]
        L += [f"- Model: `{llm['model']}` via {llm['runtime']} (`{llm['endpoint']}`), "
              f"options {llm['options']}, took {llm['duration_sec']}s",
              f"- **Interpretation:** {a.get('interpretation', '')}",
              f"- **Outcome:** {a.get('outcome', '')}",
              f"- **Attack stage:** {a.get('attack_stage', '')}",
              f"- **Confidence:** {a.get('confidence', '')}",
              "", "**Timeline**"] + _md_list(a.get("timeline"))
        L += ["", "**Reasoning (with cited evidence)**"]
        L += [f"- {r.get('claim', '')}: " + ", ".join(f"`{e}`" for e in r.get("evidence", []))
              for r in a.get("reasoning", []) if isinstance(r, dict)]
        L += ["", "**Uncertainty**"] + _md_list(a.get("uncertainty"))
        L += ["", "**Possible explanations / alternatives**"] + _md_list(a.get("alternative_explanations"))
        L += ["", f"**Comment on severity:** {a.get('severity_comment', '')}"]
        L += ["", f"**Automatic validation: {'PASSED' if v.get('passed') else 'FAILED'}**"]
        L += _md_list(v.get("issues"))
        L.append("- *Validation checks that cited IDs exist, key facts are mentioned and no unknown IPs "
                 "appear. It does not prove each citation supports its claim; a human should check.*")

    # 8. Next steps
    L += ["", "### 8. Recommended next steps for a human analyst", "", "**From the rules:**"]
    L += _md_list(rule_steps(inv))
    if llm:
        L += ["", "**From the LLM (verify before acting):**"]
        L += _md_list(llm["analysis"].get("recommended_next_steps"))

    # 9. Evidence appendix
    L += ["", "### 9. Evidence appendix (raw log lines)"]
    ids = []
    if llm:
        ids += [str(e) for r in llm["analysis"].get("reasoning", []) if isinstance(r, dict)
                for e in r.get("evidence", []) if str(e).startswith(("zeek:", "suricata:"))]
    for f in inv["findings"]:
        ids += [e["id"] for e in f["evidence"][:2]]
        ids += list(f["metrics"].get("open_port_evidence", {}).values())
    ids += [s["evidence"] for s in z.get("ssh_sessions", [])]
    for i in list(dict.fromkeys(ids))[:40]:
        line = raw_line(i, dataset)
        if len(line) > 1500:
            line = line[:1500] + " ...(truncated)"
        L += ["", f"`{i}`", "```json", line, "```"]
    return L


def write_report(invs: list, llm_results: dict, meta: dict):
    ds = meta["dataset"]
    now = datetime.now(timezone.utc)
    run_id = f"{ds}-{now:%Y%m%dT%H%M%SZ}"
    src = pcap_info(ds)
    config.REPORTS.mkdir(exist_ok=True)

    md = [f"# Security Investigation Report: `{ds}`", "",
          f"- Run ID: `{run_id}`",
          f"- Generated: {now:%Y-%m-%d %H:%M:%S} UTC",
          f"- Input: `{src['file']}` ({src['bytes']} bytes, SHA-256 `{src['sha256']}`)",
          f"- Pipeline: Zeek + Suricata -> rules + Isolation Forest (trained on `{meta['baseline']}`, "
          f"{meta['baseline_windows']} windows) -> correlation -> `{config.MODEL}` (Ollama)",
          f"- Findings: {meta['rule_and_suricata_findings']} rule/Suricata + {meta['ml_findings']} ML "
          f"-> {len(invs)} investigations", "",
          "## Summary",
          "| ID | Severity | Source -> Target | Time (UTC) | Event types | LLM |",
          "|---|---|---|---|---|---|"]
    for inv in invs:
        md.append(f"| {inv['investigation_id']} | {inv['severity'].upper()} ({inv['severity_score']}) "
                  f"| {inv['src_ip']} -> {inv['dst_ip']} | {_t(inv['start'])[11:19]} to {_t(inv['end'])[11:19]} "
                  f"| {', '.join(inv['event_types'])} | {'yes' if inv['investigation_id'] in llm_results else 'no'} |")
    md.append("")
    for inv in sorted(invs, key=lambda i: -i["severity_score"]):
        md += render_investigation(inv, llm_results.get(inv["investigation_id"]), ds, src) + ["", "---", ""]

    md_path = config.REPORTS / f"{run_id}.md"
    md_path.write_text("\n".join(md), encoding="utf-8")
    json_path = config.REPORTS / f"{run_id}.json"
    payload = {"run_id": run_id, "generated_at": now.isoformat(), "data_source": src, "meta": meta,
               "model": config.MODEL,
               "investigations": [{**inv, "llm": llm_results.get(inv["investigation_id"])} for inv in invs]}
    json_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return md_path, json_path


if __name__ == "__main__":
    import sys
    from .pipeline import build_investigations
    from .llm import analyze

    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    ds = args[0] if args else "suspicious"
    use_llm = "--no-llm" not in sys.argv

    invs, meta = build_investigations(ds)
    llm_results = {}
    for inv in invs:
        if use_llm and should_analyze(inv):
            print(f"LLM analyzing {inv['investigation_id']} [{inv['severity']}] ... (several minutes)")
            llm_results[inv["investigation_id"]] = analyze(inv)
    md, js = write_report(invs, llm_results, meta)
    print("Report:", md)
    print("JSON:  ", js)