import json
import re
import time
import requests
from . import config

SYSTEM_PROMPT = """You are a careful SOC analyst assistant.
You are given an evidence pack from a network security investigation.
Rules:
- Use ONLY the evidence in the pack. Do not invent hosts, users, files, malware or events.
- Build a short timeline of what happened, in order.
- State clearly whether each attack step SUCCEEDED or FAILED, using the evidence
  (for example auth_success in ssh_sessions, HTTP status codes, open_ports_seen).
- Every claim in "reasoning" must cite evidence IDs exactly as written in the pack.
  Cite finding IDs (like F-010 or M-003) AND at least one raw log ID
  (like zeek:ssh.log#L5 or suricata:eve.json#L12) when one is available.
- If the evidence does not prove something, say so under "uncertainty".
- Severity was already set by rules. Do not change it; you may comment on it.
Return ONLY a JSON object with these keys:
{
  "interpretation": "2-3 sentence plain-English summary",
  "timeline": ["HH:MM:SS UTC - what happened (IDs)"],
  "outcome": "succeeded | failed | unknown - with the reason",
  "attack_stage": "e.g. reconnaissance, credential access, initial access, none",
  "reasoning": [{"claim": "...", "evidence": ["ID", "..."]}],
  "confidence": "low | medium | high",
  "uncertainty": ["what the evidence cannot tell us"],
  "alternative_explanations": ["benign or other explanations, judged against the evidence"],
  "severity_comment": "agree or disagree with the rule-based severity, and why",
  "recommended_next_steps": ["specific actions for a human analyst, naming hosts/accounts/ports"]
}"""

REQUIRED_KEYS = ["interpretation", "timeline", "outcome", "attack_stage", "reasoning",
                 "confidence", "uncertainty", "alternative_explanations",
                 "severity_comment", "recommended_next_steps"]

LLM_OPTIONS = {"temperature": 0, "seed": 42, "num_ctx": 8192}

ID_RE = re.compile(r"(?:zeek|suricata):[\w.]+#L\d+|\b(?:F|M|INV)-\d{3}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _ev_ids(e: dict) -> list:
    keys = ("linked_zeek_conn", "linked_zeek_http", "linked_zeek_ssh")
    return [e["id"]] + [e[k] for k in keys if e.get(k)]


def build_evidence_pack(inv: dict) -> dict:
    """Compact, LLM-friendly view of one investigation."""
    return {
        "investigation_id": inv["investigation_id"],
        "dataset": inv["dataset"],
        "source_ip": inv["src_ip"],
        "target_ip": inv["dst_ip"],
        "time_window_utc": [inv["start"], inv["end"]],
        "rule_based_severity": {"level": inv["severity"], "score": inv["severity_score"],
                                "reasons": inv["severity_reasons"]},
        "findings": [{
            "finding_id": f["finding_id"],
            "detector": f["detector"],
            "event_type": f["event_type"],
            "start": f["start"],
            "end": f["end"],
            "summary": f["summary"],
            "metrics": f["metrics"],
            "evidence_sample": [i for e in f["evidence"][:3] for i in _ev_ids(e)],
            "total_evidence": f["total_evidence"],
        } for f in inv["findings"]],
        "zeek_context": inv["zeek_context"],
    }


def _pack_text(inv: dict) -> str:
    return json.dumps(build_evidence_pack(inv), indent=1, default=str)


def key_facts(inv: dict) -> list:
    """Facts the LLM must not miss, derived from the evidence (not from the LLM)."""
    facts = {}
    for f in inv["findings"]:
        m = f["metrics"]
        if f["event_type"] == "ssh_bruteforce" and m.get("successful_sessions", 0) > 0:
            facts["successful SSH login after failed attempts"] = ["success", "succeeded", "logged in", "compromis"]
        if f["event_type"] == "port_scan":
            for p in m.get("open_ports_seen", []):
                facts[f"open port {p} found by the scan"] = [str(p)]
    return list(facts.items())


def validate(analysis: dict, pack_text: str, facts: list) -> dict:
    """Check the LLM answer against the evidence pack."""
    allowed_ids = set(ID_RE.findall(pack_text))
    known_ips = set(IP_RE.findall(pack_text))
    issues, cited, unsupported, uncited = [], [], [], []

    missing = [k for k in REQUIRED_KEYS if k not in analysis]
    if missing:
        issues.append(f"missing keys: {missing}")

    for item in analysis.get("reasoning") or []:
        if not isinstance(item, dict):
            uncited.append(str(item))
            continue
        ev = [str(e) for e in (item.get("evidence") or [])]
        if not ev:
            uncited.append(item.get("claim", ""))
        for e in ev:
            (cited if e in allowed_ids else unsupported).append(e)

    text = json.dumps(analysis).lower()
    unknown_ips = sorted(set(IP_RE.findall(text)) - known_ips)
    missed_facts = [fact for fact, words in facts if not any(w in text for w in words)]
    raw_cited = [c for c in cited if c.startswith(("zeek:", "suricata:"))]

    if unsupported:
        issues.append(f"cites evidence IDs not in the pack: {sorted(set(unsupported))}")
    if uncited:
        issues.append(f"{len(uncited)} claim(s) without evidence")
    if unknown_ips:
        issues.append(f"mentions IPs not in the evidence: {unknown_ips}")
    if missed_facts:
        issues.append(f"missed key facts: {missed_facts}")
    if not raw_cited:
        issues.append("no raw log evidence cited (only finding IDs)")

    return {"passed": not issues, "issues": issues,
            "cited_ids": sorted(set(cited)), "unsupported_ids": sorted(set(unsupported)),
            "uncited_claims": uncited, "unknown_ips": unknown_ips,
            "missed_key_facts": missed_facts, "raw_log_citations": len(raw_cited)}


def build_request(inv: dict) -> dict:
    """The exact request body to send to Ollama's /api/chat (n8n can send this)."""
    return {
        "model": config.MODEL,
        "stream": False,
        "format": "json",
        "options": LLM_OPTIONS,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "Evidence pack:\n" + _pack_text(inv)},
        ],
    }


def process_response(inv: dict, content: str, duration_sec=None) -> dict:
    """Parse + validate the LLM's answer (whoever called Ollama: Python or n8n)."""
    try:
        analysis = json.loads(content)
        if not isinstance(analysis, dict):
            analysis = {}
    except (json.JSONDecodeError, TypeError):
        analysis = {}

    return {
        "model": config.MODEL,
        "runtime": "Ollama",
        "endpoint": config.OLLAMA_URL,
        "options": LLM_OPTIONS,
        "duration_sec": duration_sec,
        "analysis": analysis,
        "validation": validate(analysis, _pack_text(inv), key_facts(inv)) if analysis
                      else {"passed": False, "issues": ["LLM did not return valid JSON"]},
        "raw_response": content,
    }


def analyze(inv: dict) -> dict:
    """Call Ollama directly from Python (used when n8n is not in the loop)."""
    t0 = time.time()
    r = requests.post(config.OLLAMA_URL, json=build_request(inv), timeout=900)
    r.raise_for_status()
    content = r.json()["message"]["content"]
    return process_response(inv, content, round(time.time() - t0, 1))


if __name__ == "__main__":
    import sys
    from .pipeline import build_investigations
    ds = sys.argv[1] if len(sys.argv) > 1 else "suspicious"
    invs, _ = build_investigations(ds)
    inv = max(invs, key=lambda i: i["severity_score"])
    print(f"Analyzing {inv['investigation_id']} [{inv['severity']}] with {config.MODEL} ...")
    res = analyze(inv)
    print(json.dumps(res["analysis"], indent=2))
    print("\nVALIDATION:")
    print(json.dumps(res["validation"], indent=2))
    print(f"\nTook {res['duration_sec']}s")