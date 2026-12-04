import csv
import json
import pandas as pd
from . import config

TOL = pd.Timedelta(seconds=30)   # allowed time slack around each answer-key window
REQUIRED_COLS = ["case_id", "pcap", "label", "event_type", "start_utc", "end_utc",
                 "dst_ip", "expected_ids", "expected_ml"]


def _t(s) -> pd.Timestamp:
    return pd.Timestamp(str(s).lstrip("~"))


def _read_answer_key() -> list:
    """Read expected_results.csv safely (ignores a BOM, blank lines and stray spaces)."""
    path = config.SAMPLES / "expected_results.csv"
    with open(path, encoding="utf-8-sig") as f:
        lines = [line for line in f if line.strip()]
    reader = csv.DictReader(lines)
    reader.fieldnames = [h.strip() for h in (reader.fieldnames or [])]
    missing = [c for c in REQUIRED_COLS if c not in reader.fieldnames]
    if missing:
        raise ValueError(f"{path.name}: missing columns {missing}. "
                         f"First line found: {reader.fieldnames}. "
                         "The first line must be: case_id,pcap,label,event_type,...")
    return [{k: (v or "").strip() for k, v in row.items()} for row in reader]


def _latest_report(ds: str):
    files = sorted(config.REPORTS.glob(f"{ds}-*.json"))
    if not files:
        raise FileNotFoundError(f"no report for '{ds}' in {config.REPORTS}")
    return files[-1]


def _findings(report: dict) -> list:
    out = []
    for inv in report["investigations"]:
        for f in inv["findings"]:
            out.append({**f, "inv": inv["investigation_id"], "inv_sev": inv["severity"]})
    return out


def _kind(f: dict) -> str:
    if f["detector"].startswith("rule:"):
        return "rule"
    if f["detector"].startswith("ml:"):
        return "ml"
    if all(s.startswith("ET INFO") for s in f["metrics"]["signatures"]):
        return "suricata_info"
    return "suricata"


def _first_evidence(f: dict) -> pd.Timestamp:
    """Earliest real log timestamp behind a finding (not the rounded ML window start)."""
    times = [_t(e["ts"]) for e in f.get("evidence", []) if e.get("ts")]
    return min(times) if times else _t(f["start"])


def _verdict(expected: str, hit: bool) -> str:
    if expected in ("alert", "anomaly"):
        return "TP" if hit else "FN (missed)"
    if expected in ("no_alert", "normal"):
        return "FP" if hit else "TN"
    return "TP (caught)" if hit else "FN (expected miss)"   # may_miss / uncertain


def evaluate() -> tuple:
    rows = _read_answer_key()
    reports, results = {}, []

    for r in rows:
        ds = r["pcap"].replace(".pcap", "")
        if ds not in reports:
            p = _latest_report(ds)
            reports[ds] = (p.name, json.loads(p.read_text(encoding="utf-8")))
        rep = reports[ds][1]

        start, end = _t(r["start_utc"]), _t(r["end_utc"])
        dsts = r["dst_ip"].split(";")
        malicious = r["label"] == "malicious"
        attacks = [(_t(a["start_utc"]) - TOL, _t(a["end_utc"]) + TOL, a["dst_ip"].split(";"))
                   for a in rows if a["label"] == "malicious" and a["pcap"] == r["pcap"]]

        hits = []
        for f in _findings(rep):
            if f["dst_ip"] not in dsts:
                continue
            fs, fe = _t(f["start"]), _t(f["end"])
            if fs > end + TOL or fe < start - TOL:
                continue
            # attack cases: ET INFO-only alerts are background noise, not part of the attack
            if malicious and _kind(f) == "suricata_info":
                continue
            # benign cases: ignore findings explained by an attack at the same time
            if not malicious and any(f["dst_ip"] in d and fs <= ae and fe >= a_s
                                     for a_s, ae, d in attacks):
                continue
            hits.append(f)

        kinds = sorted({_kind(f) for f in hits})
        ids_hit = any(k in ("rule", "suricata") for k in kinds)
        ml_hit = "ml" in kinds
        delay = None
        if malicious and hits:
            delay = round((min(_first_evidence(f) for f in hits) - start).total_seconds(), 1)

        results.append({
            "case": r["case_id"], "report": ds, "label": r["label"], "event": r["event_type"],
            "expected_ids": r["expected_ids"], "ids_result": _verdict(r["expected_ids"], ids_hit),
            "expected_ml": r["expected_ml"], "ml_result": _verdict(r["expected_ml"], ml_hit),
            "fired": ", ".join(kinds) or "none",
            "findings": ", ".join(f["finding_id"] for f in hits) or "-",
            "investigations": ", ".join(sorted({f"{f['inv']} ({f['inv_sev']})" for f in hits})) or "-",
            "delay_sec": delay,
        })
    return results, {ds: v[0] for ds, v in reports.items()}


def to_markdown(results: list, used: dict) -> str:
    mal = [r for r in results if r["label"] == "malicious"]
    ben = [r for r in results if r["label"] == "benign"]
    detected = [r for r in mal if r["fired"] != "none"]
    ids_fp = [r for r in ben if r["ids_result"] == "FP"]
    ml_fp = [r for r in ben if r["ml_result"] == "FP"]

    L = ["# Test Results vs Answer Key", "",
         "Reports used: " + ", ".join(f"`{v}`" for v in used.values()),
         "Answer key: `data/samples/expected_results.csv`", "",
         f"- Attacks detected (any detector): **{len(detected)} / {len(mal)}**",
         f"- Benign cases with an IDS false positive: **{len(ids_fp)} / {len(ben)}**",
         f"- Benign cases with an ML false positive: **{len(ml_fp)} / {len(ben)}**", "",
         "Notes:",
         "- `suricata_info` = ET INFO signatures only (scored as informational). "
         "IDS result counts behaviour rules + non-INFO Suricata signatures.",
         "- For attack cases, ET INFO-only alerts are ignored (background noise).",
         "- For benign cases, findings that overlap an attack window are ignored.",
         "- First detection = earliest log timestamp behind a matching finding, minus the "
         "answer-key start time (attack cases only).",
         "- Finding and investigation IDs are numbered per report.", "",
         "| Case | Report | Label | Event | Expected IDS | IDS result | Expected ML | ML result "
         "| Detectors fired | Findings | Investigation(s) | First detection (s after start) |",
         "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in results:
        L.append(f"| {r['case']} | {r['report']} | {r['label']} | {r['event']} | {r['expected_ids']} "
                 f"| {r['ids_result']} | {r['expected_ml']} | {r['ml_result']} | {r['fired']} "
                 f"| {r['findings']} | {r['investigations']} "
                 f"| {r['delay_sec'] if r['delay_sec'] is not None else '-'} |")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    results, used = evaluate()
    md = to_markdown(results, used)
    out = config.ROOT / "evaluation" / "test_results.md"
    out.write_text(md, encoding="utf-8")
    print(md)
    print(f"Saved: {out}")