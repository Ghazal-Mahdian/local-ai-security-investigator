import pandas as pd
from . import config

SEVERITY_LEVELS = [(8, "critical"), (6, "high"), (3, "medium"), (1, "low"), (0, "informational")]


def _py(v):
    """Convert pandas/numpy values to plain Python (JSON-safe)."""
    if v is None:
        return None
    try:
        if pd.isna(v):
            return None
    except (TypeError, ValueError):
        pass
    return v.item() if hasattr(v, "item") else v


def _ts(s) -> pd.Timestamp:
    return pd.Timestamp(s)


# ---------- 1. Group findings ----------
def group_findings(findings: list) -> list:
    fs = sorted(findings, key=lambda f: (f["src_ip"], f["dst_ip"], f["start"]))
    groups, cur = [], None
    gap = pd.Timedelta(seconds=config.CORR_GAP_SEC)
    for f in fs:
        same_pair = cur and f["src_ip"] == cur["src_ip"] and f["dst_ip"] == cur["dst_ip"]
        if same_pair and _ts(f["start"]) <= _ts(cur["end"]) + gap:
            cur["findings"].append(f)
            cur["end"] = max(cur["end"], f["end"], key=_ts)
        else:
            cur = {"src_ip": f["src_ip"], "dst_ip": f["dst_ip"],
                   "start": f["start"], "end": f["end"], "findings": [f]}
            groups.append(cur)
    return groups


# ---------- 2. Link Suricata evidence -> Zeek ----------
def link_evidence(finding: dict, data: dict):
    conn = data["conn"]
    if conn.empty:
        return
    for ev in finding["evidence"]:
        if not ev.get("community_id") or ev.get("uid"):
            continue
        m = conn[conn["community_id"] == ev["community_id"]]
        if m.empty:
            continue
        uid = m.iloc[0]["uid"]
        ev["linked_zeek_uid"] = uid
        ev["linked_zeek_conn"] = f"zeek:conn.log#L{int(m.iloc[0]['_line'])}"
        for log in ("http", "ssh"):
            df = data[log]
            if not df.empty:
                hit = df[df["uid"] == uid]
                if not hit.empty:
                    ev[f"linked_zeek_{log}"] = f"zeek:{log}.log#L{int(hit.iloc[0]['_line'])}"


# ---------- 3. Zeek context ----------
def zeek_context(g: dict, data: dict) -> dict:
    start = _ts(g["start"]) - pd.Timedelta(seconds=60)
    end = _ts(g["end"]) + pd.Timedelta(seconds=60)

    def window(df):
        if df.empty:
            return df
        return df[(df["src_ip"] == g["src_ip"]) & (df["dst_ip"] == g["dst_ip"])
                  & (df["ts"] >= start) & (df["ts"] <= end)]

    conn, http, ssh = window(data["conn"]), window(data["http"]), window(data["ssh"])
    ctx = {"window": [start.isoformat(), end.isoformat()]}

    if not conn.empty:
        ctx["conn_summary"] = {
            "total_connections": int(len(conn)),
            "conn_states": {k: int(v) for k, v in conn["conn_state"].value_counts().items()},
            "distinct_dst_ports": int(conn["dst_port"].nunique()),
            "top_dst_ports": {int(k): int(v) for k, v in conn["dst_port"].value_counts().head(5).items()},
            "bytes_sent": int(pd.to_numeric(conn["orig_bytes"], errors="coerce").fillna(0).sum()),
            "bytes_received": int(pd.to_numeric(conn["resp_bytes"], errors="coerce").fillna(0).sum()),
        }

    if not http.empty:
        h = http.assign(status=pd.to_numeric(http["status_code"], errors="coerce").fillna(0).astype(int),
                        ua=http["user_agent"].fillna(""), method=http["method"].fillna(""))
        agg = (h.groupby(["method", "uri", "status", "ua"])
                .agg(count=("uid", "count"), first_seen=("ts", "min"), first_line=("_line", "min"))
                .reset_index().sort_values("first_seen"))
        ctx["http_requests"] = [{
            "method": r["method"], "uri": r["uri"], "status": int(r["status"]),
            "user_agent": r["ua"], "count": int(r["count"]),
            "first_seen": r["first_seen"].isoformat(),
            "evidence": f"zeek:http.log#L{int(r['first_line'])}",
        } for _, r in agg.head(15).iterrows()]

    if not ssh.empty:
        ctx["ssh_sessions"] = [{
            "ts": r["ts"].isoformat(),
            "auth_success": _py(r.get("auth_success")),
            "auth_attempts": _py(r.get("auth_attempts")),
            "client": _py(r.get("client")),
            "evidence": f"zeek:ssh.log#L{int(r['_line'])}",
        } for _, r in ssh.head(15).iterrows()]

    return ctx


# ---------- 4. Severity ----------
def _sig_points(f: dict) -> int:
    sigs = f["metrics"]["signatures"]
    if all(s.startswith("ET INFO") for s in sigs):
        return 0
    return {1: 3, 2: 2, 3: 1}.get(f["metrics"]["sig_severity"], 1)


def score_severity(inv: dict):
    pts, reasons = 0, []
    fs = inv["findings"]
    types = {f["event_type"] for f in fs}
    det_types = {f["detector"].split(":")[0] for f in fs}   # rule / suricata / ml

    if "port_scan" in types:
        pts += 1; reasons.append("+1 port scan rule fired (reconnaissance)")
    bf = [f for f in fs if f["event_type"] == "ssh_bruteforce"]
    if bf:
        pts += 3; reasons.append("+3 SSH brute-force rule fired")
        if any(f["metrics"]["successful_sessions"] > 0 for f in bf):
            pts += 4; reasons.append("+4 successful SSH login after failed attempts (possible compromise)")
    sur = [f for f in fs if f["detector"] == "suricata"]
    if sur:
        add = max(_sig_points(f) for f in sur)
        pts += add
        reasons.append(f"+{add} strongest Suricata signature" + (" (ET INFO only = informational)" if add == 0 else ""))
    if "anomaly" in types:
        pts += 1; reasons.append("+1 ML anomaly detector flagged this traffic")
    if len(det_types) >= 2:
        pts += 1; reasons.append(f"+1 {len(det_types)} detector types agree ({', '.join(sorted(det_types))})")

    level = next(name for threshold, name in SEVERITY_LEVELS if pts >= threshold)
    return level, pts, reasons


# ---------- Put it together ----------
def run_correlation(dataset: str, data: dict, findings: list) -> list:
    for f in findings:
        link_evidence(f, data)
    invs = []
    for i, g in enumerate(sorted(group_findings(findings), key=lambda g: g["start"]), start=1):
        inv = {"investigation_id": f"INV-{i:03d}", "dataset": dataset, **g}
        inv["finding_ids"] = [f["finding_id"] for f in g["findings"]]
        inv["event_types"] = sorted({f["event_type"] for f in g["findings"]})
        inv["detectors"] = sorted({f["detector"] for f in g["findings"]})
        inv["zeek_context"] = zeek_context(g, data)
        inv["severity"], inv["severity_score"], inv["severity_reasons"] = score_severity(inv)
        invs.append(inv)
    return invs


if __name__ == "__main__":
    import sys
    from .loader import load_dataset, load_zeek
    from .detect import run_detection
    from .anomaly import train, run_anomaly

    ds = sys.argv[1] if len(sys.argv) > 1 else "suspicious"
    data = load_dataset(ds)
    findings = run_detection(data)
    model, profile, _ = train(load_zeek("baseline", "conn"))
    ml, _ = run_anomaly(data["conn"], model, profile)
    for i, f in enumerate(ml, start=1):
        f["finding_id"] = f"M-{i:03d}"

    for inv in run_correlation(ds, data, findings + ml):
        print(f"\n{inv['investigation_id']}  [{inv['severity'].upper()} {inv['severity_score']}]  "
              f"{inv['src_ip']} -> {inv['dst_ip']}  {inv['start'][11:19]}-{inv['end'][11:19]}")
        print(f"   types: {', '.join(inv['event_types'])}")
        print(f"   findings: {', '.join(inv['finding_ids'])}")
        for r in inv["severity_reasons"]:
            print("     ", r)