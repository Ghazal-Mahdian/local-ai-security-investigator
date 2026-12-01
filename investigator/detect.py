import pandas as pd
from . import config

# Zeek states that mean "connection did not complete normally"
FAILED_STATES = {"REJ", "S0", "RSTO", "RSTOS0", "RSTR", "RSTRH", "SH", "SHR", "OTH"}
MAX_EVIDENCE = 10  # sample evidence rows kept per finding (total is stored too)


def _clean(v):
    """Turn pandas NaN into None so it saves cleanly as JSON."""
    return None if v is None or (isinstance(v, float) and pd.isna(v)) else v


def _iso(ts) -> str:
    return pd.Timestamp(ts).isoformat()


def _ev(row, tool: str) -> dict:
    """One evidence pointer: which file + line, plus the IDs that link logs."""
    return {
        "id": f"{tool}:{row['_source_file']}#L{int(row['_line'])}",
        "ts": _iso(row["ts"]),
        "uid": _clean(row.get("uid")),
        "community_id": _clean(row.get("community_id")),
    }


def _sessions(df: pd.DataFrame, gap_sec: int) -> pd.DataFrame:
    """Group rows per (src, dst). A new session starts after a gap > gap_sec."""
    df = df.sort_values(["src_ip", "dst_ip", "ts"]).copy()
    gap = df.groupby(["src_ip", "dst_ip"])["ts"].diff().dt.total_seconds()
    df["session"] = (gap.isna() | (gap > gap_sec)).cumsum()
    return df


# ---------- Rule 1: port scan ----------
def detect_port_scans(conn: pd.DataFrame) -> list:
    findings = []
    if conn.empty:
        return findings
    failed = conn[conn["conn_state"].isin(FAILED_STATES)]
    if failed.empty:
        return findings

    for _, s in _sessions(failed, config.SCAN_WINDOW_SEC).groupby("session"):
        ports = s["dst_port"].nunique()
        if ports < config.SCAN_DISTINCT_PORTS:
            continue
        duration = (s["ts"].max() - s["ts"].min()).total_seconds()
        open_ports = sorted(int(p) for p in s.loc[s["conn_state"] == "RSTO", "dst_port"].unique())
        open_rows = s[s["conn_state"] == "RSTO"]
        first = s.iloc[0]
        findings.append({
            "detector": "rule:port_scan",
            "event_type": "port_scan",
            "src_ip": first["src_ip"],
            "dst_ip": first["dst_ip"],
            "start": _iso(s["ts"].min()),
            "end": _iso(s["ts"].max()),
            "summary": f"{ports} distinct ports probed in {duration:.1f}s; open ports seen: {open_ports}",
            "metrics": {
                "rule": f"distinct_ports >= {config.SCAN_DISTINCT_PORTS}, gaps <= {config.SCAN_WINDOW_SEC}s",
                "distinct_ports": int(ports),
                "failed_connections": int(len(s)),
                "duration_sec": round(duration, 2),
                "open_ports_seen": open_ports,
                "open_port_evidence": {str(int(r["dst_port"])): f"zeek:{r['_source_file']}#L{int(r['_line'])}"
                                       for _, r in open_rows.iterrows()},
                "conn_states": {k: int(v) for k, v in s["conn_state"].value_counts().items()},
            },
            "evidence": [_ev(r, "zeek") for _, r in s.head(MAX_EVIDENCE).iterrows()],
            "total_evidence": int(len(s)),
        })
    return findings


# ---------- Rule 2: SSH brute force ----------
def detect_ssh_bruteforce(ssh: pd.DataFrame) -> list:
    findings = []
    if ssh.empty or "auth_success" not in ssh.columns:
        return findings

    for _, s in _sessions(ssh, config.BRUTE_WINDOW_SEC).groupby("session"):
        failed = s[s["auth_success"].eq(False)]
        if len(failed) < config.BRUTE_FAILED_AUTH:
            continue
        success = s[s["auth_success"].eq(True)]
        first = s.iloc[0]
        attempts = s["auth_attempts"].fillna(0).sum() if "auth_attempts" in s.columns else 0
        findings.append({
            "detector": "rule:ssh_bruteforce",
            "event_type": "ssh_bruteforce",
            "src_ip": first["src_ip"],
            "dst_ip": first["dst_ip"],
            "start": _iso(s["ts"].min()),
            "end": _iso(s["ts"].max()),
            "summary": f"{len(failed)} failed SSH sessions"
                       + (" followed by a SUCCESSFUL login" if len(success) else ""),
            "metrics": {
                "rule": f"failed_sessions >= {config.BRUTE_FAILED_AUTH}, gaps <= {config.BRUTE_WINDOW_SEC}s",
                "failed_sessions": int(len(failed)),
                "successful_sessions": int(len(success)),
                "total_sessions": int(len(s)),
                "auth_attempts_total": int(attempts),
                "client": _clean(first.get("client")),
                "server_port": int(first["dst_port"]),
            },
            "evidence": [_ev(r, "zeek") for _, r in s.head(MAX_EVIDENCE).iterrows()],
            "total_evidence": int(len(s)),
        })
    return findings


# ---------- Detector 3: Suricata signatures (merged per connection) ----------
def detect_suricata(alerts: pd.DataFrame) -> list:
    findings = []
    if alerts.empty:
        return findings
    key = alerts["community_id"].fillna(alerts["flow_id"].astype(str))

    for _, g in alerts.groupby(key):
        first = g.iloc[0]
        sigs = sorted(g["signature"].unique())
        findings.append({
            "detector": "suricata",
            "event_type": "signature_alert",
            "src_ip": first["src_ip"],
            "dst_ip": first["dst_ip"],
            "start": _iso(g["ts"].min()),
            "end": _iso(g["ts"].max()),
            "summary": "; ".join(sigs),
            "metrics": {
                "signatures": sigs,
                "signature_ids": sorted(int(x) for x in g["signature_id"].unique()),
                "categories": sorted(g["category"].dropna().unique()),
                "sig_severity": int(g["sig_severity"].min()),  # 1 = highest
                "dst_port": int(first["dst_port"]),
            },
            "evidence": [_ev(r, "suricata") for _, r in g.head(MAX_EVIDENCE).iterrows()],
            "total_evidence": int(len(g)),
        })
    return findings


def run_detection(data: dict) -> list:
    findings = (detect_port_scans(data["conn"])
                + detect_ssh_bruteforce(data["ssh"])
                + detect_suricata(data["alerts"]))
    findings.sort(key=lambda f: f["start"])
    for i, f in enumerate(findings, start=1):
        f["finding_id"] = f"F-{i:03d}"
    return findings


if __name__ == "__main__":
    import sys
    from .loader import load_dataset
    ds = sys.argv[1] if len(sys.argv) > 1 else "suspicious"
    for f in run_detection(load_dataset(ds)):
        print(f"{f['finding_id']}  {f['event_type']:<16} {f['src_ip']} -> {f['dst_ip']}  "
              f"{f['start'][11:19]}  {f['summary']}")