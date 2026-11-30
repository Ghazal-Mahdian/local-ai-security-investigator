import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from . import config
from .detect import FAILED_STATES, MAX_EVIDENCE, _ev, _iso

FEATURES = ["n_conns", "distinct_dst_ports", "failed_ratio",
            "mean_duration", "mean_orig_bytes", "mean_resp_bytes"]


def build_windows(conn: pd.DataFrame):
    """Summarise traffic per (src, dst, 10-second window)."""
    df = conn.copy()
    df["window"] = df["ts"].dt.floor(f"{config.ML_WINDOW_SEC}s")
    df["failed"] = df["conn_state"].isin(FAILED_STATES).astype(int)
    for c in ["duration", "orig_bytes", "resp_bytes"]:
        df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0)

    win = df.groupby(["src_ip", "dst_ip", "window"]).agg(
        n_conns=("uid", "count"),
        distinct_dst_ports=("dst_port", "nunique"),
        failed_ratio=("failed", "mean"),
        mean_duration=("duration", "mean"),
        mean_orig_bytes=("orig_bytes", "mean"),
        mean_resp_bytes=("resp_bytes", "mean"),
    ).reset_index()
    return win, df


def train(train_conn: pd.DataFrame):
    """Learn what 'normal' looks like from baseline traffic only."""
    win, _ = build_windows(train_conn)
    X = np.log1p(win[FEATURES])
    model = IsolationForest(n_estimators=200, random_state=42).fit(X)
    profile = {"median": win[FEATURES].median(), "mean": X.mean(), "std": X.std(ddof=0)}
    return model, profile, len(win)


def explain(row, profile) -> list:
    """Top 3 features furthest from normal (z-score on the model's log scale)."""
    z = {f: (np.log1p(row[f]) - profile["mean"][f]) / (profile["std"][f] + 0.1) for f in FEATURES}
    top = sorted(z.items(), key=lambda kv: abs(kv[1]), reverse=True)[:3]
    return [f"{f}: {row[f]:.2f} vs normal {profile['median'][f]:.2f} ({v:+.1f} sd)" for f, v in top]


def run_anomaly(conn: pd.DataFrame, model, baseline):
    """Score windows; merge back-to-back anomalous windows into findings."""
    win, df = build_windows(conn)
    X = np.log1p(win[FEATURES])
    win["score"] = model.decision_function(X)      # below 0 = anomalous
    win["anomalous"] = model.predict(X) == -1

    findings = []
    anom = win[win["anomalous"]].sort_values(["src_ip", "dst_ip", "window"]).copy()
    if anom.empty:
        return findings, win

    gap = anom.groupby(["src_ip", "dst_ip"])["window"].diff().dt.total_seconds()
    anom["grp"] = (gap.isna() | (gap > config.ML_WINDOW_SEC)).cumsum()

    for _, g in anom.groupby("grp"):
        worst = g.loc[g["score"].idxmin()]
        start = g["window"].min()
        end = g["window"].max() + pd.Timedelta(seconds=config.ML_WINDOW_SEC)
        rows = df[(df["src_ip"] == worst["src_ip"]) & (df["dst_ip"] == worst["dst_ip"])
                  & (df["ts"] >= start) & (df["ts"] < end)].sort_values("ts")
        findings.append({
            "detector": "ml:isolation_forest",
            "event_type": "anomaly",
            "src_ip": worst["src_ip"],
            "dst_ip": worst["dst_ip"],
            "start": _iso(start),
            "end": _iso(end),
            "summary": f"{len(g)} anomalous window(s); lowest score {worst['score']:.3f}",
            "metrics": {
                "model": "IsolationForest(n_estimators=200, random_state=42)",
                "window_sec": config.ML_WINDOW_SEC,
                "lowest_score": round(float(worst["score"]), 4),
                "anomalous_windows": int(len(g)),
                "top_deviations": explain(worst, baseline),
                "worst_window_features": {f: round(float(worst[f]), 2) for f in FEATURES},
            },
            "evidence": [_ev(r, "zeek") for _, r in rows.head(MAX_EVIDENCE).iterrows()],
            "total_evidence": int(len(rows)),
        })
    return findings, win


if __name__ == "__main__":
    from .loader import load_zeek
    model, baseline, n = train(load_zeek("baseline", "conn"))
    print(f"Trained on {n} baseline windows\n")
    for ds in ["benign", "suspicious"]:
        findings, win = run_anomaly(load_zeek(ds, "conn"), model, baseline)
        print(f"== {ds}: {int(win['anomalous'].sum())} of {len(win)} windows anomalous ==")
        for f in findings:
            print(f"{f['start'][11:19]}-{f['end'][11:19]}  {f['src_ip']} -> {f['dst_ip']}  "
                  f"score {f['metrics']['lowest_score']}")
            for d in f["metrics"]["top_deviations"]:
                print("      ", d)
        print()