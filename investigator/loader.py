import json
from pathlib import Path
import pandas as pd
from . import config

# Zeek uses names like "id.orig_h"; we rename them to something readable
ZEEK_RENAME = {
    "id.orig_h": "src_ip", "id.orig_p": "src_port",
    "id.resp_h": "dst_ip", "id.resp_p": "dst_port",
}


def _read_json_lines(path: Path) -> pd.DataFrame:
    """Read a JSON-lines file. Each row keeps its source file + line number."""
    if not path.exists():
        return pd.DataFrame()
    rows = []
    with open(path, encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            rec = json.loads(line)
            rec["_source_file"] = path.name
            rec["_line"] = line_no
            rows.append(rec)
    return pd.DataFrame(rows)


def load_zeek(dataset: str, log: str) -> pd.DataFrame:
    """Load one Zeek log, e.g. load_zeek('suspicious', 'conn')."""
    df = _read_json_lines(config.OUTPUT / "zeek" / dataset / f"{log}.log")
    if df.empty:
        return df
    df = df.rename(columns=ZEEK_RENAME)
    df["ts"] = pd.to_datetime(df["ts"], unit="s", utc=True)
    return df


def load_suricata_alerts(dataset: str) -> pd.DataFrame:
    """Load only the alert events from Suricata's eve.json."""
    df = _read_json_lines(config.OUTPUT / "suricata" / dataset / "eve.json")
    if df.empty:
        return df
    df = df[df["event_type"] == "alert"].copy()
    if df.empty:
        return df
    df["ts"] = pd.to_datetime(df["timestamp"], utc=True)
    df["signature"] = df["alert"].apply(lambda a: a.get("signature"))
    df["signature_id"] = df["alert"].apply(lambda a: a.get("signature_id"))
    df["sig_severity"] = df["alert"].apply(lambda a: a.get("severity"))
    df["category"] = df["alert"].apply(lambda a: a.get("category"))
    df = df.rename(columns={"dest_ip": "dst_ip", "dest_port": "dst_port"})
    return df.reset_index(drop=True)


def load_dataset(dataset: str) -> dict:
    """Load everything for one dataset (benign or suspicious)."""
    return {
        "conn": load_zeek(dataset, "conn"),
        "http": load_zeek(dataset, "http"),
        "ssh": load_zeek(dataset, "ssh"),
        "alerts": load_suricata_alerts(dataset),
    }