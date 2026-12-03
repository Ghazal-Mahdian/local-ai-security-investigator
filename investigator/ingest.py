import json
import subprocess
from . import config


def _run(cmd: list) -> dict:
    r = subprocess.run(cmd, capture_output=True, text=True)
    return {"returncode": r.returncode, "stderr_tail": r.stderr[-800:]}


def _clear(folder):
    folder.mkdir(parents=True, exist_ok=True)
    for f in folder.iterdir():
        if f.is_file():
            f.unlink()


def run_zeek(dataset: str) -> dict:
    _clear(config.OUTPUT / "zeek" / dataset)
    return _run([
        "docker", "run", "--rm",
        "-v", f"{config.DATA}:/data",
        "-w", f"/data/output/zeek/{dataset}",
        "zeek/zeek", "zeek", "-C", "-r", f"/data/samples/{dataset}.pcap",
        "LogAscii::use_json=T", "policy/protocols/conn/community-id-logging",
    ])


def run_suricata(dataset: str) -> dict:
    _clear(config.OUTPUT / "suricata" / dataset)
    return _run([
        "docker", "run", "--rm",
        "-v", f"{config.DATA}:/data",
        "-v", f"{config.ROOT / 'suricata-lib'}:/var/lib/suricata",
        "jasonish/suricata:latest",
        "-r", f"/data/samples/{dataset}.pcap", "-k", "none",
        "--runmode", "single",   # one thread = same alerts + same line numbers every run
        "-l", f"/data/output/suricata/{dataset}",
        "--set", f"vars.address-groups.HOME_NET=[{','.join(config.HOME_NET)}]",
        "--set", "vars.address-groups.EXTERNAL_NET=any",
        "--set", "outputs.1.eve-log.community-id=true",
    ])


def ingest(dataset: str) -> dict:
    """Run Zeek + Suricata on data/samples/<dataset>.pcap and summarise the output."""
    pcap = config.SAMPLES / f"{dataset}.pcap"
    if not pcap.exists():
        raise FileNotFoundError(f"{pcap} not found")

    zeek = run_zeek(dataset)
    suricata = run_suricata(dataset)

    zeek_logs = {}
    for p in (config.OUTPUT / "zeek" / dataset).glob("*.log"):
        with open(p, encoding="utf-8") as f:
            zeek_logs[p.name] = sum(1 for _ in f)

    alerts = 0
    eve = config.OUTPUT / "suricata" / dataset / "eve.json"
    if eve.exists():
        with open(eve, encoding="utf-8") as f:
            alerts = sum(1 for line in f if line.strip() and json.loads(line).get("event_type") == "alert")

    return {"dataset": dataset, "pcap": f"data/samples/{dataset}.pcap",
            "zeek": zeek, "suricata": suricata,
            "zeek_log_lines": zeek_logs, "suricata_alerts": alerts}


if __name__ == "__main__":
    import sys
    print(json.dumps(ingest(sys.argv[1] if len(sys.argv) > 1 else "benign"), indent=2))