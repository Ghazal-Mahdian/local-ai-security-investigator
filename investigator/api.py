import json
from datetime import datetime, timezone
import requests
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from . import config
from .ingest import ingest
from .pipeline import build_investigations
from .llm import build_request, process_response, analyze
from .report import write_report, should_analyze, _lines

app = FastAPI(title="Local AI Security Investigator")
RUNS = config.OUTPUT / "runs"


class DatasetIn(BaseModel):
    dataset: str = "suspicious"


class RunAllIn(BaseModel):
    dataset: str = "suspicious"
    use_llm: bool = True


# ---------- helpers: each run is saved as data/output/runs/<run_id>.json ----------
def _save(run: dict):
    RUNS.mkdir(parents=True, exist_ok=True)
    (RUNS / f"{run['run_id']}.json").write_text(json.dumps(run, indent=2, default=str), encoding="utf-8")


def _load(run_id: str) -> dict:
    p = RUNS / f"{run_id}.json"
    if not p.exists():
        raise HTTPException(404, f"run {run_id} not found")
    return json.loads(p.read_text(encoding="utf-8"))


def _inv(run: dict, inv_id: str) -> dict:
    for i in run["investigations"]:
        if i["investigation_id"] == inv_id:
            return i
    raise HTTPException(404, f"{inv_id} not found in run {run['run_id']}")


def _summary(i: dict) -> dict:
    return {"investigation_id": i["investigation_id"], "severity": i["severity"],
            "severity_score": i["severity_score"], "src_ip": i["src_ip"], "dst_ip": i["dst_ip"],
            "start": i["start"], "end": i["end"], "event_types": i["event_types"],
            "needs_llm": should_analyze(i)}


# ---------- endpoints ----------
@app.get("/health")
def health():
    try:
        tags = requests.get(config.OLLAMA_URL.replace("/api/chat", "/api/tags"), timeout=5).json()
        models = [m["name"] for m in tags.get("models", [])]
        reachable = True
    except Exception:
        models, reachable = [], False
    return {"status": "ok", "model": config.MODEL, "ollama_reachable": reachable,
            "model_installed": config.MODEL in models}


@app.post("/ingest")
def api_ingest(req: DatasetIn):
    """Step 1: run Zeek + Suricata on data/samples/<dataset>.pcap"""
    try:
        res = ingest(req.dataset)
    except FileNotFoundError as e:
        raise HTTPException(404, str(e))
    _lines.cache_clear()   # logs changed, forget cached lines
    return res


@app.post("/investigate")
def api_investigate(req: DatasetIn):
    """Step 2: detection + ML + correlation -> investigations"""
    invs, meta = build_investigations(req.dataset)
    run_id = f"{req.dataset}-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
    _save({"run_id": run_id, "meta": meta, "investigations": invs, "llm_results": {}})
    return {"run_id": run_id, "meta": meta, "investigations": [_summary(i) for i in invs]}


@app.get("/runs/{run_id}/llm-request/{inv_id}")
def api_llm_request(run_id: str, inv_id: str):
    """Step 3a: the evidence pack + prompt, ready to send to Ollama"""
    inv = _inv(_load(run_id), inv_id)
    return {"run_id": run_id, "investigation_id": inv_id,
            "ollama_url": config.OLLAMA_URL, "body": build_request(inv)}


@app.post("/runs/{run_id}/llm-result/{inv_id}")
def api_llm_result(run_id: str, inv_id: str, ollama_response: dict):
    """Step 3b: receive Ollama's raw response, validate it, store it"""
    run = _load(run_id)
    inv = _inv(run, inv_id)
    content = (ollama_response.get("message") or {}).get("content", "")
    ns = ollama_response.get("total_duration")
    res = process_response(inv, content, round(ns / 1e9, 1) if ns else None)
    run["llm_results"][inv_id] = res
    _save(run)
    return {"run_id": run_id, "investigation_id": inv_id,
            "validation": res["validation"], "analysis": res["analysis"]}


@app.post("/runs/{run_id}/report")
def api_report(run_id: str):
    """Step 4: write the Markdown + JSON report"""
    run = _load(run_id)
    md, js = write_report(run["investigations"], run["llm_results"], run["meta"])
    return {"run_id": run_id, "report_md": str(md), "report_json": str(js),
            "investigations": [{**_summary(i),
                                "llm_validation_passed": run["llm_results"].get(i["investigation_id"], {})
                                .get("validation", {}).get("passed")} for i in run["investigations"]]}


@app.post("/run-all")
def api_run_all(req: RunAllIn):
    """Everything in one call, without n8n (handy for testing)."""
    api_ingest(DatasetIn(dataset=req.dataset))
    started = api_investigate(DatasetIn(dataset=req.dataset))
    run = _load(started["run_id"])
    if req.use_llm:
        for inv in run["investigations"]:
            if should_analyze(inv):
                run["llm_results"][inv["investigation_id"]] = analyze(inv)
        _save(run)
    return api_report(started["run_id"])