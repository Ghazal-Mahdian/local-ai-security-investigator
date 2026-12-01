from .loader import load_dataset, load_zeek
from .detect import run_detection
from .anomaly import train, run_anomaly
from .correlate import run_correlation


def build_investigations(dataset: str, baseline: str = "baseline"):
    """Run detection + ML + correlation for one dataset."""
    data = load_dataset(dataset)
    findings = run_detection(data)
    model, profile, n_windows = train(load_zeek(baseline, "conn"))
    ml, _ = run_anomaly(data["conn"], model, profile)
    for i, f in enumerate(ml, start=1):
        f["finding_id"] = f"M-{i:03d}"
    invs = run_correlation(dataset, data, findings + ml)
    meta = {"dataset": dataset, "baseline": baseline, "baseline_windows": n_windows,
            "rule_and_suricata_findings": len(findings), "ml_findings": len(ml)}
    return invs, meta