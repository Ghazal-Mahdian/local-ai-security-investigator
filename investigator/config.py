from pathlib import Path
import os

# --- Paths ---
ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
SAMPLES = DATA / "samples"
OUTPUT = DATA / "output"
REPORTS = ROOT / "reports"

# --- Local LLM (Ollama) ---
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/chat")
MODEL = os.getenv("OLLAMA_MODEL", "llama3.1:8b")

# --- Network ---
HOME_NET = ["172.28.0.10", "172.28.0.20"]

# --- Detection thresholds ---
SCAN_DISTINCT_PORTS = 20   # distinct ports, one source -> one target
SCAN_WINDOW_SEC = 60
BRUTE_FAILED_AUTH = 3      # failed SSH sessions from one source
BRUTE_WINDOW_SEC = 120

# --- ML anomaly detection ---
ML_WINDOW_SEC = 10

# --- Correlation ---
CORR_GAP_SEC = 120   # findings closer than this (same src -> dst) are grouped

# --- Reporting ---
SEVERITY_ORDER = ["informational", "low", "medium", "high", "critical"]
LLM_MIN_SEVERITY = "high"   # only investigations at or above this go to the LLM