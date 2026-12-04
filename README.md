# Local AI Security Investigation System

A local security investigation pipeline that combines **intrusion detection**, **ML anomaly detection**, **Zeek event correlation**, a **local LLM**, and **n8n automation**. It takes a packet capture and produces a structured investigation report in which every finding traces back to the exact log line behind it.

Everything runs on one Windows 11 laptop. No data leaves the machine.

```
pcap ─► Zeek + Suricata ─► rules + Isolation Forest ─► correlation ─► llama3.1:8b ─► report
                     (all steps orchestrated by n8n through a local API)
```

---

## Contents
1. [Components](#1-components)
2. [Local LLM](#2-local-llm)
3. [How it works](#3-how-it-works)
4. [Setup (first time)](#4-setup-first-time)
5. [Start the system](#5-start-the-system)
6. [Run an investigation with n8n](#6-run-an-investigation-with-n8n)
7. [Provide your own input data](#7-provide-your-own-input-data)
8. [Find and read the report](#8-find-and-read-the-report)
9. [Run without n8n](#9-run-without-n8n)
10. [Evaluation](#10-evaluation)
11. [Repository layout](#11-repository-layout)
12. [Sample data and lab](#12-sample-data-and-lab)
13. [Troubleshooting](#13-troubleshooting)

---

## 1. Components

| Part | Tool | Where |
|---|---|---|
| Network logs | Zeek (JSON + `community_id`) | Docker `zeek/zeek` |
| Signature IDS | Suricata 8 + ET Open rules (single-thread mode) | Docker `jasonish/suricata` |
| Behaviour rules | Python: port scan, SSH brute force | `investigator/detect.py` |
| Anomaly detection | scikit-learn Isolation Forest, 10 s windows | `investigator/anomaly.py` |
| Correlation | Groups findings, links Suricata <-> Zeek, rule-based severity | `investigator/correlate.py` |
| Local LLM | llama3.1:8b on Ollama | Windows host |
| Reports | Markdown + JSON with an evidence appendix | `investigator/report.py` |
| API | FastAPI (n8n calls it) | `investigator/api.py` |
| Automation | n8n workflow | `n8n/workflow.json` |

---

## 2. Local LLM

| | |
|---|---|
| Model | **llama3.1:8b** (8.0B parameters, Q4_K_M quantization, GGUF) |
| Runtime | **Ollama** for Windows (version recorded in `docs/llm-details.txt`) |
| Local API | `POST http://localhost:11434/api/chat` (from n8n: `http://host.docker.internal:11434/api/chat`) |
| Settings | `temperature 0`, `seed 42`, `num_ctx 8192`, `format: json` (reproducible answers) |

The LLM receives an **evidence pack** (findings, metrics, Zeek context, evidence IDs) and must return JSON with: interpretation, timeline, outcome, attack stage, reasoning with cited evidence IDs, confidence, uncertainty, alternative explanations and next steps.

Every answer is **validated automatically**: cited IDs must exist, key facts (for example "the login succeeded") must be mentioned, at least one raw log line must be cited, and no unknown IPs may appear. Severity is set by rules, not by the LLM.

---

## 3. How it works

| Step | n8n node | API endpoint | What happens |
|---|---|---|---|
| 1 | Ingest | `POST /ingest` | Zeek + Suricata read `data/samples/<dataset>.pcap` |
| 2 | Investigate | `POST /investigate` | Rules + Isolation Forest -> findings -> grouped into investigations with severity |
| 3 | Pick / Needs LLM? | | Only HIGH/CRITICAL investigations go to the LLM |
| 4 | Get evidence pack | `GET /runs/{run}/llm-request/{inv}` | API returns the prompt + evidence pack |
| 5 | Ask local LLM | Ollama `/api/chat` | **n8n carries the evidence to the LLM** |
| 6 | Validate LLM answer | `POST /runs/{run}/llm-result/{inv}` | API checks the answer against the evidence |
| 7 | Write report | `POST /runs/{run}/report` | Markdown + JSON report |

**Evidence IDs** look like `zeek:ssh.log#L6` or `suricata:eve.json#L75`: tool, file and line number. Suricata alerts are linked to Zeek through `community_id`, then to `http.log` / `ssh.log` through Zeek's `uid`.

---

## 4. Setup (first time)

**Requirements:** Windows 11, 16 GB RAM recommended, about 15 GB of free disk space.

### 4.1 Install the tools
- **WSL2:** `wsl --install` (restart if asked)
- **Docker Desktop** with the WSL2 backend
- **Ollama for Windows**
- **Python 3.11+** and **Git**
- **VS Code** (optional, recommended)

### 4.2 Get the code and Python packages
```powershell
git clone https://github.com/Ghazal-Mahdian/local-ai-security-investigator.git
cd local-ai-security-investigator
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -r requirements.txt
```

### 4.3 Get the LLM
```powershell
ollama pull llama3.1:8b
```

### 4.4 Get the Docker images and Suricata rules
The checksum rules are disabled because Docker's virtual network doesn't fill in checksums, which would otherwise produce thousands of false alerts.
```powershell
docker pull zeek/zeek
docker pull jasonish/suricata:latest
New-Item -ItemType Directory -Force suricata-lib | Out-Null
Set-Content -Encoding ascii suricata-lib\disable.conf "re:invalid checksum"
docker run --rm -v "${PWD}\suricata-lib:/var/lib/suricata" jasonish/suricata:latest suricata-update -f --disable-conf /var/lib/suricata/disable.conf
```

### 4.5 Prepare the ML baseline (once)
The Isolation Forest learns "normal" from `baseline.pcap`, so its Zeek logs must exist first:
```powershell
python -m investigator.ingest baseline
```

### 4.6 Set up n8n (once)
```powershell
docker compose -f n8n\docker-compose.yml up -d
```
1. Open **http://localhost:5678** and create the local owner account.
2. **Create workflow -> ⋯ -> Import from File ->** `n8n/workflow.json` -> **Save**.

---

## 5. Start the system

Every time (for example after a restart):
1. Open **Docker Desktop** and wait for **Engine running**.
2. Make sure **Ollama** is running (tray icon).
3. In the project folder:
```powershell
.\start.ps1
```
This checks Docker and Ollama, starts n8n, and starts the API. Keep this terminal open.

| Service | URL |
|---|---|
| n8n | http://localhost:5678 |
| API (interactive docs) | http://localhost:8000/docs |
| API health | http://localhost:8000/health |

---

## 6. Run an investigation with n8n

1. Open **http://localhost:5678** -> **Security Investigation (local AI)**.
2. Double-click **Input** and set `dataset` (for example `suspicious` or `benign`).
3. Click **Execute workflow** (bottom center).
4. Wait: about 30 s without the LLM, or 5 to 8 min when an investigation goes to the LLM.
5. Click **Investigation result** -> **Output** to see the report path, the highest severity and the LLM validation result.

- `suspicious`: the top path runs (INV-002 CRITICAL goes to the LLM)
- `benign`: **Needs LLM?** takes the false path, so nothing goes to the LLM

Screenshots: `docs/n8n_run_suspicious.png`, `docs/n8n_run_benign.png`.

---

## 7. Provide your own input data

1. Put the capture in `data/samples/<name>.pcap` (for example `data/samples/mytraffic.pcap`).
2. In `investigator/config.py`, set `HOME_NET` to the servers you want to protect.
3. In n8n, set **Input -> dataset** to `<name>` (without `.pcap`) and run the workflow.

Only use traffic you are authorized to analyze, and sanitize it before sharing.
The ML baseline is lab traffic, so expect more ML noise on other networks. Record your own `baseline.pcap` and re-run `python -m investigator.ingest baseline`.

---

## 8. Find and read the report

| What | Where |
|---|---|
| Report for humans | `reports/<dataset>-<UTC time>.md` (VS Code: **Ctrl+Shift+V** to preview) |
| Report for machines | `reports/<dataset>-<UTC time>.json` |
| Run state (investigations + LLM results) | `data/output/runs/<run_id>.json` |
| Zeek / Suricata logs | `data/output/zeek/<dataset>/`, `data/output/suricata/<dataset>/` |

Each investigation in the report has 9 sections:

| # | Section |
|---|---|
| 1 | Data source, pcap SHA-256, timestamps |
| 2 | Detection / event type |
| 3 | Severity and the reason for every point |
| 4 | Supporting evidence (findings + evidence IDs) |
| 5 | Anomaly result and what it means |
| 6 | Correlated Zeek information (connections, HTTP, SSH, Suricata -> Zeek links) |
| 7 | Local AI analysis, uncertainty and validation result |
| 8 | Next steps (rule-based and LLM, labelled) |
| 9 | Evidence appendix: the **raw log line** for each cited ID |

**Tracing a finding:** take any evidence ID in sections 4 to 8 (for example `zeek:ssh.log#L6`) and find it in section 9, or open `data/output/zeek/<dataset>/ssh.log` at line 6.

**Final reports from the test runs:** `reports/suspicious-20261203T155418Z.md` and `reports/benign-20261203T163445Z.md`.

---

## 9. Run without n8n

```powershell
# everything in one call (API must be running)
Invoke-RestMethod -Method Post http://localhost:8000/run-all -ContentType application/json -Body '{"dataset":"suspicious"}'

# or from the command line (no API needed)
python -m investigator.ingest suspicious
python -m investigator.report suspicious            # with LLM
python -m investigator.report suspicious --no-llm   # quick, without LLM
```

---

## 10. Evaluation

```powershell
python -m investigator.evaluate     # compares the newest reports with the answer key
```
- Summary: `evaluation/README.md`
- Results vs answer key: `evaluation/test_results.md`
- Findings reviewed against raw evidence: `evaluation/finding_reviews.md`

**Headline:** 4/4 attacks detected; no IDS false positives above informational; ML false positives on benign traffic, all LOW; one successful compromise correctly rated CRITICAL.

---

## 11. Repository layout

```
├─ start.ps1                  start everything
├─ requirements.txt
├─ investigator/              Python application
│  ├─ config.py               paths, model, thresholds
│  ├─ ingest.py               runs Zeek + Suricata
│  ├─ loader.py               reads logs, keeps file + line for every row
│  ├─ detect.py               port-scan + SSH brute-force rules, Suricata findings
│  ├─ anomaly.py              Isolation Forest
│  ├─ correlate.py            investigations, Zeek context, severity
│  ├─ llm.py                  evidence pack, Ollama request, validation
│  ├─ pipeline.py             detect + ML + correlate in one call
│  ├─ report.py               Markdown + JSON reports
│  ├─ api.py                  FastAPI endpoints for n8n
│  └─ evaluate.py             comparison with the answer key
├─ n8n/                       docker-compose.yml + exported workflow.json
├─ lab/                       Docker lab used to generate the traffic
├─ data/samples/              sanitized pcaps, event logs, answer key
├─ reports/                   generated investigation reports
├─ evaluation/                test results and reviews
└─ docs/                      LLM details, screenshots
```

---

## 12. Sample data and lab

All sample traffic was generated in an **isolated Docker lab** (`lab/`): an internal network with no internet, private IPs only, and dummy credentials (`labuser` / `LabPass2026`, lab only). It contains no real user data.

| File | Use |
|---|---|
| `baseline.pcap` | ML training only (normal browsing + 2 SSH logins) |
| `benign.pcap` | Benign test (60 web requests + 1 admin SSH login) |
| `suspicious.pcap` | Background browsing + fast scan, SSH brute force, web probe, slow scan |
| `benign_events.log`, `suspicious_events.log` | Timestamps written during capture |
| `expected_results.csv` | Answer key |

<details>
<summary>Recreate the lab traffic</summary>

```powershell
docker compose -f lab\docker-compose.yml up -d --build
# start capture
docker exec -d lab-workstation bash -c 'tcpdump -Z root -i eth0 -w /captures/NAME.pcap & echo $! > /tmp/tcpdump.pid; wait'
# normal traffic
docker exec lab-workstation bash -c 'for i in $(seq 1 60); do curl -s -o /dev/null http://172.28.0.10/; sleep $((RANDOM % 4 + 1)); done'
# attacks (suspicious only)
docker exec lab-workstation nmap -sS -T4 -p 1-3000 172.28.0.10 172.28.0.20
docker exec lab-workstation hydra -l labuser -P /tmp/pw.txt -t 4 -f ssh://172.28.0.20:2222
docker exec lab-workstation nmap -sS -T1 -p 21,22,23,25,80,110,443,2222,3306,8080 172.28.0.20
# stop capture
docker exec lab-workstation bash -c 'kill $(cat /tmp/tcpdump.pid)'
```
</details>

---

## 13. Troubleshooting

| Problem | Fix |
|---|---|
| `start.ps1`: Docker is not running | Open Docker Desktop, wait for **Engine running** |
| n8n can't reach Ollama (connection refused) | `setx OLLAMA_HOST 0.0.0.0`, then quit and reopen Ollama |
| n8n can't reach the API | Check that `start.ps1` is running; allow Python through Windows Firewall (private networks) |
| "running scripts is disabled" | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| ML error about missing baseline logs | `python -m investigator.ingest baseline` |
| Thousands of "invalid checksum" alerts | Repeat step 4.4 (the disable list) |
| LLM step is slow | Normal on CPU (5 to 8 min per investigation); only HIGH/CRITICAL are sent |
| n8n shows only Start + Input ran | You ran a single node. Use **Execute workflow** at the bottom of the canvas |

---

## Status
- [x] Setup (Docker, Ollama, LLM API)
- [x] Lab, datasets, answer key
- [x] Zeek + Suricata
- [x] Detection rules, ML anomaly detection, correlation
- [x] LLM analysis with validation
- [x] Report generator + API
- [x] n8n workflow
- [x] Testing and evaluation
- [x] Setup guide