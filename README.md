# Local AI Security Investigation System

A security investigation pipeline that combines intrusion detection, ML anomaly
detection, Zeek event correlation, a local LLM, and n8n automation.
Everything runs locally on Windows 11. No data leaves the machine.

## Components
| Part | Tool |
|---|---|
| Traffic lab | Docker (nginx, OpenSSH, Debian workstation) on an isolated network |
| Network logs | Zeek (JSON + community_id) |
| Signature IDS | Suricata 8 + ET Open rules |
| Behavior rules | Python (port scan, SSH brute force) |
| Anomaly detection | scikit-learn Isolation Forest |
| Local LLM | llama3.1:8b on Ollama (`http://localhost:11434/api/chat`) |
| Automation | n8n (in progress) |

## Data
All traffic was generated in an isolated Docker lab (internal network, no internet).
- `baseline.pcap`: normal traffic, used only to train the ML model
- `benign.pcap`: normal traffic, test set
- `suspicious.pcap`: normal traffic + 4 attacks (fast scan, SSH brute force, web probe, slow scan)
- `expected_results.csv`: answer key

The lab password in `lab/docker-compose.yml` is a dummy value for this lab only.

## Status
- [x] Setup (Docker, Ollama, LLM API)
- [x] Lab, datasets, answer key
- [x] Zeek + Suricata
- [x] Detection rules, ML anomaly detection, correlation
- [ ] LLM analysis
- [ ] Report generator + API
- [ ] n8n workflow
- [ ] Testing and evaluation
- [ ] Full setup guide