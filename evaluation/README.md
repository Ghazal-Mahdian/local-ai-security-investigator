# Test Evaluation

How well the system detects attacks, stays quiet on normal traffic, and explains its findings.

- Detailed results vs the answer key: [`test_results.md`](test_results.md)
- Four findings reviewed by hand against raw evidence: [`finding_reviews.md`](finding_reviews.md)
- LLM output before/after prompt changes: [`llm_v1_INV-002.txt`](llm_v1_INV-002.txt), [`llm_v2_INV-002.txt`](llm_v2_INV-002.txt)

---

## 1. Test setup

All traffic was generated in an isolated Docker lab (internal network, no internet): one workstation (172.28.0.100), one web server (172.28.0.10, nginx) and one SSH server (172.28.0.20, port 2222).

| Dataset | Purpose | Content |
|---|---|---|
| `baseline.pcap` | **Training only** (ML) | ~8 min normal browsing (~150 requests) + 2 SSH logins -> 41 ten-second windows |
| `benign.pcap` | Benign test | 60 normal web requests + 1 admin SSH login |
| `suspicious.pcap` | Attack test | Background browsing + 4 attacks |

**Answer key:** `data/samples/expected_results.csv`, with 7 cases (3 benign, 4 malicious). Times come from event logs written during the capture; B3's times were corrected using Zeek's http.log.

**System under test:** Zeek + Suricata (ET Open, single-thread) -> Python rules (port scan, SSH brute force) + Isolation Forest -> correlation -> llama3.1:8b (Ollama) -> report, orchestrated by n8n.

---

## 2. Results

### Attacks: 4 / 4 detected

| Case | Attack | Rules | Suricata | ML | Investigation | First detection |
|---|---|---|---|---|---|---|
| A1 | Fast port scan (3000 ports x 2 hosts) | Yes | Partial (DB-port signatures only) | Yes | INV-001 MEDIUM, INV-002 CRITICAL | 1.1 s |
| A2 | SSH brute force, **successful login** | Yes | **No** (rules expect port 22) | Yes (for the wrong reason, see 4) | INV-002 CRITICAL | 0.3 s |
| A3 | Web probe (admin paths, traversal, SQLi) | n/a (no web rule) | Yes | Yes | INV-003 MEDIUM | 0.9 s |
| A4 | Slow port scan (10 ports, 15 s apart) | **No** (10 < 20 ports) | Partial (1 of 10 ports) | Yes | INV-004 MEDIUM | First TCP probe (00:27:10)* |

\* The evaluation table shows "31 s after start". The raw pcap shows nmap spent that time on ARP host discovery and its own T1 wait; no TCP traffic reached the target before 00:27:10 (Review 2).

**No single detector caught everything.** Rules missed A4, Suricata missed A2, and the ML caught all four but with false positives. Combining them is what gave 4/4.

### Benign: no alerts above LOW

| Case | IDS (rules + Suricata) | ML | Highest severity |
|---|---|---|---|
| B1 normal browsing | TN (ET INFO curl alerts only) | FP (first window) | LOW |
| B2 admin SSH login | TN | FP (slow login) | LOW |
| B3 background browsing | TN (ET INFO only) | FP (first window) | merged into INV-001 (see 5) |

- IDS false positives: **0 / 3** (ET INFO alerts are scored as informational)
- ML false positives: **3 / 3** cases, but only **2 of 18** benign windows, all LOW
- The benign run sent nothing to the LLM, because no investigation reached HIGH

### Severity ranking

| Severity | What got it | Correct? |
|---|---|---|
| CRITICAL | Scan -> brute force -> **successful login** (INV-002) | Yes, the only real compromise |
| MEDIUM | Fast scan, failed web probe, slow scan | Yes, attacks with no success |
| LOW / INFO | Benign traffic only | Yes |

---

## 3. Local AI (LLM) evaluation

**Model:** llama3.1:8b (8.0B, Q4_K_M, GGUF) via Ollama, `http://localhost:11434/api/chat`, `temperature 0`, `seed 42`, `num_ctx 8192`.

| | Prompt v1 | Prompt v2 (final) |
|---|---|---|
| Says the login succeeded | No ("potential breach") | Yes |
| Attack stage | credential access | initial access |
| Timeline | No | Yes |
| Raw log citations | 0 | 4 |
| Automatic validation | Passed* | Passed |

\* v1 passed only because the first validator checked citation IDs, not completeness. The validator was then extended with key-fact and raw-evidence checks.

**What still goes wrong (Review 1):**
- **Incorrect conclusion:** it said the evidence doesn't show the attacker's IP / target system, but both are in the evidence pack. The validator did not catch this.
- **Citation quality:** one claim cited a log line that did not support it (fixed by adding open-port evidence to the pack).
- **Generic advice:** the LLM's next steps were vague ("review configuration"). The rule-based next steps were more specific, so the report shows both, labelled.

**Reproducibility:** the n8n run and the Python run cited the same 6 evidence IDs.
**Speed:** about 4 to 8 minutes per investigation on this laptop (CPU), which is why only HIGH/CRITICAL investigations go to the LLM.

---

## 4. False positives, missed events, wrong conclusions

| Type | What | Evidence |
|---|---|---|
| False positive | ML flagged a normal admin SSH login because it took 17 s | Review 4 |
| False positive | ML flags the first, half-filled window of every browsing session | `test_results.md` B1, B3 |
| False positive | Suricata `ET INFO ... Web Crawl using Curl` on normal curl traffic | B1, B3 (scored informational) |
| Missed event | Port-scan rule missed the slow scan (10 ports < threshold 20) | Review 2 |
| Missed event | Suricata missed the SSH brute force (non-standard port 2222) | A2 |
| Missed event | nmap's ARP host discovery is invisible to the pipeline | Review 2 |
| Right result, wrong reason | ML flagged the brute force for "SSH-sized bytes", not "many failures" | M-005 / M-006 |
| Incorrect AI conclusion | LLM said attacker/target IP were not in the evidence | Review 1 |
| Possible misread | SQLi request got HTTP 200; the attack still failed (same 896-byte page) | Review 3 |

---

## 5. Limitations

- **Small baseline:** 41 windows and only 2 SSH logins. Most ML false positives come from this.
- **ML score is not severity:** the 3000-port scan scored -0.076 while a harmless window scored -0.169. Severity is therefore rule-based.
- **Correlation chaining:** findings less than 2 minutes apart are grouped, so benign curl alerts stretched INV-001 (00:15:15 -> 00:17:12) and absorbed an informational investigation.
- **IDS output changed with thread mode:** multi-threaded Suricata gave different alerts on the same pcap; fixed with single-thread mode.
- **Validator limits:** it checks that citations exist, key facts are mentioned and no unknown IPs appear, but not that each citation supports its claim.
- **No response-content checks:** nothing automatically compares response sizes to tell a failed web attack from a successful one.
- **Lab data:** one attacker, two servers, short captures. Real networks are much noisier.
- **Tuning after results:** the separate baseline, prompt v2, open-port evidence and single-thread Suricata were added after seeing earlier results. The answer key was only changed where Zeek evidence corrected a time (B3).

---

## 6. What I would improve next

1. Record a longer baseline with many SSH sessions; add the SSH client string as an ML feature.
2. Add a slow-scan rule (distinct ports per source over 5 minutes, all failed).
3. Stop ET INFO-only alerts from extending an investigation.
4. Check response sizes or bodies for web attacks to mark success vs failure.
5. Extend the validator to confirm each cited log line actually matches its claim (for example, port and state for "open port" claims).

---

## 7. How to reproduce

1. Start the system: `.\start.ps1`
2. Run the n8n workflow with `dataset = suspicious`, then `dataset = benign`
3. Compare with the answer key: `python -m investigator.evaluate` -> `evaluation/test_results.md`