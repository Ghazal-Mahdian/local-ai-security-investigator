# Finding Reviews (Task 7)

Each finding below was checked by hand against the original evidence (Zeek logs, Suricata eve.json, raw pcap).

Final reports used:
- `reports/suspicious-20261203T155418Z.md` (n8n run)
- `reports/benign-20261203T163445Z.md` (n8n run)

| # | Finding | Task-7 category | Verdict |
|---|---|---|---|
| 1 | INV-002: LLM analysis of scan + brute force | Incorrect AI conclusion, misattributed citation | Main conclusion correct; one false statement; one citation did not support its claim (fixed) |
| 2 | INV-004: slow port scan (answer key A4) | Missed event (rule), detection timing | Port-scan rule missed it; ML + one Suricata signature caught it at the first TCP probe |
| 3 | INV-003: web probe (answer key A3) | Possible misread of evidence | SQLi request got HTTP 200, but the attack failed; severity MEDIUM is correct |
| 4 | Benign INV-002: admin SSH login (answer key B2) | False positive (ML) | Normal login flagged because it was slow; LOW severity, correctly marked "may be a false positive" |

---

## Review 1: INV-002 LLM analysis (llama3.1:8b)

**Claim A:** "The port scan detected open ports, including 2222"
- Prompt v2, first run cited `zeek:conn.log#L49`. Raw line: 172.28.0.100 -> 172.28.0.20:**1720**, state **REJ** (closed port).
- Verdict: the claim was TRUE, but the citation did NOT support it (misattributed citation).
- Cause: the evidence pack only had the first 10 failed connections as samples, so the row showing 2222 open was not available to cite.
- Fix: added `open_port_evidence` to port-scan findings. Later runs cite `zeek:conn.log#L1653` = port **2222**, state **RSTO** (open). Citation now supports the claim.
- Limitation: the automatic validator checks that a cited ID exists, not that it supports the claim. Only a human review caught this.

**Claim B:** "The attacker was successful after several failed attempts" (cites `zeek:ssh.log#L6`)
- Raw evidence: `auth_success: true`, `auth_attempts: 3`, 00:16:41.9 UTC, client `SSH-2.0-libssh_0.10.6`.
- Verdict: SUPPORTED.
- Missed by the LLM: the `libssh` client string points to an automated tool (hydra), unlike the `OpenSSH_9.2p1` client used in the real admin logins.

**Incorrect AI conclusion:** the "uncertainty" field said the evidence does not specify the attacker's IP (prompt v2 first run) and "the system they attempted to access" (`reports/suspicious-20261201T164245Z.md`). Both are false: `source_ip: 172.28.0.100` and `target_ip: 172.28.0.20` are in the evidence pack. The validator did not catch this, because it only checks citations, key facts and unknown IPs.

**Prompt v1 vs v2:** v1 never said the login succeeded, called it a "potential breach", and cited no raw log lines. v2 (timeline + explicit outcome + raw IDs required) fixed all three (`evaluation/llm_v1_INV-002.txt`, `evaluation/llm_v2_INV-002.txt`).

**Reproducibility:** with `temperature: 0` and `seed: 42`, the n8n run cited exactly the same 6 IDs as the earlier Python run.

---

## Review 2: INV-004, slow port scan (A4)

**Expected:** nmap `-T1`, 10 ports on 172.28.0.20, designed to test missed detections.

**Raw evidence (Zeek conn.log, all connections to 172.28.0.20 between 00:26:39 and 00:29:25):**

| Time (UTC) | Port | State |
|---|---|---|
| 00:27:10 | 443 | REJ |
| 00:27:25 | 21 | REJ |
| 00:27:40 | 3306 | REJ |
| 00:27:55 | 8080 | REJ |
| 00:28:10 | 110 | REJ |
| 00:28:25 | 23 | REJ |
| 00:28:40 | 80 | REJ |
| 00:28:55 | 22 | REJ |
| 00:29:10 | 25 | REJ |
| 00:29:25 | 2222 | **RSTO (open)** |

Raw pcap (`tcpdump`, ARP only): `00:26:54.95 ARP, Request who-has 172.28.0.20 tell 172.28.0.100`.

**What the system did:**
- Port-scan rule: **MISSED**. Only 10 distinct ports, below the threshold of 20 (`distinct_ports >= 20, gaps <= 60s`).
- ML (M-007 to M-011): **caught** every probe window. Top reason: `failed_ratio: 1.00 vs normal 0.00 (+6.9 sd)`, zero bytes.
- Suricata: only **1 of 10** probes alerted (F-017, `ET SCAN Suspicious inbound to mySQL port 3306`). The other 9 ports have no signature.
- Correlation grouped them into INV-004 (MEDIUM). The report's next steps flagged it as a "possible slow port scan" that the rule did not catch.

**Detection timing:** the evaluation shows "31 s after start", but the raw evidence shows no TCP traffic to .20 until 00:27:10. The gap was nmap itself: ARP host discovery at 00:26:55, then a 15 s T1 wait. The system detected the first TCP probe immediately.

**Limitations:**
- The ARP host-discovery phase is invisible to the pipeline (not in conn.log, no Suricata alert).
- The scan also found the open SSH port 2222, but no detector flags "open port discovered during slow scan".
- Fix ideas: count distinct ports per source over a longer window (for example 5 minutes), and add a rule for "every connection failed, many ports, low rate".

---

## Review 3: INV-003, web probe (A3)

**Raw evidence (Zeek http.log):**

| Evidence | URI | Status | Response size |
|---|---|---|---|
| `zeek:http.log#L131` | `/index.html?id=1' OR '1'='1` (sqlmap UA) | **200** | **896** |
| `zeek:http.log#L130` | `/../../etc/passwd` (curl UA) | 400 | 158 |
| `zeek:http.log#L1` | `/` normal homepage | 200 | **896** |

Plus 9 admin/backup paths (`/admin`, `/.env`, `/.git/config` ...), all **404**.

**Verdict: the attack FAILED.**
- The SQL injection request returned **exactly the same 896 bytes** as the normal homepage. nginx served the static `index.html` and ignored the query string; nothing was injected.
- The path traversal was rejected (400). No hidden file existed (all 404).
- Severity MEDIUM (Suricata + ML, no success signal) is appropriate.

**Why this matters:** "SQL injection + HTTP 200" looks like a success at first sight. A rule or an LLM that reads only the status code would overstate this. Comparing the response size with a normal request is what shows the probe failed. The current pipeline does not do this comparison automatically (limitation).

---

## Review 4: benign SSH login (B2), ML false positive

**Raw evidence (Zeek conn.log / ssh.log, port 2222):**

| Session | Duration | Bytes out / in | auth_attempts | Client |
|---|---|---|---|---|
| Baseline login 1 | 8.2 s | 4017 / 4394 | 2 | OpenSSH_9.2p1 |
| Baseline login 2 | 3.9 s | 3437 / 3854 | 2 | OpenSSH_9.2p1 |
| **Benign login (flagged, `zeek:conn.log#L61`, `zeek:ssh.log#L1`)** | **17.3 s** | 3437 / 3854 | 2 | OpenSSH_9.2p1 |
| Attack login (for comparison, `zeek:ssh.log#L6`) | 0.2 s | 1355 / 1918 | 3 | **libssh_0.10.6** |

**Verdict: FALSE POSITIVE.**
- Bytes are identical to baseline login 2, and the client is the same normal OpenSSH. The only difference is duration (17.3 s vs 3.9 to 8.2 s), caused by a human typing slowly and retyping the password.
- The ML explanation confirms it: `mean_duration: 17.32 vs normal 0.00 (+5.5 sd)`.
- The baseline had only **2** SSH logins (3 were planned), far too few for the model to learn normal SSH behaviour.

**How the system handled it:** ML-only finding, severity **LOW**. The rule-based next step said "Only the ML model flagged this ... it may be a false positive", which is the right advice.

**Fix ideas:** record more baseline SSH sessions; add the SSH client string as a feature (it separates `OpenSSH` admins from `libssh` tools much better than duration); use separate baselines per service.

---

## Other observations

- **ML "first window" false positives:** the first 10-second window of a browsing session (benign 06:27:50, suspicious 00:12:30) is flagged because a half-filled window has fewer connections than normal.
- **Correlation chaining:** curl INFO alerts from normal browsing, each less than 2 minutes apart, chained onto the real port scan. INV-001 grew from 00:15:15 to 00:17:12, and the old informational investigation was absorbed (5 investigations became 4).
- **Suricata thread mode:** with 12 worker threads, the benign pcap produced 1 or 2 curl INFO alerts depending on the run; single-thread mode gives 3 every time. Single-thread mode is now used, so evidence IDs stay stable.
- **Hydra test connection:** one SSH session (`zeek:ssh.log#L1`, suspicious) has `auth_success: null` and `auth_attempts: 0`. That is hydra checking the server before guessing, not a login attempt.