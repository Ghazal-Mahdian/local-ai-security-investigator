# Finding Reviews (Task 7)

## Review 1: INV-002 LLM analysis (prompt v2)

**Claim A:** "The port scan detected open ports, including 2222" (cites `zeek:conn.log#L49`)
- Raw evidence: L49 = 172.28.0.100 -> 172.28.0.20:1720, state REJ (closed port)
- Verdict: claim is TRUE (2222 was open, per F-003 open_ports_seen / RSTO), but the citation does NOT support it. Misattributed citation.
- Cause: the evidence pack only had the first 10 failed connections as raw samples, so the RSTO row for 2222 was missing.
- Fix: added `open_port_evidence` to port-scan findings.
- Limitation: the validator checks that a cited ID exists, not that it supports the claim.

**Claim B:** "The attacker was successful after several failed attempts" (cites `zeek:ssh.log#L6`)
- Raw evidence: auth_success=true, auth_attempts=3, 00:16:41.9 UTC, client `SSH-2.0-libssh_0.10.6`
- Verdict: SUPPORTED.
- Missed by the LLM: the libssh client string points to an automated tool, not a normal OpenSSH client.

**Incorrect AI conclusion:** the "uncertainty" field says the evidence does not specify the attacker's IP. False: `source_ip: 172.28.0.100` is in the evidence pack. The validator did not catch this.

**Prompt v1 vs v2:** v1 never mentioned the successful login and cited no raw log lines. v2 fixed both (see `llm_v1_INV-002.txt` and `llm_v2_INV-002.txt`).
