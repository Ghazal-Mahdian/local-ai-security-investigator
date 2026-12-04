# Test Results vs Answer Key

Reports used: `benign-20261203T163445Z.json`, `suspicious-20261203T155418Z.json`
Answer key: `data/samples/expected_results.csv`

- Attacks detected (any detector): **4 / 4**
- Benign cases with an IDS false positive: **0 / 3**
- Benign cases with an ML false positive: **3 / 3**

Notes:
- `suricata_info` = ET INFO signatures only (scored as informational). IDS result counts behaviour rules + non-INFO Suricata signatures.
- For attack cases, ET INFO-only alerts are ignored (background noise).
- For benign cases, findings that overlap an attack window are ignored.
- First detection = earliest log timestamp behind a matching finding, minus the answer-key start time (attack cases only).
- Finding and investigation IDs are numbered per report.

| Case | Report | Label | Event | Expected IDS | IDS result | Expected ML | ML result | Detectors fired | Findings | Investigation(s) | First detection (s after start) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | benign | benign | web_browsing | no_alert | TN | normal | FP | ml, suricata_info | M-001, F-001, F-002, F-003 | INV-001 (low) | - |
| B2 | benign | benign | ssh_login | no_alert | TN | normal | FP | ml | M-002 | INV-002 (low) | - |
| B3 | suspicious | benign | background_browsing | no_alert | TN | normal | FP | ml, suricata_info | M-001, F-001, F-009, F-011, F-012 | INV-001 (medium) | - |
| A1 | suspicious | malicious | portscan_fast | alert | TP | anomaly | TP | ml, rule, suricata | M-002, F-004, F-006, F-008, M-004, F-003, F-005, F-007 | INV-001 (medium), INV-002 (critical) | 1.1 |
| A2 | suspicious | malicious | ssh_bruteforce | alert | TP | anomaly | TP | ml, rule | M-005, F-010, M-006 | INV-002 (critical) | 0.3 |
| A3 | suspicious | malicious | web_probe | alert | TP | uncertain | TP (caught) | ml, suricata | M-003, F-013, F-014, F-016 | INV-003 (medium) | 0.9 |
| A4 | suspicious | malicious | portscan_slow | may_miss | TP (caught) | may_miss | TP (caught) | ml, suricata | M-007, M-008, F-017, M-009, M-010, M-011 | INV-004 (medium) | 31.0 |
