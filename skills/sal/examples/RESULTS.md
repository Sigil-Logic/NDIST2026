# Results: tftp_lockstep.sal

- Date: 2026-12-08T02:56Z
- Host: Linux 6.18.62-127.179.amzn2023.x86_64 x86_64
- SAL: 3.3; Yices 2: Yices 2.8.0
- Model: tftp_lockstep.sal, sha256 70daecf6f8d103ec
- Bounds: 300s and 4096 MB per check

| Check | Command | Expected | Got | Time | |
|---|---|---|---|---|---|
| well-formed | `sal-wfc tftp_lockstep` | well-formed | well-formed | 0s | PASS |
| system deadlock-free | `sal-deadlock-checker tftp_lockstep system` | deadlock-free | deadlock-free | 0s | PASS |
| mutant deadlock-free | `sal-deadlock-checker tftp_lockstep mutant` | deadlock-free | deadlock-free | 0s | PASS |
| W001 witness | `sal-smc tftp_lockstep w001_duplicate_ack` | counterexample | counterexample | 0s | PASS |
| W002 witness | `sal-smc tftp_lockstep w002_completes` | counterexample | counterexample | 0s | PASS |
| L001 lemma | `sal-smc tftp_lockstep l001_sender_counters` | proved | proved | 1s | PASS |
| P001 PQT-SC-206.2 | `sal-smc tftp_lockstep p001_no_apprentice` | proved | proved | 0s | PASS |
| P002 PQT-SC-210.1 | `sal-smc tftp_lockstep p002_one_outstanding` | proved | proved | 0s | PASS |
| P003 PQT-SC-211.1 | `sal-smc tftp_lockstep p003_no_wrap` | proved | proved | 0s | PASS |
| M001 mutant caught | `sal-smc tftp_lockstep m001_apprentice_caught` | counterexample | counterexample | 0s | PASS |
| L001 by induction | `sal-bmc -s yices2 -i -d 1 tftp_lockstep l001_sender_counters` | proved | proved | 0s | PASS |
| P001 by induction | `sal-bmc -s yices2 -i -d 1 tftp_lockstep p001_no_apprentice` | proved | proved | 0s | PASS |
| P002 alone is not inductive | `sal-bmc -s yices2 -i -d 4 tftp_lockstep p002_one_outstanding` | induction-failed | induction-failed | 0s | PASS |
| P002 by induction, with L001 | `sal-bmc -s yices2 -i -d 1 -l l001_sender_counters tftp_lockstep p002_one_outstanding` | proved | proved | 1s | PASS |
| P003 by induction | `sal-bmc -s yices2 -i -d 1 tftp_lockstep p003_no_wrap` | proved | proved | 0s | PASS |

Abstractions A1 to A4, in the header of tftp_lockstep.sal, limit every verdict above.
