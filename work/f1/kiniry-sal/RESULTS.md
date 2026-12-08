# Results: f1_transfer.sal and the F1 traces

- Date: 2026-12-08T18:05Z
- Run by: ndist on ndist.sigillogic.com
- Host: Linux 6.18.62-127.179.amzn2023.x86_64 x86_64
- SAL: 3.3; Yices 2: Yices 2.8.0
- Model: f1_transfer.sal, sha256 960946d1ac5b97e6; translator: gen_traces.py, sha256 6bd7e0ffeebca842
- Bounds: 900s and 4096 MB per check

## The model, generic instance `f1_transfer{3,3,7,15,2,2,1,3,2,3}`

In the Command column, `G` stands for that instance.

| Check | Command | Expected | Got | Time | |
|---|---|---|---|---|---|
| well-formed | `sal-wfc f1_transfer` | well-formed | well-formed | 0s | PASS |
| system deadlock-free | `sal-deadlock-checker --enable-dynamic-reorder --module=G!system` | deadlock-free | deadlock-free | 364s | PASS |
| W001 duplicate ACK | `sal-smc --enable-dynamic-reorder --assertion=G!w001_dup_ack` | counterexample | counterexample | 10s | PASS |
| W002 sender completes | `sal-smc --enable-dynamic-reorder --assertion=G!w002_sender_completes` | counterexample | counterexample | 46s | PASS |
| W003 sender at the ceiling | `sal-smc --enable-dynamic-reorder --assertion=G!w003_sender_ceiling` | counterexample | counterexample | 42s | PASS |
| W004 receiver at the ceiling | `sal-smc --enable-dynamic-reorder --assertion=G!w004_receiver_ceiling` | counterexample | counterexample | 15s | PASS |
| W005 exhaustion | `sal-smc --enable-dynamic-reorder --assertion=G!w005_exhausted` | counterexample | counterexample | 21s | PASS |
| W006 ERROR while dallying | `sal-smc --enable-dynamic-reorder --assertion=G!w006_error_in_dally` | counterexample | counterexample | 9s | PASS |
| W007 foreign datagram | `sal-smc --enable-dynamic-reorder --assertion=G!w007_foreign` | counterexample | counterexample | 9s | PASS |
| W008 duplicate DATA | `sal-smc --enable-dynamic-reorder --assertion=G!w008_dup_data` | counterexample | counterexample | 9s | PASS |
| W009 dally timer | `sal-smc --enable-dynamic-reorder --assertion=G!w009_dally_timer` | counterexample | counterexample | 9s | PASS |
| W010 negotiated final block | `sal-smc --enable-dynamic-reorder --assertion=G!w010_nondefault_final` | counterexample | counterexample | 10s | PASS |
| W011 OACK accepted | `sal-smc --enable-dynamic-reorder --assertion=G!w011_oack_accepted` | counterexample | counterexample | 9s | PASS |
| W012 OACK refused | `sal-smc --enable-dynamic-reorder --assertion=G!w012_oack_refused` | counterexample | counterexample | 4s | PASS |
| W013 responder OACK | `sal-smc --enable-dynamic-reorder --assertion=G!w013_responder_oack` | counterexample | counterexample | 4s | PASS |
| W014 size ceiling | `sal-smc --enable-dynamic-reorder --assertion=G!w014_size_ceiling` | counterexample | counterexample | 10s | PASS |
| L001 generations | `sal-smc --enable-dynamic-reorder --assertion=G!l001_gen_below_bound` | proved | proved | 51s | PASS |
| L002 armed phases | `sal-smc --enable-dynamic-reorder --assertion=G!l002_armed_phases` | proved | proved | 53s | PASS |
| P001 PQT-SC-204.2, every event has a row | `sal-smc --enable-dynamic-reorder --assertion=G!p001_every_event_has_a_row` | proved | proved | 51s | PASS |
| P002 PQT-SC-206.1 | `sal-smc --enable-dynamic-reorder --assertion=G!p002_dup_ack_does_nothing` | proved | proved | 36s | PASS |
| P003 PQT-SC-206.2 | `sal-smc --enable-dynamic-reorder --assertion=G!p003_resend_only_on_timer` | proved | proved | 130s | PASS |
| P004 PQT-SC-210.1 | `sal-smc --enable-dynamic-reorder --assertion=G!p004_lockstep` | proved | proved | 99s | PASS |
| P005 PQT-SC-211.1 | `sal-smc --enable-dynamic-reorder --assertion=G!p005_no_wrap` | proved | proved | 117s | PASS |
| P006 PQT-REQ-211, D-F1-8 | `sal-smc --enable-dynamic-reorder --assertion=G!p006_block_ceiling` | proved | proved | 81s | PASS |
| P007 PQT-SC-212.1 | `sal-smc --enable-dynamic-reorder --assertion=G!p007_done_once` | proved | proved | 65s | PASS |
| P008 PQT-SC-208.2, PQT-SC-212.2 | `sal-smc --enable-dynamic-reorder --assertion=G!p008_abandoned_iff_exhausted` | proved | proved | 154s | PASS |
| P009 PQT-REQ-208 | `sal-smc --enable-dynamic-reorder --assertion=G!p009_bounded_retransmission` | proved | proved | 85s | PASS |
| P010 PQT-SC-204.1 | `sal-smc --enable-dynamic-reorder --assertion=G!p010_error_ends` | proved | proved | 125s | PASS |
| P011 PQT-REQ-204 | `sal-smc --enable-dynamic-reorder --assertion=G!p011_error_not_resent` | proved | proved | 134s | PASS |
| P012 PQT-SC-202.1, PQT-SC-202.2 | `sal-smc --enable-dynamic-reorder --assertion=G!p012_foreign_tid` | proved | proved | 70s | PASS |
| P013 PQT-SC-207.1 | `sal-smc --enable-dynamic-reorder --assertion=G!p013_dup_data` | proved | proved | 146s | PASS |
| P014 PQT-SC-209.1, PQT-SC-209.2 | `sal-smc --enable-dynamic-reorder --assertion=G!p014_dally` | proved | proved | 60s | PASS |
| P015 PQT-SC-205.1, 205.2, 232.3 | `sal-smc --enable-dynamic-reorder --assertion=G!p015_final_by_agreed_blksize` | proved | proved | 109s | PASS |
| P017 PQT-SC-201.1 | `sal-smc --enable-dynamic-reorder --assertion=G!p017_bind_first_reply` | proved | proved | 51s | PASS |
| P018 PQT-SC-203.1, PQT-SC-236.2 | `sal-smc --enable-dynamic-reorder --assertion=G!p018_oack_iff_accepted` | proved | proved | 92s | PASS |
| P019 PQT-SC-237.1, 237.2, 309.1, 309.2 | `sal-smc --enable-dynamic-reorder --assertion=G!p019_oack_refusal` | proved | proved | 112s | PASS |
| P020 PQT-SC-234.2 | `sal-smc --enable-dynamic-reorder --assertion=G!p020_size_ceiling` | proved | proved | 192s | PASS |
| P021 PQT-SC-203.2 | `sal-smc --enable-dynamic-reorder --assertion=G!p021_ack_is_previous` | proved | proved | 53s | PASS |
| P016 PQT-REQ-903, PQT-REQ-901, by k-induction | `sal-bmc -s yices2 -i -d 1 --assertion=G!p016_deterministic` | proved | proved | 4s | PASS |
| M001 apprentice, by P003 | `sal-smc --enable-dynamic-reorder --assertion=G!m001_apprentice_caught` | counterexample | counterexample | 36s | PASS |
| M002 no dally, by P015 | `sal-smc --enable-dynamic-reorder --assertion=G!m002_no_dally_caught` | counterexample | counterexample | 9s | PASS |
| M003 constant blksize, by P015 | `sal-smc --enable-dynamic-reorder --assertion=G!m003_const_bs_caught` | counterexample | counterexample | 7s | PASS |
| M004 ERROR 5 to the peer, by P012 | `sal-smc --enable-dynamic-reorder --assertion=G!m004_foreign_to_peer_caught` | counterexample | counterexample | 10s | PASS |
| M005 foreign aborts, by P012 | `sal-smc --enable-dynamic-reorder --assertion=G!m005_foreign_abort_caught` | counterexample | counterexample | 12s | PASS |
| M006 exhaustion aborted, by P008 | `sal-smc --enable-dynamic-reorder --assertion=G!m006_exhaust_aborted_caught` | counterexample | counterexample | 16s | PASS |
| M007 block wraps, by P005 | `sal-smc --enable-dynamic-reorder --assertion=G!m007_wrap_caught` | counterexample | counterexample | 123s | PASS |

## The F1 traces, trace instance

gen_traces.py, run on `../../../pq-tftp/traces/corpus`, reproduces `traces/` exactly.

| Trace | Label | Steps | Expected | Got | Time | |
|---|---|---|---|---|---|---|
| PQT-TR-F1-001 | accept | 4 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-002 | accept | 7 | matches proved; end reached | matches proved; end reached | 6s | PASS |
| PQT-TR-F1-003 | reject | 6 | matches refuted at the last step; m_apprentice permits it | matches refuted at the last step; m_apprentice permits it | 9s | PASS |
| PQT-TR-F1-004 | accept | 20 | matches proved; end reached | matches proved; end reached | 17s | PASS |
| PQT-TR-F1-005 | reject | 18 | matches refuted at the last step | matches refuted at the last step | 14s | PASS |
| PQT-TR-F1-006 | accept | 5 | matches proved; end reached | matches proved; end reached | 6s | PASS |
| PQT-TR-F1-007 | accept | 5 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-008 | reject | 4 | matches refuted at the last step; m_const_bs permits it | matches refuted at the last step; m_const_bs permits it | 7s | PASS |
| PQT-TR-F1-009 | accept | 6 | matches proved; end reached | matches proved; end reached | 6s | PASS |
| PQT-TR-F1-010 | accept | 6 | matches proved; end reached | matches proved; end reached | 6s | PASS |
| PQT-TR-F1-011 | reject | 3 | matches refuted at the last step; m_foreign_to_peer permits it | matches refuted at the last step; m_foreign_to_peer permits it | 7s | PASS |
| PQT-TR-F1-012 | reject | 3 | matches refuted at the last step; m_foreign_abort permits it | matches refuted at the last step; m_foreign_abort permits it | 7s | PASS |
| PQT-TR-F1-013 | accept | 6 | matches proved; end reached | matches proved; end reached | 6s | PASS |
| PQT-TR-F1-014 | accept | 7 | matches proved; end reached | matches proved; end reached | 6s | PASS |
| PQT-TR-F1-015 | accept | 5 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-016 | accept | 8 | matches proved; end reached | matches proved; end reached | 7s | PASS |
| PQT-TR-F1-017 | accept | 3 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-018 | accept | 2 | matches proved; end reached | matches proved; end reached | 4s | PASS |
| PQT-TR-F1-019 | accept | 3 | matches proved; end reached | matches proved; end reached | 4s | PASS |
| PQT-TR-F1-020 | accept | 3 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-021 | accept | 1 | matches proved; end reached | matches proved; end reached | 3s | PASS |
| PQT-TR-F1-022 | accept | 1 | matches proved; end reached | matches proved; end reached | 4s | PASS |
| PQT-TR-F1-023 | accept | 5 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-024 | accept | 6 | matches proved; end reached | matches proved; end reached | 6s | PASS |
| PQT-TR-F1-025 | reject | 3 | matches refuted at the last step; m_no_dally permits it | matches refuted at the last step; m_no_dally permits it | 7s | PASS |
| PQT-TR-F1-026 | accept | 4 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-027 | accept | 6 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-028 | accept | 2 | matches proved; end reached | matches proved; end reached | 4s | PASS |
| PQT-TR-F1-029 | accept | 2 | matches proved; end reached | matches proved; end reached | 4s | PASS |
| PQT-TR-F1-030 | accept | 5 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-031 | accept | 6 | matches proved; end reached | matches proved; end reached | 6s | PASS |
| PQT-TR-F1-032 | accept | 6 | matches proved; end reached | matches proved; end reached | 6s | PASS |
| PQT-TR-F1-033 | accept | 7 | matches proved; end reached | matches proved; end reached | 6s | PASS |
| PQT-TR-F1-034 | accept | 3 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-035 | accept | 5 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-036 | accept | 3 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-037 | accept | 4 | matches proved; end reached | matches proved; end reached | 4s | PASS |
| PQT-TR-F1-038 | accept | 4 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-039 | accept | 5 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-040 | accept | 1 | matches proved; end reached | matches proved; end reached | 3s | PASS |
| PQT-TR-F1-041 | accept | 6 | matches proved; end reached | matches proved; end reached | 6s | PASS |
| PQT-TR-F1-042 | accept | 2 | matches proved; end reached | matches proved; end reached | 4s | PASS |
| PQT-TR-F1-043 | accept | 5 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-044 | accept | 5 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-045 | accept | 5 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-046 | accept | 4 | matches proved; end reached | matches proved; end reached | 5s | PASS |
| PQT-TR-F1-047 | accept | 12 | matches proved; end reached | matches proved; end reached | 9s | PASS |
| PQT-TR-F1-048 | accept | 1 | matches proved; end reached | matches proved; end reached | 3s | PASS |
| PQT-TR-F1-049 | accept | 2 | matches proved; end reached | matches proved; end reached | 4s | PASS |
| PQT-TR-F1-050 | accept | 4 | matches proved; end reached | matches proved; end reached | 4s | PASS |
| PQT-TR-F1-051 | accept | 2 | matches proved; end reached | matches proved; end reached | 4s | PASS |
| PQT-TR-F1-052 | accept | 2 | matches proved; end reached | matches proved; end reached | 4s | PASS |
| PQT-TR-F1-053 | accept | 2 | matches proved; end reached | matches proved; end reached | 4s | PASS |
| PQT-TR-F1-101 | accept | 13 | matches proved; end reached | matches proved; end reached | 0s | PASS |
| PQT-TR-F1-102 | accept | 7 | matches proved; end reached | matches proved; end reached | 1s | PASS |
| PQT-TR-F1-103 | accept | 6 | matches proved; end reached | matches proved; end reached | 1s | PASS |
| PQT-TR-F1-104 | accept | 14 | matches proved; end reached | matches proved; end reached | 0s | PASS |
| PQT-TR-F1-105 | accept | 11 | matches proved; end reached | matches proved; end reached | 1s | PASS |
| PQT-TR-F1-106 | accept | 6 | matches proved; end reached | matches proved; end reached | 1s | PASS |
| PQT-TR-F1-107 | accept | 5 | matches proved; end reached | matches proved; end reached | 1s | PASS |
| PQT-TR-F1-108 | accept | 8 | matches proved; end reached | matches proved; end reached | 0s | PASS |
| PQT-TR-F1-109 | accept | 8 | matches proved; end reached | matches proved; end reached | 1s | PASS |
| PQT-TR-F1-110 | reject | 1 | matches refuted at the last step | matches refuted at the last step | 0s | PASS |
| PQT-TR-F1-111 | reject | 1 | matches refuted at the last step | matches refuted at the last step | 1s | PASS |
| PQT-TR-F1-112 | reject | 1 | matches refuted at the last step | matches refuted at the last step | 0s | PASS |
| PQT-TR-F1-113 | accept | 4 | matches proved; end reached | matches proved; end reached | 1s | PASS |
| PQT-TR-F1-150 | accept | 6 | matches proved; end reached | matches proved; end reached | 1s | PASS |
| PQT-TR-F1-151 | accept | 5 | matches proved; end reached | matches proved; end reached | 0s | PASS |
| PQT-TR-F1-152 | accept | 7 | matches proved; end reached | matches proved; end reached | 1s | PASS |
| PQT-TR-F1-153 | accept | 4 | matches proved; end reached | matches proved; end reached | 0s | PASS |
| PQT-TR-F1-154 | accept | 5 | matches proved; end reached | matches proved; end reached | 1s | PASS |
| PQT-TR-F1-155 | accept | 8 | matches proved; end reached | matches proved; end reached | 1s | PASS |
| PQT-TR-F1-156 | accept | 5 | matches proved; end reached | matches proved; end reached | 0s | PASS |
| PQT-TR-F1-157 | reject | 1 | matches refuted at the last step | matches refuted at the last step | 1s | PASS |
| PQT-TR-F1-158 | reject | 1 | matches refuted at the last step | matches refuted at the last step | 0s | PASS |
| PQT-TR-F1-159 | accept | 5 | matches proved; end reached | matches proved; end reached | 1s | PASS |
| PQT-TR-F1-160 | reject | 1 | matches refuted at the last step | matches refuted at the last step | 0s | PASS |
| PQT-TR-F1-161 | accept | 8 | matches proved; end reached | matches proved; end reached | 1s | PASS |

## Summary

- Verdicts: 106 proved, 99 counterexamples, 2 other (each row says which it expected).
- Traces: 66 accept traces permitted, 12 reject traces forbidden, 0 out of scope, 0 not as labeled.
- Overall: every verdict as expected

Abstractions A1 to A13, in the header of f1_transfer.sal and in README.md, limit every verdict above.
