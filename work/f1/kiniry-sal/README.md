# F1 in SAL: the transfer state machine

This directory is one participant's answer to issue #11, "F1 · Specification:
the transfer state machine", written in SRI's SAL (Symbolic Analysis
Laboratory) and checked with SAL 3.3 on the NDIST server.  It models one
endpoint of PQ-TFTP part F1 as `pq-tftp/icd/06-design.md` D-F1-1 to D-F1-8
define it, states 21 properties traced to `PQT-REQ` and `PQT-SC` identifiers,
and checks every F1 trace in `pq-tftp/traces/corpus/` against the model.

It is also meant as a worked example.  The section "How this was done"
describes the workflow from fork to pull request, and "Lessons" records what
went wrong on the way and how it was fixed.

The skill used is `sal-model-checking`, proposed in pull request #39
(https://github.com/Sigil-Logic/NDIST2026/pull/39, `skills/sal/SKILL.md` on
branch `skills/sal`).  The improvement this work proposes for it is at the
end of this file.

## Files

| File | What it is |
|---|---|
| `f1_transfer.sal` | The model: types, the design's functions, the machine `endpoint`, the generic environment, lemmas, properties, witnesses, and mutants.  Its header lists the abstractions and assumptions. |
| `gen_traces.py` | The translator: reads the F1 traces and writes one SAL context per trace into `traces/`. |
| `traces/` | The generated trace checks, `t_f1_NNN.sal`, and `manifest.tsv`, one line per F1 trace. |
| `check.sh` | Runs every check on the server, prints a Markdown table, and exits 1 if any verdict differs from the one expected. |
| `RESULTS.md` | The output of `check.sh` from the recorded run. |

## How this was done

The steps below are the ones this work followed.  They are written so that
another participant can follow them with another tool.  The general steps
for contributing from a fork are in the repository's top-level README,
section "Contributing from your fork".

1. **Read the issue and its sources.**  Issue #11 says what "done" means.
   Its sources, listed in #5, are the requirements
   (`pq-tftp/icd/03-requirements.md`), the design (`pq-tftp/icd/06-design.md`, D-F1-1 to D-F1-8), the C
   header (`pq-tftp/icd/c-api/include/pqtftp/pqt_transfer.h`), the
   assumptions (`pq-tftp/ASSUMPTIONS.md`), and the trace format
   (`pq-tftp/traces/README.md`).
2. **Work in a fork, on a branch of its own, in a worktree.**  The fork is
   `kiniry/NDIST2026`, with the organization's repository as the remote
   `upstream`.  A worktree keeps the branch apart from any other work in
   the same clone:

   ```bash
   git fetch upstream
   git worktree add -b work/f1-sal ../NDIST2026-11-f1-sal upstream/main
   cd ../NDIST2026-11-f1-sal
   mkdir -p work/f1/kiniry-sal          # work/f1/<github-id>-<tool>/
   ```

3. **Write the abstractions down before the model.**  They are the header of
   `f1_transfer.sal` and the section "Abstractions" below.  Each says what
   it removes from the claim.
4. **Model one row of D-F1-1 per labeled transition.**  The labels make a
   counterexample readable: each step of SAL's trace names the row that
   fired.
5. **Check on the server.**  SAL is installed on `ndist.sigillogic.com`.
   Development ran as the participant's own account in a scratch directory
   that mirrors the repository's layout, so that `check.sh` finds the trace
   corpus at `../../../pq-tftp/traces/corpus`.  Files were copied by `scp`:

   ```bash
   D=/var/tmp/kiniry-f1sal/repo
   ssh kiniry@ndist.sigillogic.com "mkdir -p $D/work/f1 $D/pq-tftp/traces"
   scp -r work/f1/kiniry-sal kiniry@ndist.sigillogic.com:$D/work/f1/
   scp -r pq-tftp/traces/corpus kiniry@ndist.sigillogic.com:$D/pq-tftp/traces/
   ```

   The server is shared, so every check runs under `timeout` and
   `ulimit -v`, one at a time.  `check.sh` does both.  A full run takes
   about an hour, longer than an `ssh` session can be relied on to last, so
   long runs were started detached and read back later:

   ```bash
   ssh kiniry@ndist.sigillogic.com "cd $D/work/f1/kiniry-sal && \
     (nohup setsid ./check.sh > ../run.md 2> ../run.err < /dev/null &)"
   ```

6. **Follow the skill's order.**  `sal-wfc` first, then the deadlock check,
   then the witnesses, then the properties, then the mutants.  A deadlock
   or a vacuous property makes every later verdict worthless, and those two
   checks are the cheapest.
7. **Check the traces.**  `gen_traces.py` turns each F1 trace into a SAL
   context, and `check.sh` runs them.  See "Trace checks".
8. **Record the run.**  The recorded run is made as the shared participant
   account `ndist`, so that anyone can repeat it in the same environment:
   the same copy and detached start as above, with `ndist@` and
   `> RESULTS.md`, then `scp` the `RESULTS.md` back and commit it.  Remove
   the scratch directories from the server afterward.
9. **Open one pull request from the fork.**  Its body cites the issue with
   "Refs #11", which links the pull request without closing the issue,
   since several participants hold it:

   ```bash
   git push origin work/f1-sal
   gh pr create -R Sigil-Logic/NDIST2026 --head kiniry:work/f1-sal \
     --title "feat(f1): the F1 transfer machine in SAL" --body-file pr.md
   gh pr edit <number> -R Sigil-Logic/NDIST2026 --add-label F1,specification \
     --add-assignee kiniry
   ```

## The model

`f1_transfer.sal` is one context, parametric in the protocol's numbers, so
that one text serves two instances.

| Instance | Parameters | Used for |
|---|---|---|
| generic | `f1_transfer{3,3,7,15,2,2,1,3,2,3}` | every lemma, property, witness, and mutant, under an environment that may send any event at any step |
| trace | `f1_transfer{65535,65535,4294967295,255,255,512,8,65464,255,16}` | the trace checks, with the ICD's own numbers |

The parameters are, in order: the block ceiling (65535), the largest
payload or blksize value, the largest size, the largest timer generation,
the largest `retransmit_max`, the default blksize (512), the blksize option
range (8 to 65464), the largest timeout (255), and the most options (16).

The model's parts follow the design.

| Design | In `f1_transfer.sal` |
|---|---|
| D-F1-1, the transition tables | `endpoint`, one labeled transition per row, in the tables' order |
| D-F1-2, events no row names | the rows `after_end`, `idle_other`, `*_not_now`, `*_bad_code`, `*_ignore`, `ready_too_long`, and `timer_stale` |
| D-F1-3, timers | `armed`, `gen`, `rcount`, and the rows `retransmit`, `exhausted_req`, `exhausted_bound`, `dally_timer` (no clock: A2) |
| D-F1-4, the request decision | `decide`, checks 1 to 9 in order, used by the IDLE rows of a responder |
| D-F1-6, the initiator's domain and OACK check | `in_domain`, `build_ok`, `oack_ok`, `oack_check`, `oack_ag` |
| D-F1-7, which options a responder accepts | `acc_bs`, `acc_to`, `acc_ts`, `acc_pq`, `dec_ag` |
| D-F1-8, the ceilings | `beyond` |
| PQT-AC-02, the TID check | `foreign`, and the rows `tid_foreign` and `req_malformed` |

**One step.**  In each state the machine holds its own state and the event
it is about to take, `ev`.  The step's actions are in `out` in the next
state (A13).  `out` is a record with one optional field per action kind.
That is exact for F1, because every row of D-F1-1 emits each action kind at
most once, in the order BIND_PEER, NEGOTIATED, DELIVER, SEND, SET_TIMER,
CANCEL_TIMER, REQUEST_DATA, DONE.

**Completeness.**  The last transition of `endpoint` is `ELSE`, which sets
the flag `gap`.  P001 proves that `gap` is never set: some row answers
every event in every reachable state.

**Mutants.**  `endpoint` takes a parameter `mut`.  `m_none` is the design;
each other value adds one defect, and a property must catch each.

**Lexical facts.**  The model has no strings (A3).  Where a decision
depends on a string, the model takes a fact about it, which `gen_traces.py`
computes.  The rules are these, from D-F1-6, D-F1-7, and D-F2-4.

| Fact | Rule |
|---|---|
| option name | compared without regard to case; the first occurrence of a name is the one read |
| `octet` | the mode, without regard to case, is `octet` |
| decimal (`_d`) | 1 to 10 ASCII digits whose value is below 2^32 |
| canonical (`_c`) | a decimal without a leading zero |
| leading zero (`_lz`) | more than one character, the first `0` |
| `pq_forms`, `pq_ok` | `pqsid` is 16 and `pqnonce` 32 lowercase hexadecimal digits |
| `_same` | the OACK's value equals the request's, octet for octet |
| `enc` | `pqt_encode` accepts the request (D-F2-4): a filename, no NUL, no empty or repeated option name, at most 16 options, at most 512 octets |
| numbers | a value above the type's top becomes the top (A11) |

The translator makes no other decision.  Every action a step emits is
computed by the SAL model.

## Abstractions

Each abstraction limits what a result can claim.  The header of
`f1_transfer.sal` states the same list.

| Id | Abstraction | What it removes from the claim |
|---|---|---|
| A1 | The generic instance scales the numbers: the block ceiling is 3, the default blksize 2, blksize values 1 to 3, sizes 0 to 7, timeouts to 2, `retransmit_max` to 2, options to 3. | A generic proof holds for those values only.  Behavior that needs larger numbers is not explored.  The trace instance uses the ICD's numbers and checks only the traces. |
| A2 | No clock.  A timer is armed or not, has a generation, and is a retransmission timer or the dally timer. | `now_ms`, SET_TIMER's milliseconds, and the RFC 6298 estimator of D-F1-3.  PQT-SC-208.1 (intervals grow) and Karn's rule are outside the model. |
| A3 | No octets.  A packet is an opcode, a block, a payload length, and an ERROR code; strings enter as lexical facts. | Payload contents, message text, and the codec.  Whether the lexical facts are right is a property of the translator, which no SAL check covers. |
| A4 | Six endpoint names: `server`, `server_tid`, and `server_tid2` share one host; `device`, `device2`, and `intruder` each have their own.  `nobody` means no peer is bound, and nothing is sent from it. | Other address layouts. |
| A5 | ERROR codes 0 to 8 are exact; 9 stands for every code above 8. | Distinctions among codes above 8. |
| A6 | The environment may send any event at any step, except that a DATA payload is at most the agreed blksize. | DATA payloads longer than the agreed blksize, which the decoder rejects before F1 sees them (M1).  Loss, duplication, reordering, delay, and injection are all included (ASSUMPTIONS.md A-10). |
| A7 | The configuration's timing fields are valid, and the build's blksize ceiling and timeout range lie in their RFC ranges (04-product-line.md, PQT-PAR-01, PQT-PAR-02). | Start refusals for invalid timing fields. |
| A8 | Timer generations count to a bound.  Lemma L001 proves the generic instance never reaches it. | Nothing, in the generic instance. |
| A9 | A responder takes its direction from the request's opcode. | Nothing the ICD distinguishes. |
| A10 | A START or REQUEST given to a running machine returns E_STATE. | The ICD has no such step, and no trace makes one. |
| A11 | Numbers above a type's top become the top (65535 for blksize values, 256 for timeouts). | Nothing: every threshold the ICD compares against lies below the top. |
| A12 | One endpoint. | Every property about two endpoints together. |
| A13 | Time is the machine's steps: the event is part of the state, and the step's actions appear in the next state.  The generic environment chooses the build afresh at each step. | Nothing: the machine reads the build only in IDLE, before any step has changed its state. |

## Assumptions

| Assumption | Where it is used |
|---|---|
| ASSUMPTIONS.md A-10: the network may lose, duplicate, reorder, delay, and inject. | A6: the environment sends any event at any step. |
| ASSUMPTIONS.md A-11: the driver performs actions in order and completes each storage action before the next event. | The SINK_ERROR rows, which D-F1-1 bases on it, and the reading of one step's actions as one record. |
| **Missing** M1: the decoder bounds a DATA payload by the agreed blksize, so F1 never sees a longer one. | A6.  PQT-REQ-232 states this as a requirement on the composition; ASSUMPTIONS.md does not state it as an assumption of F1's input. |
| **Missing** M2: the driver runs `pqt_tid_check` before every datagram step, so F1 sees only datagrams the check classified PEER or FIRST. | The model performs the check itself, as the traces' endpoint subject does. |

## Properties

Every property but P016 is checked by `sal-smc` on `system` (environment,
machine, observer) in the generic instance.  P016 is about `twin`, two
copies of the machine given the same events.  `sal-smc` and the deadlock
checker did not finish on `twin` in 900 seconds, so P016 is proved by
k-induction at depth 1 (`sal-bmc -i`): the copies start equal, and from any
state in which they agree, every step keeps them equal.  "Witness" names the assertion that must yield a
counterexample, showing that the behavior the property constrains happens.
"Mutant" names the defect the property catches.

| Id | Assertion | Satisfies | Source quoted in the model | Witness | Mutant |
|---|---|---|---|---|---|
| L001 | `l001_gen_below_bound` | D-F1-3 (supports A8) | | | |
| L002 | `l002_armed_phases` | D-F1-1 | | | |
| P001 | `p001_every_event_has_a_row` | PQT-SC-204.2 (PQT-REQ-204), D-F1-2 | D-F1-2 | | |
| P002 | `p002_dup_ack_does_nothing` | PQT-SC-206.1 (PQT-REQ-206) | PQT-SC-206.1 | W001 | |
| P003 | `p003_resend_only_on_timer` | PQT-SC-206.2 (PQT-REQ-206) | RFC 1123 §4.2.3.1 | W001 | M001 |
| P004 | `p004_lockstep` | PQT-SC-210.1 (PQT-REQ-210) | RFC 1350 §2 | W002 | |
| P005 | `p005_no_wrap` | PQT-SC-211.1 (PQT-REQ-211) | PQT-REQ-211 | W002 | M007 |
| P006 | `p006_block_ceiling` | PQT-REQ-211, D-F1-8 | PQT-REQ-211 | W003, W004 | |
| P007 | `p007_done_once` | PQT-SC-212.1 (PQT-REQ-212) | PQT-SC-212.1, D-F1-1 | | |
| P008 | `p008_abandoned_iff_exhausted` | PQT-SC-208.2, PQT-SC-212.2 | PQT-SC-212.2 | W005 | M006 |
| P009 | `p009_bounded_retransmission` | PQT-REQ-208 | PQT-REQ-208 | W005 | |
| P010 | `p010_error_ends` | PQT-SC-204.1 (PQT-REQ-204) | PQT-SC-204.1 | W006 | |
| P011 | `p011_error_not_resent` | PQT-REQ-204 | PQT-REQ-204 | | |
| P012 | `p012_foreign_tid` | PQT-SC-202.1, PQT-SC-202.2 (PQT-REQ-202) | PQT-SC-202.1, 202.2 | W007 | M004, M005 |
| P013 | `p013_dup_data` | PQT-SC-207.1 (PQT-REQ-207) | PQT-SC-207.1 | W008 | |
| P014 | `p014_dally` | PQT-SC-209.1, PQT-SC-209.2 (PQT-REQ-209) | PQT-SC-209.1, 209.2 | W009 | |
| P015 | `p015_final_by_agreed_blksize` | PQT-SC-205.1, 205.2, 232.3 (PQT-REQ-205, 232) | PQT-REQ-205 | W010 | M002, M003 |
| P016 | `p016_deterministic` | PQT-REQ-903, PQT-REQ-901 | PQT-REQ-903 | | |
| P017 | `p017_bind_first_reply` | PQT-SC-201.1 (PQT-REQ-201) | PQT-SC-201.1 | W011 | |
| P018 | `p018_oack_iff_accepted` | PQT-SC-203.1, PQT-SC-236.2 | PQT-SC-203.1, 236.2 | W013 | |
| P019 | `p019_oack_refusal` | PQT-SC-237.1, 237.2, 309.1, 309.2 (PQT-REQ-237, 309) | PQT-SC-237.1, 237.2, 309.1, 309.2 | W011, W012 | |
| P020 | `p020_size_ceiling` | PQT-SC-234.2 (PQT-REQ-234) | PQT-SC-234.2 | W014 | |
| P021 | `p021_ack_is_previous` | PQT-SC-203.2 (PQT-REQ-203) | PQT-SC-203.2 | | |

The mutants are these.  Each must yield a counterexample to the property
named.

| Id | Assertion | Defect | Caught by |
|---|---|---|---|
| M001 | `m001_apprentice_caught` | a sender resends DATA n on a duplicate ACK (the Sorcerer's Apprentice) | P003 |
| M002 | `m002_no_dally_caught` | a receiver completes on its final block without dallying | P015 |
| M003 | `m003_const_bs_caught` | the final block is detected against the default blksize | P015 |
| M004 | `m004_foreign_to_peer_caught` | ERROR 5 for a foreign datagram goes to the peer | P012 |
| M005 | `m005_foreign_abort_caught` | a foreign datagram ends the transfer | P012 |
| M006 | `m006_exhaust_aborted_caught` | retransmission exhaustion ends aborted | P008 |
| M007 | `m007_wrap_caught` | a receiver takes a full block at the ceiling and its counter wraps | P005 |

**How the properties read a step.**  A property about one step names the
state and event before it directly, and the state and actions after it
under `X`.  The observer `obs` keeps the state before the step just taken
(`p_phase`, `p_n`, and so on), the source of that step's event (`p_src`),
and running totals: the DONEs so far, the highest DATA and ACK blocks sent,
and the highest block acknowledged.  For example, P002:

```sal
p002_dup_ack_does_nothing: THEOREM system |-
  G((phase = sent AND pkt(ev, ack) AND ev.src = peer AND ev.blk /= n)
    => X(out = A_NONE AND phase = sent AND n = p_n AND armed = p_armed
         AND gen = p_gen AND rcount = p_rcount));
```

## Trace checks

`gen_traces.py` reads each `pqt-tr-f1-*.json` in the corpus and writes a
context `t_f1_NNN.sal` that instantiates the model with the ICD's numbers.
A driver module holds the trace's inputs as constants, feeds step k's input
in the state where its counter `pc` is k, and in the next state compares
the machine's actions with step k's expected outputs.  Two assertions
follow:

```sal
tNNN_matches: THEOREM run |- G(ok);          % every step's outputs are the trace's
tNNN_reaches_end: THEOREM run |- G(pc <= N); % false once all N steps were taken
```

| Trace label | `check.sh` expects |
|---|---|
| accept | `tNNN_matches` proved by `sal-inf-bmc -i` at depth N + 2, and a counterexample to `tNNN_reaches_end` at depth N + 1 |
| reject | a counterexample to `tNNN_matches` at depth N + 1, and `tNNN_agrees_before_last`, `G(pc < N => ok)`, proved by `sal-inf-bmc -i` at depth N + 2 |

The trace checks run under `sal-inf-bmc`.  The trace instance's sizes reach
2^32 - 1, and SAL 3.3's finite engines refuse a subrange whose bound, or
the bound of an expression over it, is above 2^31 - 1.  `sal-inf-bmc`
treats subranges as constrained integers and has no such limit.

The trace format asks of a reject trace only that some step differ.  In
this corpus each reject trace records its mistake in its last step, and
`tNNN_agrees_before_last` confirms that the model departs from the trace
there and at no earlier step.  The refutation is then due to the mistake
the trace records.

The induction for `tNNN_matches` reduces to its base case: after N + 1
steps from any state the driver's counter is at its top, where `ok` is
true.  So the proof is an exhaustive search of every path from the start.
The refutation of `tNNN_reaches_end` shows that the run reaches its last
step, which rules out a pass caused by a run cut short.

The trace subjects are handled as follows.

| Subject | Traces | What the model runs |
|---|---|---|
| `endpoint` | 001 to 053 | the machine `endpoint[m_none]`, driven by the trace's events |
| `request_decide` | 101 to 113 | the function `decide`, applied to each step's request facts |
| `oack_check` | 150 to 161 | the function `oack_check`, applied to each step's request and OACK |

Five reject traces show a defect that one of the mutants carries.  For
those, the context also runs the trace against that mutant, and
`check.sh` expects the mutant to permit it.  This confirms that the
property catching the mutant is the reason the trace is forbidden.

| Trace | Mutant that permits it |
|---|---|
| PQT-TR-F1-003 | `m_apprentice` |
| PQT-TR-F1-008 | `m_const_bs` |
| PQT-TR-F1-011 | `m_foreign_to_peer` |
| PQT-TR-F1-012 | `m_foreign_abort` |
| PQT-TR-F1-025 | `m_no_dally` |

**What a trace check does not compare.**  Three criteria that traces
witness are outside what the model can judge, and `traces/manifest.tsv`
notes each:

- PQT-SC-208.1 (traces 014, 016, 032, 033): SET_TIMER's milliseconds are not
  compared (A2).  These traces are still checked for everything else.  One
  fact is taken from the milliseconds: a SET_TIMER whose `ms` is not the
  configuration's `dally_ms` must be a retransmission timer, since D-F1-3
  says "The dally timer is `SET_TIMER(dally_ms)`".  Without it, a receiver
  that arms a retransmission timer on its final block would match a trace
  that dallies.
- PQT-SC-105.3 (traces 044, 045): ERROR message text is not in the model
  (A3), so the model cannot distinguish the pair; each trace is checked on
  its own.
- PQT-SC-104.1 (traces 004, 005): the criterion is about the width of block
  numbers in every representation.  The trace instance's block numbers run
  to 65535, as 16 bits do; the generic instance's run to 3 (A1).

## Results

`RESULTS.md` is the recorded run: `check.sh`, run as `ndist` on
`ndist.sigillogic.com` from 2026-12-08 18:05 to 18:57 UTC, with SAL 3.3 and
Yices 2.8.0.  Every one of its 207 verdicts was the one expected, and its
summary reads "every verdict as expected".

- The generic instance, 48 minutes in all:
  - `sal-wfc` accepts the context, and `system` has no deadlock state
    (364 seconds, the longest single check).
  - W001 to W014 each yield a counterexample, so the behavior each property
    constrains does occur.
  - L001, L002, and P001 to P021 but P016 are proved by `sal-smc`, in 36 to
    192 seconds each.  P016 is proved by k-induction in 4 seconds.
  - M001 to M007 each yield a counterexample: the property named catches
    each mutant.
- The trace instance, 5 minutes in all:
  - `gen_traces.py` reproduces `traces/` exactly from the corpus.
  - All 78 F1 traces are checked, and none is out of scope.  The 66 accept
    traces are permitted, each with its last step reached.  The 12 reject
    traces are forbidden at their last step, and the model agrees with each
    of them at every step before it.
  - The five reject traces with a mutant are each permitted by that mutant.

## How to run

On the NDIST server, from this directory:

```bash
./check.sh                  # everything, as a Markdown table; exit 1 on any mismatch
ONLY=model ./check.sh       # the model's checks only
ONLY=traces ./check.sh      # the translator and the trace checks only
BOUND=1800 ./check.sh       # a longer time bound per check (default 900 s)
```

`check.sh` reruns `gen_traces.py` on `../../../pq-tftp/traces/corpus` (or
`$CORPUS`) and fails if the result differs from the committed `traces/`.
To regenerate the trace checks after changing the translator:

```bash
python3 gen_traces.py ../../../pq-tftp/traces/corpus traces
```

A single check can be run by hand.  The generic instance's assertions are
named through the instance:

```bash
sal-smc --enable-dynamic-reorder \
  --assertion='f1_transfer{3,3,7,15,2,2,1,3,2,3}!p002_dup_ack_does_nothing'
SALCONTEXTPATH=.:traces sal-inf-bmc -s yices2 -i -d 6 t_f1_001 t001_matches
```

## What the results establish, and what they do not

They establish, for the model at the generic instance's numbers, under an
environment that sends any event at any step:

- every property in the table but P016 holds in every reachable state, by
  `sal-smc`; P016 holds by k-induction;
- the behavior each property constrains does happen, by its witness;
- each mutant's defect is caught by the property named;
- no reachable state of `system` lacks a successor, and some row of the
  design answers every event (P001).

For the trace instance, they establish that the model's actions agree, step
by step, with each trace's expected outputs, for the traces and fields
listed as compared.

They do not establish:

- anything at the ICD's own numbers beyond the traces (A1).  The scaled
  instance has three blocks; a defect that appears only after more blocks,
  or more retransmissions than two, would not be seen.
- anything about timing (A2), payload octets or message text (A3), or two
  endpoints together (A12).
- that `twin` has no deadlock state.  Its deadlock check did not finish in
  900 seconds.  `twin` is `system`'s environment and machine with a second
  copy of the machine, and `system` has none, but the checker has not
  confirmed this for `twin`.  The skill counts no verdict on a module with
  a deadlock, so P016 carries this caveat.
- a second engine's agreement on the generic properties.  The skill
  recommends checking each property with `sal-bmc -i` as well; this run
  does that for P016 only.
- that the lexical facts are computed correctly.  They come from
  `gen_traces.py`, which is ordinary Python and is not verified.
- that any implementation behaves like the model.  The model is a reading
  of D-F1-1 to D-F1-8; where it and the design differ, the design governs.

## The skill, and one improvement

This work used `sal-model-checking` (`skills/sal/SKILL.md`, pull request #39).
Its order of checks (deadlock, witnesses, properties, mutants), its rule that
the output and never the exit status is the verdict, and its `check.sh`
pattern carried over directly; `check.sh` here keeps that script's
`classify` function.

**Proposed improvement: add a section "Checking a model against traces".**
Issue #11 and its siblings require that a model permit every accept trace
and forbid every reject trace, and the skill does not yet say how to do that
in SAL.  The section would give the pattern used here:

- a parametric context, `ctx{P1: NATURAL, ...}: CONTEXT`, so that one model
  text has a scaled instance for `sal-smc` and an instance at the
  standard's own numbers for traces; a trace context imports it with
  `F: CONTEXT = ctx{...};`, and a check names an assertion of an instance
  with `--assertion='ctx{...}!name'`;
- a driver module per trace that feeds the inputs and compares the outputs
  in a `DEFINITION ok`;
- `G(ok)` proved with `-i` at depth N + 2, where induction reduces to an
  exhaustive search, and `G(pc <= N)` required to yield a counterexample,
  so that a run cut short by a deadlock or a false guard cannot pass as a
  match;
- `sal-inf-bmc` in place of `sal-bmc` when the standard's numbers pass
  2^31 - 1, the largest subrange bound the finite engines accept;
- for a reject trace whose defect a mutant carries, a run against that
  mutant, which must permit the trace, so that the reject trace is shown to
  be forbidden for the reason intended.

## Lessons

- **Turn on dynamic BDD reordering.**  Without `--enable-dynamic-reorder`,
  `sal-smc` and `sal-deadlock-checker` on the generic instance did not
  finish in 600 seconds: the verbose output (`-v 3`) showed the reachable
  set passing a million BDD nodes by the fifth step.  With it, every check
  in the recorded run finished, the slowest in about six minutes.  `-v 3` is the way to see which phase is slow: the
  transition relation here takes 31,590 nodes and 7 seconds to build, so
  the cost is all in the reachable set.
- **Hold the event in the state.**  The machine reads `ev`, the event of
  the current state, and its actions appear in `out` in the next state.  A
  property about one step then names the state before the step directly and
  the state after it under `X`, and the observer needs to remember only the
  state before the step and the event's source.
- **Run each reject trace against the mutant that carries its defect.**
  The first trace run permitted reject trace 008, which ends a transfer
  with a retransmission timer where the design dallies.  The model was
  right; the comparison was too weak, because it ignored SET_TIMER's
  milliseconds and so could not tell the two timers apart.  The mutant
  cross-check made this visible, since the mutant permitted the trace too.
  The translator now takes the timer's kind from its milliseconds, as the
  trace section above says.
- **The finite engines stop at 2^31 - 1.**  `sal-bmc` and `sal-smc` reject a
  subrange, or an expression over one, whose bound passes 2^31 - 1, with
  `The subrange upper bound (...) is above the maximum allowed`.  The trace
  instance's sizes run to 2^32 - 1, so its checks use `sal-inf-bmc`.
- **SAL keywords are not case-sensitive.**  A transition labeled `observe`
  failed to parse with `Unexpected token "observe"`, because `OBSERVE` is a
  keyword.  Names here avoid SAL's keywords in any case.
- **A `DEFINITION` variable must be declared.**  `DEFINITION ok = ...`
  needs `OUTPUT ok: BOOLEAN` (or `LOCAL`); otherwise SAL reports
  `Unknown variable "ok"`.
- **An imported instance needs its prefix everywhere.**  In a trace
  context, every type, constant, enumeration value, function, and module of
  the instance is written `F!name`; record field names are not.
