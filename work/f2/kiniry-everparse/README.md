# F2 · Specification in EverParse/3d: the PQ-TFTP datagram formats

**Status**: Experimental
**Date**: 2026-12-08
**Issue**: [#15](https://github.com/Sigil-Logic/NDIST2026/issues/15), F2 · Specification: the packet and option codec
**Tool**: EverParse 2026.11.28, as installed on the NDIST server
**Skill**: `skills/everparse/` (`everparse-3d`), proposed in its own pull request

---

`Tftp.3d` describes every PQ-TFTP datagram in 3d, EverParse's data
description language.  EverParse verifies the description in F\* and
extracts C validators from it, which accept a byte string exactly when it is
a packet the description allows.  For the validator in the generated
`Tftp.c`, EverParse's proofs establish memory safety, no arithmetic
overflow, no double fetch of an input byte, no heap allocation, and that it
accepts exactly the inputs the description allows.  That last property is
relative to the description: whether the description matches the ICD is
what the traces below test.

## What the description captures, and what it does not

| Source | Captured by | Evidence |
|---|---|---|
| PQT-REQ-101, the opcode set fixed by the build | the constraint on `Packet.op`, with the PQ opcodes allowed only when `pq_enabled` | PQT-TR-F2-004, PQT-TR-F2-013 |
| PQT-REQ-102, request packets as zero-terminated strings | `Request`, `OptionList`, `Option`: a non-empty filename, a mode, and name/value pairs with non-empty names, the whole at most 512 octets | PQT-TR-F2-001 to 003, PQT-TR-F2-011 |
| PQT-SC-102.1, each malformed shape its own typed failure | partly: the validator rejects every such shape and names the type and field where it stopped, and the mapping from that to `pqt_decode_error` is left to the caller | the failure locations in [`RESULTS.md`](RESULTS.md) |
| PQT-REQ-104, DATA at most `max_payload` octets | the `where` clause of `Data` | PQT-TR-F2-005 |
| PQT-REQ-106, decoding total and bounded | EverParse's guarantees for the validator: it returns for every input, reads nothing outside it, and allocates nothing | the proofs, for `Tftp.c`; the glue in `decide.c` is not covered |
| PQT-REQ-109, the option count bound | the counting action on `Option.name_first`, which fails when `max_options` pairs have been read | PQT-TR-F2-002, 003, 006, 012; the mutant |
| PQT-SC-109.1, duplicate names in any case | **not captured.**  A 3d constraint relates a field to earlier fields of its own struct, never one array element to another, so the check belongs to the caller | the two gaps in [`RESULTS.md`](RESULTS.md) |
| PQT-REQ-110, PQ packets at fixed formats and lengths | `KemInit`, `KemReply`, `AData`, `AAck` | PQT-TR-F2-007, 008 |
| D-F2-1 and D-F2-3, ACK, ERROR, and OACK | `Ack`, `Error`, and `Oack`, with trailing octets refused by the Complete wrapper | PQT-TR-F2-005, 006 |
| PQT-REQ-105 and PQT-REQ-107, encoding and the round trip | **not captured.**  3d generates validators, never serializers | PQT-TR-F2-009 and 010 are out of scope |

Option lists needed one design decision.  The options of a request run to
the end of the datagram after two zero-terminated strings, and 3d sizes an
array of structures only by an expression over parameters and earlier
fields.  So `Packet` takes a request's option list as raw octets and returns
its offset, and the caller validates those octets with the second
entrypoint, `OptionList`, passing their length.  An OACK's options fill the
rest of the datagram after its opcode, a length 3d can state, so `Oack`
checks its list directly.

## Assumptions

- [A-10](../../../pq-tftp/ASSUMPTIONS.md): any datagram may arrive, so the
  validator is judged on every byte string, and the traces include
  malformed ones.
- Not in `ASSUMPTIONS.md`: the caller passes the datagram's length as
  `size`, calls the `Complete` wrappers, and, for an RRQ or WRQ, calls
  `OptionList` on the octets from the returned offset.  `decide.c` does all
  three.  Called otherwise, the validators answer a different question.
- Not in `ASSUMPTIONS.md`: the trusted base of every EverParse result, which
  is F\*, KaRaMeL, Z3, the C compiler, and the assumptions EverParse's own
  libraries state.

## Results

[`RESULTS.md`](RESULTS.md) records a run of `check.sh` on the NDIST server.
Of the 102 decode steps in the F2 traces, the validator agrees with the ICD
on 100.  The other two are the duplicate-name steps above, reported as gaps.
The 18 encode steps are out of scope.  A mutant that accepts option pairs
past `max_options` disagrees on exactly the five steps about that limit,
including the reject trace PQT-TR-F2-012, which describes that mistake.

The verdict is accept or reject.  PQT-TR-F2-003, which asks which of
several faults is reported first, is checked only for rejection.

## Files

| File | What it is |
|---|---|
| `Tftp.3d` | The description |
| `decide.c` | Glue, not verified: runs the generated validators over datagrams read from standard input |
| `traces.py` | Turns the F2 traces into input for `decide`, and judges its answers |
| `check.sh` | Every check and its expected result; prints `RESULTS.md` |
| `RESULTS.md` | The record of a run |

## Running it

On the NDIST server, from a checkout of this repository:

```bash
bash work/f2/kiniry-everparse/check.sh > /tmp/RESULTS.md
```

It needs `everparse.sh`, `gcc`, and `python3` on PATH, about 4 GB of memory,
and about five minutes: the two EverParse runs took 277 s side by side.

## How this work was done

This directory is a worked example of contributing to the exercise, so here
is the whole path:

1. Fork `Sigil-Logic/NDIST2026` on GitHub, and clone the fork.
2. Make a branch for the work, here `work/f2-everparse`, from the parent's
   `main`.
3. Write the description, and iterate on the NDIST server, where EverParse
   is installed: `everparse.sh --complete_wrappers Tftp.3d`.
4. Put every check in `check.sh`, run it there as `ndist`, and commit its
   output as `RESULTS.md`.
5. Push the branch to the fork, and open a pull request from it to
   `Sigil-Logic/NDIST2026`'s `main` that says `Refs #15`.

## One improvement to the skill

The skill should give a template for the glue every codec built on 3d needs:
a table from the failing type and field, which the validator reports, to
the codec's typed failures, here `pqt_decode_error`.  This specification
stops at accept or reject because writing that table is codec-specific
work, and it is the next step toward PQT-SC-102.1.
