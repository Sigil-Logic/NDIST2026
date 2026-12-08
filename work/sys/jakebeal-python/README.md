# PQ-TFTP in Python: a reference model of all six parts

An executable implementation of the whole system [`pq-tftp/`](../../../pq-tftp/)
specifies, F1 to F6, written from the Digital ICD (layers 6 and 7 and the
headers in `icd/c-api/include/pqtftp/`) and judged against the trace corpus.

Everything here is under the exercise's license, CC BY-NC-SA 4.0
([`pq-tftp/LICENSE`](../../../pq-tftp/LICENSE)).

## Result

```
$ python3 tests/run_traces.py
  F1: 78/78 conform
  F2: 13/13 conform
  F3: 20/20 conform
  F4: 20/20 conform
  F5: 10/10 conform
  F6: 24/24 conform
  all: 165/165 conform

$ python3 -m unittest discover tests      # four end-to-end composition tests
```

"Conform" means what [`traces/README.md`](../../../pq-tftp/traces/README.md)
says: every step of an `accept` trace matches, and some step of a `reject`
trace does not.  `-v` shows, for each trace, where it diverged; all 22 reject
traces diverge at the step, and for the reason, their titles name.

To check that the runner can fail, five deliberate mutations were run against
it (no RTT sample, ACK tagged under the data key, a dally that ends aborted, a
constant BCR check, a corrupted key binding): each turned accept traces into
failures (between 2 and 35 of them).

Needs Python 3.9 or later and the `cryptography` package; nothing else.

## Layout

| Module | Part | Header | Design |
|---|---|---|---|
| `pqtftp/codec.py` | F2 codec | `pqt_codec.h` | D-F2-1..4 |
| `pqtftp/transfer.py` | F1 machine, TID check, request decision, OACK check | `pqt_transfer.h` | D-F1-1..8 |
| `pqtftp/handshake.py` | F3 initiator, responder session table, key schedule | `pqt_handshake.h` | D-F3-1..4 |
| `pqtftp/integrity.py` | F4 integrity layer | `pqt_integrity.h` | D-F4-1..3 |
| `pqtftp/acceptance.py` | F5 streaming firmware acceptance | `pqt_acceptance.h` | D-F5-1..3 |
| `pqtftp/update.py` | F6 boot control record, boot selection, update agent | `pqt_update.h` | D-F6-1..3 |
| `pqtftp/crypto.py` | the provider interface and a reference instantiation | `pqt_crypto.h` | |
| `pqtftp/endpoint.py` | F1 composed with F4, as the driver loop runs them | | 07-c-api.md §8 |
| `tests/run_traces.py` | the trace runner: every subject of the corpus | | traces/README.md |
| `tests/test_end_to_end.py` | the six parts composed: handshake, authenticated read, install, boot, trial, commit | | 07-c-api.md §8 |

Each module mirrors its header: the same records (as dataclasses), the same
functions, the same status codes.  A call that would return a non-OK
`pqt_status` raises `PqtError(status)`, and every entry point checks its
preconditions before it changes anything, so a refused call leaves the
instance as it was, as the headers require.  Each part's comments name the
design decision a rule comes from.

## How the runner reads symbols

The corpus writes keys, tags, ciphertexts, and signatures as terms
(`MAC(Kack, be16(1))`).  The runner evaluates each term to octets with the
same provider the parts use, and compares octets.  So two values are equal
exactly when their normalized terms are, up to collisions of the primitives:
the Dolev-Yao reading of ASSUMPTIONS.md A-01, realized concretely.  The
normalization rules of the corpus (flattened concatenation,
`KEM_DEC(sk, KEM_CT(PK(sk), e)) = KEM_SS(PK(sk), e)`) hold because the
instantiation is correct, not because the runner rewrites terms.  A fresh
symbol is a deterministic pseudo-random string; one longer than 1 MiB (F6-023
uses 2^32 - 2 octets) stands for itself without being allocated.

## The crypto provider: what is real and what is a stand-in

`RefCrypto` uses SHA-256, HKDF-SHA-256, and HMAC-SHA-256 as the nominal suite
does.  **ML-KEM-768 and SLH-DSA-SHA2-128s are replaced by classical
stand-ins**, X25519 and Ed25519, padded to the suite's sizes (a 1184-octet
public key, a 1088-octet ciphertext, a 7856-octet signature).  They keep the
properties the design relies on, deterministic encapsulation and implicit
rejection on a tampered ciphertext, but they are not post-quantum.  The parts
call only the `CryptoOps` interface, so a binding to real ML-KEM and SLH-DSA
replaces `RefCrypto` without touching them.  Until then, this is a model for
checking behavior, not an updater to deploy.

## Choices the ICD left open

None of these is witnessed by a trace; each is the reading taken here.

1. **F6, a second `START`.**  D-F6-3 says what `START` does, not whether it
   may come twice.  It is accepted only as the agent's first event; any
   other event before it, and a second `START`, is `PQT_E_STATE`.
2. **F6, `REPORT.reason`.**  The runner reports `reason` only with
   `REJECTED`, which is the only status the header says it accompanies.
3. **F1, a DATA payload longer than the agreed blksize** cannot reach the
   machine through F2, which decodes under the agreed limit.  The machine
   does not guard against it separately.
4. **F3 initiator, `CANCEL`'s code** is not range-checked, since D-F3-1 says
   it is ignored.

No disagreement between the ICD and the corpus was found: every trace
behaves as the design decision it cites says.
