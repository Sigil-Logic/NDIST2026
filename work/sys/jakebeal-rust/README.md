# PQ-TFTP in Rust: all six parts

A Rust port of the Python reference model in
[`../jakebeal-python/`](../jakebeal-python/): the whole system
[`pq-tftp/`](../../../pq-tftp/) specifies, F1 to F6, judged against the same
trace corpus.

Everything here is under the exercise's license, CC BY-NC-SA 4.0
([`pq-tftp/LICENSE`](../../../pq-tftp/LICENSE)).

## Result

```
$ cargo test                                       # corpus, end to end, known answers
$ cargo run --release --example run_traces -- -v   # the corpus, trace by trace
  F1: 78/78 conform
  F2: 13/13 conform
  F3: 20/20 conform
  F4: 20/20 conform
  F5: 10/10 conform
  F6: 24/24 conform
  all: 165/165 conform
```

The full corpus runs in about 30 ms (the Python model takes about 10 s).

**Equivalence with the Python model.**  The two runners report the same thing
on every trace: the same verdict, and, for every trace that diverges, the
same step and the same field.  For all 22 reject traces, that is the step and
the reason their titles name.  The crypto provider is octet for octet the
Python one, pinned by known-answer tests computed with the Python
`RefCrypto` (`src/crypto.rs`).

## Layout

| Module | Part | Header | Design |
|---|---|---|---|
| `src/codec.rs` | F2 codec | `pqt_codec.h` | D-F2-1..4 |
| `src/transfer.rs` | F1 machine, TID check, request decision, OACK check | `pqt_transfer.h` | D-F1-1..8 |
| `src/handshake.rs` | F3 initiator, responder session table, key schedule | `pqt_handshake.h` | D-F3-1..4 |
| `src/integrity.rs` | F4 integrity layer | `pqt_integrity.h` | D-F4-1..3 |
| `src/acceptance.rs` | F5 streaming firmware acceptance | `pqt_acceptance.h` | D-F5-1..3 |
| `src/update.rs` | F6 boot control record, boot selection, update agent | `pqt_update.h` | D-F6-1..3 |
| `src/crypto.rs` | the provider trait and a reference instantiation | `pqt_crypto.h` | |
| `src/endpoint.rs` | F1 composed with F4, as the driver loop runs them | | 07-c-api.md §8 |
| `tests/runner/mod.rs` | the trace runner, every subject of the corpus | | traces/README.md |
| `tests/corpus.rs` | `cargo test` runs the corpus | | |
| `tests/end_to_end.rs` | the six parts composed: handshake, authenticated read, install, boot, trial, commit | | 07-c-api.md §8 |
| `examples/run_traces.rs` | the runner as a command, with `-v`, `--corpus DIR`, and trace ids or globs | | |

## From Python to Rust

The port keeps the Python model's structure and behavior, module for module,
and makes it idiomatic where Rust allows it to be stricter:

- **Status codes.**  A call that would return a non-OK `pqt_status` returns
  `Err(PqtError)`, and every entry point checks its preconditions before it
  changes anything.  No part panics on any input a trace gives it.
- **Events and actions are enums with their fields** (`EventKind::DataReady
  { block, data }`, `Action::Done { outcome, error_code }`), not the C API's
  flat records, so a field that does not belong to an event cannot be set.
- **Fixed sizes are types.**  Keys are `[u8; 32]`, session ids `[u8; 8]`,
  boot control record copies `[u8; 36]`.
- **The update agent never reads the octets it is given**, as `pqt_bytes`
  views go.  It is generic over a `Span` trait that reports a length, which
  lets the runner pass F6-023's 2^32 - 2-octet chunk without allocating it.
- **Arithmetic that the ICD says must not wrap** (D-F1-3's timers, D-F5-2's
  container length, D-F6-3's chunk end) is done in `u64`; modular clocks use
  `wrapping_sub`.

What it does not do: implement the C ABI.  The parts allocate (`Vec`), take
`Rc<dyn CryptoOps>` rather than `const pqt_crypto_ops *`, and export no
`extern "C"` symbols, so they do not yet meet PQT-REQ-904 (no allocation) or
link in the skeleton's place.  A `#[no_mangle] extern "C"` layer over these
types, with caller-provided state, is the next step toward that.

## The crypto provider

As in the Python model: SHA-256, HKDF-SHA-256, and HMAC-SHA-256 are the
nominal suite's; **ML-KEM-768 and SLH-DSA-SHA2-128s are replaced by classical
stand-ins**, X25519 and Ed25519 padded to the suite's sizes.  They keep the
properties the design relies on, but they are not post-quantum.  The parts
call only the `CryptoOps` trait, so real ML-KEM and SLH-DSA can replace
`RefCrypto` without touching them.  This is a model for checking behavior,
not an updater to deploy.

## Choices the ICD left open

The same four as the Python model's README lists, made the same way.
