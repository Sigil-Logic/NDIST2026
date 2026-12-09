# F4 per-block integrity in Rust, proved equal to the Cryptol model

An implementation of pq-tftp part F4 (issue #22) in Rust, behind the C ABI of
`pq-tftp/icd/c-api/include/pqtftp/pqt_integrity.h`, written from the Cryptol model in
`work/f4/launchbury-cryptol/` (branch `work/f4-cryptol`, commit 5cc15f6).

It has two layers:

- **The logic** (`src/logic.rs`): safe Rust, no pointers or C types, one function per model
  definition. **SAW proves each function equal to the model's**, with the MAC uninterpreted, at
  payload sizes of 1, 2, 16 and 512 octets. An argument from the types extends that to every size.
- **The C layer** (`src/lib.rs`): argument checks, spans to slices, provider calls through
  function pointers, output packets. SAW cannot follow calls through function pointers, so this
  layer is **tested, not proved**:
  - the model's 23 properties as property tests;
  - the six integrity traces;
  - a C program linked through the real header;
  - Miri, which checks for undefined behavior.

Mutation checks show the proofs and the tests each catch the bugs they should.

## Files

| File | What it is |
|---|---|
| `src/logic.rs` | the F4 logic, proved equal to the model |
| `src/lib.rs` | the C ABI: `pqt_integ_state_size`, `_init`, `_wrap`, `_unwrap`, `_note_malformed`, `_wipe`, `pqt_integrity_info` |
| `src/abi.rs` | `#[repr(C)]` mirrors of the header's types and constants (07-c-api) |
| `src/properties.rs` | the model's 23 properties as proptest tests, R001-R003, ABI and provider-failure checks |
| `src/traces.rs` | runs the six `integrity` traces of `pq-tftp/traces/corpus/` |
| `src/test_provider.rs` | a test crypto provider: a stand-in MAC (not a MAC), constant-time verify, wipe |
| `c/smoke.c` | a C program linked against `libpqt_integrity.a` through the real header |
| `saw/f4_saw.rs` | the SAW harness: `logic.rs` included unchanged, with a provider SAW replaces by specifications |
| `saw/f4.saw` | the specifications: the provider (assumed) and the five logic functions (proved) |
| `saw/F4Saw.cry` | Cryptol glue: `render` (the packet the logic's result describes) and `agrees` |
| `saw/model/` | `F4.cry`, `F4Params.cry`: copies of the Cryptol model (5cc15f6) |
| `saw/run.sh` | compiles the logic with `saw-rustc` and runs the proofs at each size |
| `run.sh` | every check: tests, traces, C, Clippy, Miri, SAW |
| `mutants.sh`, `tools/judge.sh`, `tools/mutate.sh` | the mutation check, judged by the tests and by SAW |
| `proptest-regressions/` | seeds proptest saved from failures during development; rerun first |

## Running

```bash
./run.sh
```

```bash
./mutants.sh
```

Tools (as run on 8 Dec 2026, macOS on Apple silicon, Apple clang 21):

- **Rust stable 1.100.1**, for the tests and Clippy.
- **Rust nightly-2026-03-21 with the `miri` component**, for Miri. The same nightly with `rustc-dev`
  and `rust-src` is the one `mir-json` needs.
- **SAW 1.6** (`saw` on the PATH).
- **`mir-json`**, the version SAW 1.6 pins (commit 8cbf9af, JSON schema 13). It provides
  `saw-rustc`, and `SAW_RUST_LIBRARY_PATH` must name its translated standard libraries (`rlibs`).
  The install steps are in the SAW manual, section "Compiling MIR".
- **A C compiler.**

`SKIP_C=1`, `SKIP_CLIPPY=1`, `SKIP_MIRI=1` and `SKIP_SAW=1` skip a step. `saw/run.sh` alone runs
the proofs; `SIZES` picks the payload sizes and `MODEL=<path to launchbury-cryptol>` checks
that `saw/model/` matches the Cryptol branch.

Result of `./run.sh`:

```
== properties and ABI (cargo test --lib properties::)
test result: ok. 26 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.15s
== traces (cargo test --lib traces::)
PQT-TR-F4-001    accept   1111111      right
PQT-TR-F4-002    accept   111111       right
PQT-TR-F4-003    accept   1111111      right
PQT-TR-F4-004    accept   11111111     right
PQT-TR-F4-005    accept   1111111      right
PQT-TR-F4-006    reject   10           right
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 26 filtered out; finished in 0.01s
== C smoke test (libpqt_integrity.a through pqt_integrity.h)
ok   C smoke test: sizeof(pqt_packet) = 680, state 112 octets, round trip PASS, bad tag DROP, wipe refuses
== Clippy (warnings are errors)
ok   no Clippy warnings
== Miri (every test, 4 random cases each; the traces read files, so isolation is off)
ok   Miri: test result: ok. 27 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 159.05s
== SAW: src/logic.rs equals the Cryptol model
ok   compiled src/logic.rs with saw-rustc
ok   payload 1 octets: 5 functions proved equal to the model; 3 s
ok   payload 2 octets: 5 functions proved equal to the model; 3 s
ok   payload 16 octets: 5 functions proved equal to the model; 4 s
ok   payload 512 octets: 5 functions proved equal to the model; 4 s
```

## The proof

`saw/f4.saw` proves, for each payload size N in 1, 2, 16 and 512 octets:

| ID | Rust | Model | What is equal |
|---|---|---|---|
| SL-RS-E008 | `logic::init` | `init` (SL-CRY-D008) | status and state |
| SL-RS-E009 | `logic::wrap` | `wrap` (D009) | status, verdict, output packet; the state is unchanged (`&State`) |
| SL-RS-E011 | `logic::unwrap` | `unwrap` (D011, with `failure`, D010) | status, verdict, output packet, new state |
| SL-RS-E012 | `logic::note_malformed` | `noteMalformed` (D012) | status, verdict, no packet, new state |
| SL-RS-E013 | `logic::wipe` | `wipe` (D013) | new state |

Each holds for every state (not only those satisfying `inv`), every opcode and block, every
N-octet payload, every 32-octet tag and every value of the fields F4 does not read (`body`). The
MAC is left uninterpreted (`w4_unint_bitwuzla ["mac"]`), so each holds for every MAC.

**How a result is compared.** The model returns a packet. The logic instead returns what to do
with the input packet: none, the input unchanged, or the input with a new opcode and tag. That
is because the input's other fields stay in the caller's buffers. `render` in `F4Saw.cry`
builds the packet this describes, and the proof shows it is the model's packet. `render` in
`lib.rs` builds the same packet as C spans (tested).

**What the proof assumes.** The provider's five operations are assumed specifications
(`mir_unsafe_assume_spec`), stated with the model's `mac`:

- **SL-RS-A001.** `mac_data(k, b, p)` returns `mac k b |p| p`, and `mac_ack(k, b)` returns
  `mac k b 0 zero`. `verify_data` and `verify_ack` return 1 exactly when the tag equals that
  MAC, otherwise 0. `wipe` zeroes the key it is given.

  These are the provider's obligations (D-F4-1, PQT-REQ-406, PQT-REQ-311). The `Ops` adapter in
  `lib.rs` passes `be16(b) ‖ p` and `be16(b)` to the provider's `mac` and `mac_verify`. That is
  tested (P010, P011, P020, P021, and mutant M106), not proved.
- **SL-RS-A002.** The payload length the model's MAC covers (`plen`) is the payload's size, as
  F2 guarantees (SL-CRY-A002).

**Why the payload size does not matter.** This is the Cryptol model's argument (its README,
"Why the payload size does not matter"), now applied to the Rust:

1. **The logic cannot look inside a payload.** In `logic.rs` the payload has the type
   `P::Payload`, an associated type of the provider trait with no bounds. Generic code can do
   nothing with a value of such a type except pass it on, so rustc's typechecker shows the logic
   only hands the payload to the provider. It cannot read, measure or compare one.
2. **Small-model property.** In each equality proved, payloads occur only as arguments to `==` and
   to the uninterpreted `mac`. There are at most three payload terms: the input payload, `zero`
   (the AACK MAC's empty message) and `noPacket`'s zero payload. The floor is therefore three
   values, and one octet (256 values) is above it, so a proof at one octet covers every size.

**How sure:**
- Fact 1 is checked by the compiler.
- Fact 2 is argued on paper, as for the Cryptol model.
- The proofs at four sizes agree.
- Confidence that logic.rs equals the model for every payload size, given SL-RS-A001 and A002: high
  (about 90%). The residual risk is the paper step, as before.

**What the proof does not cover:**
- **The C layer**: argument checks, the spans, the provider adapter, the cached tag. It is tested
  instead.
- **Tags that are not 32 octets.** The logic counts them as failures (SL-RS-M003). The model's tags
  are all 32 octets, so this is tested (P020, P021, mutant M114), not proved.
- **Provider errors.** The model's MAC cannot fail, so E_CRYPTO (SL-RS-M004) is tested, not proved
  (mutant M115).
- **The empty payload span for non-DATA packets.** The C layer gives the logic an empty payload and
  tag for packets that are not DATA/ADATA (tag: not ADATA/AACK), so it never reads spans F4 does not
  need. The proof uses an N-octet payload for every opcode, and the logic reads neither for those
  opcodes (fact 1, and the code), so the two agree.

**Solver and tool notes:**
- Each size proves in about 4 s with Bitwuzla.
- `saw/run.sh` compiles `logic.rs` with `saw-rustc` on every run and passes the MIR's absolute
  path to SAW. SAW resolves `mir_load_module` paths relative to the `.saw` file, so a stale copy
  next to `f4.saw` would otherwise be used silently.
- The model is proved as a monomorphic copy, as in the Cryptol folder: SAW 1.6 cannot leave a
  functor's value parameter uninterpreted.

## From the model to the code

| Model (F4.cry) | Rust |
|---|---|
| `State` (D007) | `logic::State`, inside `Integ` (112 octets, aligned to 16, in the caller's memory) |
| `init` (D008) | `logic::init`, called by `pqt_integ_init` |
| `wrap` (D009) | `logic::wrap`, called by `pqt_integ_wrap` |
| `failure` (D010) | `logic::failure` |
| `unwrap` (D011) | `logic::unwrap`, called by `pqt_integ_unwrap` |
| `noteMalformed` (D012) | `logic::note_malformed`, called by `pqt_integ_note_malformed` |
| `wipe` (D013) | `logic::wipe`, called by `pqt_integ_wipe` (which also wipes the cached tag) |
| `mac` (uninterpreted) | `logic::Provider`; in `lib.rs`, the provider's `mac` and `mac_verify` |
| `Payload` (abstract) | `Provider::Payload` (opaque to the logic); `[u8]` in `lib.rs` |

## Decisions the model does not settle

The model has no pointers, memory, or provider errors. These choices fill the gap. Each is tested.

- **SL-RS-M001, refused init.** Missing arguments, misaligned memory, or a provider without
  `mac`, `mac_verify`, or `wipe` give E_INVALID_ARGUMENT; memory too small gives E_CAPACITY;
  `auth_failure_max` of 0 or above PQT-PAR-07 (8) gives E_INVALID_ARGUMENT (the model's SL-CRY-M001
  and M002, proved through `logic::init`). A refused call writes nothing (07-c-api §4), so no key reaches the caller's
  memory (P002 checks the memory still holds its fill pattern).
- **SL-RS-M002, outputs of a refused or failed call.** On any status but OK the output packet is
  the zero packet and the verdict is 0 (`PQT_INTEG_NONE`). On a DROP or ABORT the status is OK and
  the packet is zero (the model's `noPacket`).
- **SL-RS-M003, tag length.** A tag span that is not exactly 32 octets does not verify; it counts
  as a failure like any bad tag.
- **SL-RS-M004, provider errors.** A failing `mac` in wrap returns E_CRYPTO. A failing
  `mac_verify` in unwrap returns E_CRYPTO and counts nothing, since the peer did not cause it.
- **Views.** Output spans other than the tag point into the input packet. The ADATA/AACK tag
  points into the instance and stays valid until the next call on that instance.
- **Wipe** overwrites both keys and the cached tag with the provider's `wipe` (PQT-REQ-311).

The constant-time compare (PQT-REQ-406) is the provider's; F4 never compares tags itself.

## Tests

Each property test runs 512 random cases (4 under Miri):
- **States** are drawn to satisfy the model's invariant `inv`.
- **Packets** are arbitrary: any opcode, block, payload and error fields.
- **Tags** are absent, random, 31 octets, correct, or correct plus one octet.
- **Tagged packets:** P020-P022 draw ADATA and AACK directly, so the PASS side is exercised.

**Miri** found three problems, all fixed:
- **Two in the test harness:**
  - it read an instance's padding as octets;
  - it moved a `Box` that pointers pointed into.
- **One in the C layer:** `wrap` returns a tag that points into the instance. A caller may pass
  that packet straight back to `unwrap` on the same instance (P052 does), and `unwrap` then formed
  a `&mut` to the whole instance while reading through that pointer. Rust's aliasing rules make
  that undefined behavior, though C would not mind. The C layer now borrows only the `st` field
  and reaches the cached tag through raw pointers.

## Mutants

`mutants.sh` copies this folder, applies one edit, and runs two judges on the copy:

- **the tests** (`tools/judge.sh`: properties, ABI checks, traces);
- **SAW** (`saw/run.sh` at payload sizes 2 and 16).

A control run on an unchanged copy passes both. Each mutant states its expected outcome per judge,
and the script fails if any outcome differs.

**What the expectations reflect:**
- SAW sees only `logic.rs`, so the two C-layer mutants (M106, M113) are judged by the tests alone.
- Two logic mutants survive SAW by design, because they change behavior the model does not have
  (M114 wrong-length tags, M115 provider errors). The tests catch both.
- M101-M113 follow the Cryptol model's mutants of the same number, and M116 follows its M114. M110 differs: the model's was
  a typecheck failure from reading the payload; here wrap skips its liveness check.

| Mutant | Change | Tests | SAW |
|---|---|---|---|
| control | none | pass | pass |
| SL-RS-M101 | wrap tags ACKs under the data key | rejected: p011_wrap_ack, p052_round_trip, p053_round_trip_two_ends | rejected: proof of wrap |
| SL-RS-M102 | unwrap checks ADATA under the ACK key | rejected: p020_adata_iff, p052_round_trip, p053_round_trip_two_ends | rejected: proof of unwrap |
| SL-RS-M103 | ABORT one failure late | rejected: p003_inv, p030_count, p031_mth_failure | rejected: proof of unwrap |
| SL-RS-M104 | a PASS resets the count | rejected: p026_pass_keeps_count, traces | rejected: proof of unwrap |
| SL-RS-M105 | ERROR counts as a failure | rejected: p025_others_pass, traces | rejected: proof of unwrap |
| SL-RS-M106 | the tags do not cover the block number (C layer) | rejected: p010_wrap_data, p011_wrap_ack, p020_adata_iff | not run (C layer) |
| SL-RS-M107 | a plain DATA passes | rejected: p023_plain_fails, traces | rejected: proof of unwrap |
| SL-RS-M108 | F1 is given the ADATA itself | rejected: p022_pass_contents, p027_pass_untagged, p052_round_trip | rejected: proof of unwrap |
| SL-RS-M109 | wipe leaves the ACK key | rejected: p040_wipe | rejected: proof of wipe |
| SL-RS-M110 | wrap ignores aborted and wiped | rejected: p032_not_live_refuses, p040_wipe, traces | rejected: proof of wrap |
| SL-RS-M111 | a bad tag is refused (E_STATE), not counted | rejected: p020_adata_iff, p021_aack_iff, traces | rejected: proof of unwrap |
| SL-RS-M112 | init accepts auth_failure_max 0 | rejected: p002_init_refused | rejected: proof of init |
| SL-RS-M113 | refused init writes a key into the caller memory (C layer) | rejected: p002_init_refused | not run (C layer) |
| SL-RS-M114 | a tag of the wrong length is checked by its first 32 octets | rejected: p020_adata_iff, p021_aack_iff | survives (outside the model) |
| SL-RS-M115 | a provider error in verify counts as a failure | rejected: rs_provider_failure | survives (outside the model) |
| SL-RS-M116 | init accepts auth_failure_max above PQT-PAR-07 | rejected: p002_init_refused, traces | rejected: proof of init |

The tests column lists the first three failing tests.  Result (8 Dec 2026): every outcome as expected.

## Limits

- **The C layer is tested, not proved**; so are wrong-length tags and provider errors.
- **SL-RS-A001** (the provider meets its specification) and the payload-size argument are
  assumptions.
- **The test MAC is a stand-in.** The tests check F4's use of the provider, not any real MAC.
- **The C smoke test** runs one round trip. It shows the header and library agree on layout and
  calling convention on this machine (64-bit macOS). Not run on Linux or the NDIST server.
- **The cached tag:** `wrap` caches only the last tag, so a caller must use `*wrapped` before the
  next call on the same instance, as the header says.
